#![forbid(unsafe_code)]

//! Dominator-based SSA/CFG mid-end optimization passes for Tektite MIR:
//! 1. Tail-Call Optimization (`tail_call_optimize`): turns self-recursive tail calls into loops.
//! 2. Dominator-based Global Value Numbering + Local Store-to-Load Forwarding & DSE (`gvn_and_dse`).
//! 3. Loop-Invariant Code Motion (`licm`): hoists pure invariant computations into preheaders.
//! 4. Safe 4x Counted-Loop Unrolling (`unroll_small_counted_loops`) with overflow-free epilogue.
//! 5. Global Dead Code Elimination (`dce`).

use crate::verify::{
    compute_idom, idom_dominates, inst_def, term_successors, visit_inst_uses, visit_term_uses,
};
use crate::{
    BasicBlock, BlockId, LocalId, MirBinOp, MirFunction, MirInst, MirLocal, MirSimdOp, MirType,
    MirUnaryOp, Terminator, VReg,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Run the full SSA/CFG optimization pipeline on a single function.
pub fn optimize_function_ssa(f: &mut MirFunction) {
    tail_call_optimize(f);
    simplify_cfg(f);
    for _ in 0..2 {
        let mut changed = false;
        changed |= gvn_and_dse(f);
        if licm(f) {
            sort_blocks_rpo(f);
            changed = true;
        }
        changed |= dce(f);
        if simplify_cfg(f) {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    if vectorize_slice_reductions(f) || unroll_small_counted_loops(f) {
        sort_blocks_rpo(f);
        let _ = gvn_and_dse(f);
        let _ = dce(f);
        let _ = simplify_cfg(f);
    }
    sort_blocks_rpo(f);
}

/// Collapse identical-target branches, thread empty `Jump` trampolines, and merge
/// linear `A -> B` fallthrough blocks when `B` has a single incoming CFG edge.
/// Keeps CFG lean for all backends (C11, Cranelift, LLVM, WASM) and exposes
/// cross-block temp `StoreLocal`/`LoadLocal` chains to `gvn_and_dse`.
fn simplify_cfg(f: &mut MirFunction) -> bool {
    if f.blocks.len() <= 1 {
        return false;
    }
    let entry_id = f.blocks[0].id;
    let mut any_changed = false;
    for _ in 0..8 {
        let mut changed = false;

        // 1. Collapse `Branch { then_bb, else_bb }` when `then_bb == else_bb`
        for bb in &mut f.blocks {
            if let Terminator::Branch {
                then_bb, else_bb, ..
            } = bb.term
                && then_bb == else_bb
            {
                bb.term = Terminator::Jump(then_bb);
                changed = true;
            }
        }

        // 2. Thread empty `Jump(next)` trampolines (non-entry, non-self-loop)
        let mut empty_jump: BTreeMap<BlockId, BlockId> = BTreeMap::new();
        for bb in &f.blocks {
            if bb.id != entry_id
                && bb.insts.is_empty()
                && let Terminator::Jump(t) = bb.term
                && t != bb.id
            {
                empty_jump.insert(bb.id, t);
            }
        }
        if !empty_jump.is_empty() {
            let resolve = |mut id: BlockId| -> BlockId {
                for _ in 0..16 {
                    if let Some(&next) = empty_jump.get(&id) {
                        if next == id {
                            break;
                        }
                        id = next;
                    } else {
                        break;
                    }
                }
                id
            };
            for bb in &mut f.blocks {
                match &mut bb.term {
                    Terminator::Jump(t) => {
                        let r = resolve(*t);
                        if r != *t {
                            *t = r;
                            changed = true;
                        }
                    }
                    Terminator::Branch {
                        then_bb, else_bb, ..
                    } => {
                        let rt = resolve(*then_bb);
                        let re = resolve(*else_bb);
                        if rt != *then_bb {
                            *then_bb = rt;
                            changed = true;
                        }
                        if re != *else_bb {
                            *else_bb = re;
                            changed = true;
                        }
                    }
                    Terminator::SwitchInt {
                        targets, otherwise, ..
                    } => {
                        for (_, t) in targets.iter_mut() {
                            let r = resolve(*t);
                            if r != *t {
                                *t = r;
                                changed = true;
                            }
                        }
                        let ro = resolve(*otherwise);
                        if ro != *otherwise {
                            *otherwise = ro;
                            changed = true;
                        }
                    }
                    Terminator::Return(_) => {}
                }
            }
        }

        // 3. Merge single-predecessor fallthrough chains `A -> B` (`A.term == Jump(B)`, `pred_count[B] == 1`)
        let mut pred_edges: BTreeMap<BlockId, usize> = BTreeMap::new();
        let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
        for (i, bb) in f.blocks.iter().enumerate() {
            id_to_idx.insert(bb.id, i);
            for succ in term_successors(&bb.term) {
                *pred_edges.entry(succ).or_insert(0) += 1;
            }
        }
        let mut dead: Vec<bool> = vec![false; f.blocks.len()];
        for i in 0..f.blocks.len() {
            if dead[i] {
                continue;
            }
            while let Terminator::Jump(succ_id) = f.blocks[i].term {
                if succ_id == entry_id || succ_id == f.blocks[i].id {
                    break;
                }
                if pred_edges.get(&succ_id).copied().unwrap_or(0) != 1 {
                    break;
                }
                let Some(&si) = id_to_idx.get(&succ_id) else {
                    break;
                };
                if si == i || dead[si] {
                    break;
                }
                let mut succ_insts = std::mem::take(&mut f.blocks[si].insts);
                let succ_term = std::mem::replace(&mut f.blocks[si].term, Terminator::Return(None));
                f.blocks[i].insts.append(&mut succ_insts);
                f.blocks[i].term = succ_term;
                dead[si] = true;
                changed = true;
            }
        }
        if dead.iter().any(|&d| d) {
            let mut idx = 0usize;
            f.blocks.retain(|_| {
                let keep = !dead[idx];
                idx += 1;
                keep
            });
        }
        if !changed {
            break;
        }
        any_changed = true;
    }
    if any_changed {
        sort_blocks_rpo(f);
    }
    any_changed
}

/// Reorder `f.blocks` into Reverse Post-Order (RPO) starting at `f.blocks[0]`, pruning any
/// unreachable blocks. In RPO, every dominating block appears strictly before any block it
/// dominates — guaranteeing single-pass SSA lowerers (`lower.rs`, `c_release.rs`, LLVM, WASM)
/// always see defining `VReg`s before their uses.
pub fn sort_blocks_rpo(f: &mut MirFunction) {
    if f.blocks.len() <= 1 {
        return;
    }
    let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, bb) in f.blocks.iter().enumerate() {
        id_to_idx.insert(bb.id, i);
    }
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut postorder: Vec<usize> = Vec::with_capacity(f.blocks.len());

    fn dfs(
        u: usize,
        f: &MirFunction,
        id_to_idx: &BTreeMap<BlockId, usize>,
        visited: &mut BTreeSet<usize>,
        postorder: &mut Vec<usize>,
    ) {
        if !visited.insert(u) {
            return;
        }
        for succ in term_successors(&f.blocks[u].term) {
            if let Some(&v) = id_to_idx.get(&succ) {
                dfs(v, f, id_to_idx, visited, postorder);
            }
        }
        postorder.push(u);
    }

    dfs(0, f, &id_to_idx, &mut visited, &mut postorder);
    postorder.reverse();
    let old = std::mem::take(&mut f.blocks);
    let mut slots: Vec<Option<BasicBlock>> = old.into_iter().map(Some).collect();
    for idx in postorder {
        if let Some(bb) = slots[idx].take() {
            f.blocks.push(bb);
        }
    }
}

fn max_vreg(f: &MirFunction) -> u32 {
    let mut m = 0u32;
    let mut bump = |v: VReg| {
        if v.0 >= m {
            m = v.0 + 1;
        }
    };
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let Some(d) = inst_def(inst) {
                bump(d);
            }
            visit_inst_uses(inst, &mut bump);
        }
        visit_term_uses(&bb.term, &mut bump);
    }
    m
}

fn max_block_id(f: &MirFunction) -> u32 {
    f.blocks.iter().map(|b| b.id.0 + 1).max().unwrap_or(0)
}

fn addr_taken_locals(f: &MirFunction) -> BTreeSet<LocalId> {
    let mut out = BTreeSet::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::AddrOfLocal(_, lid) = inst {
                out.insert(*lid);
            }
        }
    }
    out
}

fn is_scalar_local(f: &MirFunction, lid: LocalId) -> bool {
    f.locals.get(lid.0 as usize).is_some_and(|l| {
        !l.is_inout_ptr
            && matches!(
                l.ty,
                MirType::I64 | MirType::U64 | MirType::F64 | MirType::Bool
            )
    })
}

fn rewrite_inst_uses(inst: &mut MirInst, repl: &BTreeMap<VReg, VReg>) {
    let sub = |v: &mut VReg| {
        let mut cur = *v;
        for _ in 0..16 {
            if let Some(&next) = repl.get(&cur)
                && next != cur
            {
                cur = next;
            } else {
                break;
            }
        }
        *v = cur;
    };
    match inst {
        MirInst::StoreLocal(_, s)
        | MirInst::LoadPtr(_, s, _)
        | MirInst::UnaryOp(_, _, s)
        | MirInst::CastIntToFloat(_, s)
        | MirInst::CastFloatToInt(_, s)
        | MirInst::F64ToBits(_, s)
        | MirInst::I64ToF64Bits(_, s)
        | MirInst::Sqrt(_, s)
        | MirInst::Fabs(_, s)
        | MirInst::SimdSplatF64(_, s)
        | MirInst::SimdSplatI64(_, s)
        | MirInst::SimdLoadF64x2 { idx: s, .. }
        | MirInst::SimdLoadI64x2 { idx: s, .. }
        | MirInst::SimdReduceAddF64(_, s)
        | MirInst::SimdReduceAddI64(_, s)
        | MirInst::SliceLoad { idx: s, .. }
        | MirInst::BitStructFieldLoad { base_ptr: s, .. }
        | MirInst::ConstArrayLoad { idx: s, .. }
        | MirInst::StructField { base: s, .. }
        | MirInst::Assume(s)
        | MirInst::Assert { cond: s, .. }
        | MirInst::ClockSleep(s)
        | MirInst::ParquetVwap { min_px: s, .. }
        | MirInst::PrintInt(s)
        | MirInst::PrintFloat(s) => sub(s),
        MirInst::StorePtr(a, b)
        | MirInst::SliceStore { idx: a, val: b, .. }
        | MirInst::BinOp(_, _, a, b)
        | MirInst::SimdBinOp(_, _, a, b)
        | MirInst::SliceRangeEq {
            start: a, end: b, ..
        }
        | MirInst::AssertEq { lhs: a, rhs: b, .. } => {
            sub(a);
            sub(b);
        }
        MirInst::StructConstruct { fields, .. } => {
            for (_, v) in fields {
                sub(v);
            }
        }
        MirInst::Call { args, .. } => {
            for a in args {
                sub(a);
            }
        }
        _ => {}
    }
}

fn rewrite_term_uses(term: &mut Terminator, repl: &BTreeMap<VReg, VReg>) {
    let sub = |v: &mut VReg| {
        let mut cur = *v;
        for _ in 0..16 {
            if let Some(&next) = repl.get(&cur)
                && next != cur
            {
                cur = next;
            } else {
                break;
            }
        }
        *v = cur;
    };
    match term {
        Terminator::Branch { cond, .. } => sub(cond),
        Terminator::SwitchInt { scrutinee, .. } => sub(scrutinee),
        Terminator::Return(Some(v)) => sub(v),
        Terminator::Jump(_) | Terminator::Return(None) => {}
    }
}

/// 1. Tail-Call Optimization: convert self-recursive tail calls into an in-function loop.
///
/// Inserts a fresh entry trampoline block at index 0 (`Jump(body_entry)`) so jumping back to
/// `body_entry` never jumps to Cranelift's ABI parameter block.
pub fn tail_call_optimize(f: &mut MirFunction) -> bool {
    if f.name == "main"
        || f.name.starts_with("__test_")
        || f.name.starts_with("__bench_")
        || f.name.starts_with("__tk_drop_")
        || f.params.is_empty()
        || f.blocks.is_empty()
        || f.export.is_some()
    {
        return false;
    }
    if !f.params.iter().all(|p| {
        p.mode == crate::ParamModeAlias::Borrow
            && matches!(
                p.ty,
                MirType::I64 | MirType::U64 | MirType::F64 | MirType::Bool
            )
    }) {
        return false;
    }
    if !addr_taken_locals(f).is_empty() {
        return false;
    }

    let mut tail_blocks: Vec<usize> = Vec::new();
    for (bi, bb) in f.blocks.iter().enumerate() {
        let Some(MirInst::Call { dst, callee, args }) = bb.insts.last() else {
            continue;
        };
        if callee != &f.name || args.len() != f.params.len() {
            continue;
        }
        let is_tail = match (dst, &bb.term) {
            (Some(d), Terminator::Return(Some(r))) => d == r,
            (None, Terminator::Return(None)) => true,
            _ => false,
        };
        if is_tail {
            tail_blocks.push(bi);
        }
    }
    if tail_blocks.is_empty() {
        return false;
    }

    // Keep `BlockId(0)` as the zero-predecessor entry trampoline at `f.blocks[0]` so every
    // backend (Cranelift, C11, LLVM, WASM) binds ABI params to `BlockId(0)` cleanly and tail
    // calls jump to `body_entry_id` without ever re-entering `BlockId(0)`.
    let orig_entry_id = f.blocks[0].id;
    let body_entry_id = BlockId(max_block_id(f));
    for bb in &mut f.blocks {
        redirect_terminator(&mut bb.term, orig_entry_id, body_entry_id);
    }
    f.blocks[0].id = body_entry_id;

    let param_locals: Vec<LocalId> = f.params.iter().map(|p| p.local).collect();
    for bi in tail_blocks {
        let Some(MirInst::Call { args, .. }) = f.blocks[bi].insts.pop() else {
            continue;
        };
        // All `args` are already computed SSA VRegs before the tail call, so storing them into
        // parameter locals directly is parallel-safe (no read-after-write clobbering!).
        for (lid, arg_v) in param_locals.iter().zip(args) {
            f.blocks[bi].insts.push(MirInst::StoreLocal(*lid, arg_v));
        }
        f.blocks[bi].term = Terminator::Jump(body_entry_id);
    }

    f.blocks.insert(
        0,
        BasicBlock {
            id: orig_entry_id,
            insts: Vec::new(),
            term: Terminator::Jump(body_entry_id),
        },
    );
    true
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum GvnKey {
    ConstInt(i64),
    ConstBool(bool),
    ConstFloat(u64),
    BinOp(MirBinOp, VReg, VReg),
    UnaryOp(MirUnaryOp, VReg),
    CastIntToFloat(VReg),
    CastFloatToInt(VReg),
    F64ToBits(VReg),
    I64ToF64Bits(VReg),
    SliceLen(LocalId),
}

fn is_commutative(op: MirBinOp) -> bool {
    matches!(
        op,
        MirBinOp::IAdd
            | MirBinOp::IAddNsw
            | MirBinOp::IMul
            | MirBinOp::BitAnd
            | MirBinOp::BitOr
            | MirBinOp::BitXor
            | MirBinOp::Eq
            | MirBinOp::Ne
            | MirBinOp::And
            | MirBinOp::Or
    )
}

fn is_trapping_binop(op: MirBinOp) -> bool {
    matches!(
        op,
        MirBinOp::IDiv | MirBinOp::IRem | MirBinOp::UDiv | MirBinOp::URem
    )
}

fn gvn_key(inst: &MirInst, mutated_locals: &BTreeSet<LocalId>) -> Option<GvnKey> {
    match inst {
        MirInst::ConstInt(_, c) => Some(GvnKey::ConstInt(*c)),
        MirInst::ConstBool(_, b) => Some(GvnKey::ConstBool(*b)),
        MirInst::ConstFloat(_, v) => Some(GvnKey::ConstFloat(v.to_bits())),
        MirInst::BinOp(_, op, a, b) if !is_trapping_binop(*op) => {
            let (x, y) = if is_commutative(*op) && b < a {
                (*b, *a)
            } else {
                (*a, *b)
            };
            Some(GvnKey::BinOp(*op, x, y))
        }
        MirInst::UnaryOp(_, op, a) => Some(GvnKey::UnaryOp(*op, *a)),
        MirInst::CastIntToFloat(_, a) => Some(GvnKey::CastIntToFloat(*a)),
        MirInst::CastFloatToInt(_, a) => Some(GvnKey::CastFloatToInt(*a)),
        MirInst::F64ToBits(_, a) => Some(GvnKey::F64ToBits(*a)),
        MirInst::I64ToF64Bits(_, a) => Some(GvnKey::I64ToF64Bits(*a)),
        MirInst::SliceLen(_, l) if !mutated_locals.contains(l) => Some(GvnKey::SliceLen(*l)),
        _ => None,
    }
}

/// 2. Dominator-based GVN + intra-block store-to-load forwarding and dead-store elimination.
pub fn gvn_and_dse(f: &mut MirFunction) -> bool {
    if f.blocks.is_empty() {
        return false;
    }
    let addr_taken = addr_taken_locals(f);
    let mut mutated_locals: BTreeSet<LocalId> = addr_taken.clone();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::StoreLocal(lid, _) = inst {
                mutated_locals.insert(*lid);
            }
        }
    }

    let (reachable, idom) = compute_idom(f);
    // Immediate dominator tree children for scoped DFS (O(B) via Cooper-Harvey-Kennedy idom).
    let mut dom_children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (b, &is_reach) in reachable.iter().enumerate() {
        if !is_reach || b == 0 {
            continue;
        }
        let parent = idom[b];
        if parent != usize::MAX && parent != b {
            dom_children.entry(parent).or_default().push(b);
        }
    }

    let mut repl: BTreeMap<VReg, VReg> = BTreeMap::new();
    let mut remove_insts: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs_gvn(
        bi: usize,
        f: &MirFunction,
        dom_children: &BTreeMap<usize, Vec<usize>>,
        addr_taken: &BTreeSet<LocalId>,
        mutated_locals: &BTreeSet<LocalId>,
        scopes: &mut Vec<BTreeMap<GvnKey, VReg>>,
        repl: &mut BTreeMap<VReg, VReg>,
        remove_insts: &mut BTreeMap<usize, BTreeSet<usize>>,
    ) {
        scopes.push(BTreeMap::new());
        let mut local_val: BTreeMap<LocalId, VReg> = BTreeMap::new();
        let mut last_unread_store: BTreeMap<LocalId, usize> = BTreeMap::new();

        for (ii, orig_inst) in f.blocks[bi].insts.iter().enumerate() {
            let mut inst = orig_inst.clone();
            rewrite_inst_uses(&mut inst, repl);

            match &inst {
                MirInst::LoadLocal(d, lid)
                    if !addr_taken.contains(lid) && is_scalar_local(f, *lid) =>
                {
                    if let Some(&cur_v) = local_val.get(lid) {
                        repl.insert(*d, cur_v);
                        remove_insts.entry(bi).or_default().insert(ii);
                        continue;
                    }
                    // If `lid` is never written anywhere in the function, treat `LoadLocal` as GVN-able?
                    // Only safe if `lid` is a parameter (immutable); keep intra-block tracking always sound:
                    local_val.insert(*lid, *d);
                    last_unread_store.remove(lid);
                }
                MirInst::StoreLocal(lid, v)
                    if !addr_taken.contains(lid) && is_scalar_local(f, *lid) =>
                {
                    if let Some(&cur_v) = local_val.get(lid)
                        && cur_v == *v
                    {
                        // Redundant store of identical value already in `lid`.
                        remove_insts.entry(bi).or_default().insert(ii);
                        continue;
                    }
                    if let Some(prev_store_ii) = last_unread_store.insert(*lid, ii) {
                        // Overwrote `lid` in the same block before any intervening read!
                        remove_insts.entry(bi).or_default().insert(prev_store_ii);
                    }
                    local_val.insert(*lid, *v);
                }
                MirInst::LoadLocal(_, lid) => {
                    last_unread_store.remove(lid);
                }
                MirInst::StoreLocal(lid, _) => {
                    local_val.remove(lid);
                    last_unread_store.remove(lid);
                }
                _ => {
                    if let (Some(dst), Some(key)) =
                        (inst_def(&inst), gvn_key(&inst, mutated_locals))
                    {
                        let existing = scopes.iter().rev().find_map(|s| s.get(&key).copied());
                        if let Some(prev_v) = existing {
                            repl.insert(dst, prev_v);
                            remove_insts.entry(bi).or_default().insert(ii);
                            continue;
                        }
                        if let Some(top) = scopes.last_mut() {
                            top.insert(key, dst);
                        }
                    }
                }
            }
        }

        if let Some(children) = dom_children.get(&bi) {
            for &ch in children {
                dfs_gvn(
                    ch,
                    f,
                    dom_children,
                    addr_taken,
                    mutated_locals,
                    scopes,
                    repl,
                    remove_insts,
                );
            }
        }
        scopes.pop();
    }

    let mut scopes = Vec::new();
    dfs_gvn(
        0,
        f,
        &dom_children,
        &addr_taken,
        &mutated_locals,
        &mut scopes,
        &mut repl,
        &mut remove_insts,
    );

    let mut changed = !repl.is_empty() || !remove_insts.is_empty();

    for (bi, bb) in f.blocks.iter_mut().enumerate() {
        let to_rm = remove_insts.get(&bi);
        let mut new_insts = Vec::with_capacity(bb.insts.len());
        for (ii, mut inst) in bb.insts.drain(..).enumerate() {
            if to_rm.is_some_and(|s| s.contains(&ii)) {
                continue;
            }
            if !repl.is_empty() {
                rewrite_inst_uses(&mut inst, &repl);
            }
            // Fold integer tautologies / identities (`a == a`, `a >= a`, `a != a`, `a - a`, `a ^ a`)
            // so downstream C11/Cranelift/LLVM never emit redundant self-comparisons (`-Wtautological-compare`).
            if let MirInst::BinOp(dst, op, a, b) = inst
                && a == b
            {
                match op {
                    MirBinOp::Eq | MirBinOp::Le | MirBinOp::Ge | MirBinOp::ULe | MirBinOp::UGe => {
                        inst = MirInst::ConstBool(dst, true);
                        changed = true;
                    }
                    MirBinOp::Ne | MirBinOp::Lt | MirBinOp::Gt | MirBinOp::ULt | MirBinOp::UGt => {
                        inst = MirInst::ConstBool(dst, false);
                        changed = true;
                    }
                    MirBinOp::ISub | MirBinOp::BitXor => {
                        inst = MirInst::ConstInt(dst, 0);
                        changed = true;
                    }
                    _ => {}
                }
            }
            new_insts.push(inst);
        }
        bb.insts = new_insts;
        if !repl.is_empty() {
            rewrite_term_uses(&mut bb.term, &repl);
        }
    }
    changed
}

/// 3. Loop-Invariant Code Motion (LICM): hoist pure invariant computations out of natural loops.
pub fn licm(f: &mut MirFunction) -> bool {
    if f.blocks.len() < 2 {
        return false;
    }
    let addr_taken = addr_taken_locals(f);
    let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, bb) in f.blocks.iter().enumerate() {
        id_to_idx.insert(bb.id, i);
    }
    let (reachable, idom) = compute_idom(f);

    // Build reverse edges for natural loop body discovery
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); f.blocks.len()];
    for (u, &is_reach) in reachable.iter().enumerate() {
        if !is_reach {
            continue;
        }
        for succ_id in term_successors(&f.blocks[u].term) {
            if let Some(&v) = id_to_idx.get(&succ_id) {
                preds[v].push(u);
            }
        }
    }

    // Group natural loops by header index (skip entry block 0 as header)
    let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (u, &is_reach) in reachable.iter().enumerate() {
        if !is_reach {
            continue;
        }
        for succ_id in term_successors(&f.blocks[u].term) {
            if let Some(&hdr) = id_to_idx.get(&succ_id)
                && hdr != 0
                && idom_dominates(&idom, hdr, u)
            {
                let body = loops.entry(hdr).or_default();
                body.insert(hdr);
                let mut q = VecDeque::new();
                if body.insert(u) {
                    q.push_back(u);
                }
                while let Some(cur) = q.pop_front() {
                    for &p in &preds[cur] {
                        if reachable[p] && body.insert(p) {
                            q.push_back(p);
                        }
                    }
                }
            }
        }
    }

    if loops.is_empty() {
        return false;
    }

    // Process one loop per call (caller iterates) so block indices stay fresh and simple.
    for (hdr, body) in loops {
        let outside_preds: Vec<usize> = preds
            .get(hdr)
            .into_iter()
            .flatten()
            .copied()
            .filter(|p| !body.contains(p))
            .collect();
        if outside_preds.is_empty() {
            continue;
        }

        // Collect all locals mutated inside the loop and all VRegs defined inside the loop
        let mut loop_mutated: BTreeSet<LocalId> = addr_taken.clone();
        let mut loop_defs: BTreeSet<VReg> = BTreeSet::new();
        for &bi in &body {
            for inst in &f.blocks[bi].insts {
                if let MirInst::StoreLocal(lid, _) = inst {
                    loop_mutated.insert(*lid);
                }
                if let Some(d) = inst_def(inst) {
                    loop_defs.insert(d);
                }
            }
        }

        // Iteratively discover loop-invariant instructions in topological order
        let mut hoisted_vregs: BTreeSet<VReg> = BTreeSet::new();
        let mut hoisted_sites: Vec<(usize, usize)> = Vec::new();
        let mut hoisted_set: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut body_sorted: Vec<usize> = body.iter().copied().collect();
        // Visit header first, then remaining loop blocks in RPO/index order
        body_sorted.sort_by_key(|&b| if b == hdr { 0 } else { b + 1 });

        for _ in 0..4 {
            let mut found_any = false;
            for &bi in &body_sorted {
                // Only hoist from blocks that are executed on loop entry (`bi == hdr`) or
                // pure non-trapping instructions whose operands are invariant.
                for (ii, inst) in f.blocks[bi].insts.iter().enumerate() {
                    if hoisted_set.contains(&(bi, ii)) {
                        continue;
                    }
                    let Some(dst) = inst_def(inst) else {
                        continue;
                    };
                    let pure_invariant_kind = match inst {
                        MirInst::ConstInt(_, _)
                        | MirInst::ConstFloat(_, _)
                        | MirInst::ConstBool(_, _) => true,
                        MirInst::LoadLocal(_, lid) => {
                            !loop_mutated.contains(lid) && is_scalar_local(f, *lid)
                        }
                        MirInst::SliceLen(_, lid) => !loop_mutated.contains(lid),
                        MirInst::BinOp(_, op, _, _) => !is_trapping_binop(*op),
                        MirInst::UnaryOp(_, _, _)
                        | MirInst::CastIntToFloat(_, _)
                        | MirInst::CastFloatToInt(_, _)
                        | MirInst::F64ToBits(_, _)
                        | MirInst::I64ToF64Bits(_, _) => true,
                        _ => false,
                    };
                    if !pure_invariant_kind {
                        continue;
                    }
                    let mut all_uses_outside = true;
                    visit_inst_uses(inst, &mut |u| {
                        if loop_defs.contains(&u) && !hoisted_vregs.contains(&u) {
                            all_uses_outside = false;
                        }
                    });
                    if all_uses_outside {
                        hoisted_vregs.insert(dst);
                        hoisted_set.insert((bi, ii));
                        hoisted_sites.push((bi, ii));
                        found_any = true;
                    }
                }
            }
            if !found_any {
                break;
            }
        }

        if hoisted_sites.is_empty() {
            continue;
        }

        // Collect the hoisted instructions in exact discovery (topological) order
        let mut pre_insts = Vec::with_capacity(hoisted_sites.len());
        let mut remove_per_block: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &(bi, ii) in &hoisted_sites {
            pre_insts.push(f.blocks[bi].insts[ii].clone());
            remove_per_block.entry(bi).or_default().insert(ii);
        }
        for (bi, idxs) in remove_per_block {
            let mut kept = Vec::with_capacity(f.blocks[bi].insts.len());
            for (ii, inst) in f.blocks[bi].insts.drain(..).enumerate() {
                if !idxs.contains(&ii) {
                    kept.push(inst);
                }
            }
            f.blocks[bi].insts = kept;
        }

        // Create preheader block and redirect all outside predecessors of `hdr` -> `pre_id`
        let hdr_id = f.blocks[hdr].id;
        let pre_id = BlockId(max_block_id(f));
        for &op in &outside_preds {
            redirect_terminator(&mut f.blocks[op].term, hdr_id, pre_id);
        }
        f.blocks.push(BasicBlock {
            id: pre_id,
            insts: pre_insts,
            term: Terminator::Jump(hdr_id),
        });
        return true;
    }

    false
}

fn redirect_terminator(term: &mut Terminator, from: BlockId, to: BlockId) {
    match term {
        Terminator::Jump(t) => {
            if *t == from {
                *t = to;
            }
        }
        Terminator::Branch {
            then_bb, else_bb, ..
        } => {
            if *then_bb == from {
                *then_bb = to;
            }
            if *else_bb == from {
                *else_bb = to;
            }
        }
        Terminator::SwitchInt {
            targets, otherwise, ..
        } => {
            for (_, b) in targets {
                if *b == from {
                    *b = to;
                }
            }
            if *otherwise == from {
                *otherwise = to;
            }
        }
        Terminator::Return(_) => {}
    }
}

/// 4. Global Dead Code Elimination: drop pure instructions whose destination VReg is never used.
pub fn dce(f: &mut MirFunction) -> bool {
    let mut any_changed = false;
    loop {
        let mut used: BTreeSet<VReg> = BTreeSet::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                visit_inst_uses(inst, &mut |u| {
                    used.insert(u);
                });
            }
            visit_term_uses(&bb.term, &mut |u| {
                used.insert(u);
            });
        }
        let mut removed = false;
        for bb in &mut f.blocks {
            let before = bb.insts.len();
            bb.insts.retain(|inst| {
                let removable_pure = match inst {
                    MirInst::ConstInt(d, _)
                    | MirInst::ConstFloat(d, _)
                    | MirInst::ConstBool(d, _)
                    | MirInst::ConstStr(d, _)
                    | MirInst::FnAddr(d, _)
                    | MirInst::LoadLocal(d, _)
                    | MirInst::UnaryOp(d, _, _)
                    | MirInst::CastIntToFloat(d, _)
                    | MirInst::CastFloatToInt(d, _)
                    | MirInst::F64ToBits(d, _)
                    | MirInst::I64ToF64Bits(d, _)
                    | MirInst::Sqrt(d, _)
                    | MirInst::Fabs(d, _)
                    | MirInst::SimdSplatF64(d, _)
                    | MirInst::SimdSplatI64(d, _)
                    | MirInst::SimdLoadF64x2 { dst: d, .. }
                    | MirInst::SimdLoadI64x2 { dst: d, .. }
                    | MirInst::SimdBinOp(d, _, _, _)
                    | MirInst::SimdReduceAddF64(d, _)
                    | MirInst::SimdReduceAddI64(d, _)
                    | MirInst::SliceLen(d, _)
                    | MirInst::BitStructFieldLoad { dst: d, .. }
                    | MirInst::StructField { dst: d, .. } => Some(*d),
                    MirInst::BinOp(d, op, _, _) if !is_trapping_binop(*op) => Some(*d),
                    _ => None,
                };
                if let Some(d) = removable_pure {
                    used.contains(&d)
                } else {
                    true
                }
            });
            if bb.insts.len() < before {
                removed = true;
                any_changed = true;
            }
        }
        if !removed {
            break;
        }
    }
    any_changed
}

/// 5. Safe 4x Counted-Loop Unrolling for tight single-block scalar loops (`iv < limit`, `iv += 1`).
///
/// Uses an overflow-free guard (`limit >= 4 && iv <= limit - 4`) before entering the 4x unrolled
/// body and falls through to the original scalar loop for the remaining 0..3 iterations (and any
/// boundary values near `i64::MIN`/`i64::MAX`).
pub fn unroll_small_counted_loops(f: &mut MirFunction) -> bool {
    if f.blocks.len() < 3 {
        return false;
    }
    let addr_taken = addr_taken_locals(f);
    let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, bb) in f.blocks.iter().enumerate() {
        id_to_idx.insert(bb.id, i);
    }
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, bb) in f.blocks.iter().enumerate() {
        for s in term_successors(&bb.term) {
            if let Some(&v) = id_to_idx.get(&s) {
                preds.entry(v).or_default().push(u);
            }
        }
    }

    // Collect function-wide SSA constants so LICM-hoisted constants are recognized in header/body
    let mut all_const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut all_mutated_locals: BTreeSet<LocalId> = addr_taken.clone();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match *inst {
                MirInst::ConstInt(d, c) => {
                    all_const_ints.insert(d, c);
                }
                MirInst::StoreLocal(lid, _) => {
                    all_mutated_locals.insert(lid);
                }
                _ => {}
            }
        }
    }
    let mut all_immut_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::LoadLocal(d, lid) = *inst
                && !all_mutated_locals.contains(&lid)
            {
                all_immut_loads.insert(d, lid);
            }
        }
    }

    // Match pattern:
    //   head_bb:
    //     LoadLocal(v_iv, iv_lid)
    //     LoadLocal(v_lim, lim_lid)   // or ConstInt(v_lim, c) (inline or LICM-hoisted)
    //     BinOp(v_cmp, Lt, v_iv, v_lim)
    //     Branch { cond: v_cmp, then_bb: body_id, else_bb: exit_id }
    //   body_bb (sole pred = head_bb, term = Jump(head_id), insts <= 20, pure + StoreLocal):
    //     increments `iv_lid` by +1 exactly once, does not mutate `lim_lid`, no calls/prints/asserts.
    let mut candidate: Option<(usize, usize, LocalId, LimitSpec)> = None;
    for (hi, hbb) in f.blocks.iter().enumerate() {
        if hi == 0 || hbb.insts.len() > 4 {
            continue;
        }
        let Terminator::Branch {
            cond,
            then_bb: body_id,
            ..
        } = hbb.term
        else {
            continue;
        };
        let Some(&bi) = id_to_idx.get(&body_id) else {
            continue;
        };
        if bi == hi || f.blocks[bi].insts.is_empty() || f.blocks[bi].insts.len() > 20 {
            continue;
        }
        if !matches!(f.blocks[bi].term, Terminator::Jump(t) if t == hbb.id) {
            continue;
        }
        if preds.get(&bi).is_none_or(|ps| ps.len() != 1 || ps[0] != hi) {
            continue;
        }
        let outside_preds: Vec<usize> = preds
            .get(&hi)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&p| p != bi)
            .collect();
        if outside_preds.is_empty() {
            continue;
        }
        // Check header computes `iv < lim`
        let Some((iv_lid, lim_spec)) =
            match_lt_header(hbb, cond, f, &addr_taken, &all_const_ints, &all_immut_loads)
        else {
            continue;
        };
        // Check body is safe to clone 4x and does not mutate `lim_lid`
        if !body_is_unrollable(
            &f.blocks[bi],
            iv_lid,
            &lim_spec,
            &addr_taken,
            &all_const_ints,
            f,
        ) {
            continue;
        }
        // Also ensure no VReg defined in `head_bb` or `body_bb` escapes to another block
        if block_vregs_escape(f, hi) || block_vregs_escape(f, bi) {
            continue;
        }
        candidate = Some((hi, bi, iv_lid, lim_spec));
        break;
    }

    let Some((hi, bi, iv_lid, lim_spec)) = candidate else {
        return false;
    };

    let head_id = f.blocks[hi].id;
    let body_insts = f.blocks[bi].insts.clone();
    let outside_preds: Vec<usize> = preds
        .get(&hi)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&p| p != bi)
        .collect();

    let mut next_vreg = max_vreg(f);
    let mut next_bb = max_block_id(f);
    let mut nv = || {
        let v = VReg(next_vreg);
        next_vreg += 1;
        v
    };

    let guard_bb_id = BlockId(next_bb);
    next_bb += 1;
    let uhead_bb_id = BlockId(next_bb);
    next_bb += 1;
    let ubody_bb_id = BlockId(next_bb);

    // `guard_bb`: check `limit >= 4` (so `limit - 4` cannot underflow i64!) -> Jump to `uhead_bb` else `head_id`
    let mut guard_insts = Vec::new();
    let lim_v = match lim_spec {
        LimitSpec::Const(c) => {
            let v = nv();
            guard_insts.push(MirInst::ConstInt(v, c));
            v
        }
        LimitSpec::Local(lid) => {
            let v = nv();
            guard_insts.push(MirInst::LoadLocal(v, lid));
            v
        }
    };
    let c4 = nv();
    let ok_lim = nv();
    guard_insts.push(MirInst::ConstInt(c4, 4));
    guard_insts.push(MirInst::BinOp(ok_lim, MirBinOp::Ge, lim_v, c4));

    // `uhead_bb`: check `iv <= lim - 4` -> `ubody_bb` else `head_id` (scalar epilogue)
    let mut uhead_insts = Vec::new();
    let u_iv = nv();
    let u_lim = match lim_spec {
        LimitSpec::Const(c) => {
            let v = nv();
            uhead_insts.push(MirInst::ConstInt(v, c - 4));
            v
        }
        LimitSpec::Local(lid) => {
            let raw = nv();
            let four = nv();
            let sub = nv();
            uhead_insts.push(MirInst::LoadLocal(raw, lid));
            uhead_insts.push(MirInst::ConstInt(four, 4));
            uhead_insts.push(MirInst::BinOp(sub, MirBinOp::ISub, raw, four));
            sub
        }
    };
    let u_cmp = nv();
    uhead_insts.push(MirInst::LoadLocal(u_iv, iv_lid));
    uhead_insts.push(MirInst::BinOp(u_cmp, MirBinOp::Le, u_iv, u_lim));

    // `ubody_bb`: 4 cloned copies of `body_insts` with fresh VRegs for body-defined VRegs
    // (preserving any VRegs defined outside the loop, e.g. hoisted by LICM).
    let mut body_defs: BTreeSet<VReg> = BTreeSet::new();
    for inst in &body_insts {
        if let Some(d) = inst_def(inst) {
            body_defs.insert(d);
        }
    }
    let mut ubody_insts = Vec::with_capacity(body_insts.len() * 4);
    for _ in 0..4 {
        let mut vmap: BTreeMap<VReg, VReg> = BTreeMap::new();
        for inst in &body_insts {
            ubody_insts.push(clone_inst_fresh_vregs(
                inst,
                &body_defs,
                &mut vmap,
                &mut next_vreg,
            ));
        }
    }

    for op in outside_preds {
        redirect_terminator(&mut f.blocks[op].term, head_id, guard_bb_id);
    }

    f.blocks.push(BasicBlock {
        id: guard_bb_id,
        insts: guard_insts,
        term: Terminator::Branch {
            cond: ok_lim,
            then_bb: uhead_bb_id,
            else_bb: head_id,
        },
    });
    f.blocks.push(BasicBlock {
        id: uhead_bb_id,
        insts: uhead_insts,
        term: Terminator::Branch {
            cond: u_cmp,
            then_bb: ubody_bb_id,
            else_bb: head_id,
        },
    });
    f.blocks.push(BasicBlock {
        id: ubody_bb_id,
        insts: ubody_insts,
        term: Terminator::Jump(uhead_bb_id),
    });
    true
}

#[derive(Debug, Clone, Copy)]
enum LimitSpec {
    Const(i64),
    Local(LocalId),
}

fn match_lt_header(
    hbb: &BasicBlock,
    cond: VReg,
    f: &MirFunction,
    addr_taken: &BTreeSet<LocalId>,
    all_const_ints: &BTreeMap<VReg, i64>,
    all_immut_loads: &BTreeMap<VReg, LocalId>,
) -> Option<(LocalId, LimitSpec)> {
    let mut local_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut const_ints: BTreeMap<VReg, i64> = all_const_ints.clone();
    let mut cmp_pair: Option<(VReg, VReg)> = None;
    for inst in &hbb.insts {
        match *inst {
            MirInst::LoadLocal(d, lid) => {
                local_loads.insert(d, lid);
            }
            MirInst::ConstInt(d, c) => {
                const_ints.insert(d, c);
            }
            MirInst::BinOp(d, MirBinOp::Lt | MirBinOp::ULt, a, b) if d == cond => {
                cmp_pair = Some((a, b));
            }
            _ => return None,
        }
    }
    let (lhs, rhs) = cmp_pair?;
    let iv_lid = *local_loads.get(&lhs)?;
    if addr_taken.contains(&iv_lid)
        || f.locals.get(iv_lid.0 as usize).map(|l| &l.ty) != Some(&MirType::I64)
    {
        return None;
    }
    if let Some(&c) = const_ints.get(&rhs) {
        if c >= 4 {
            return Some((iv_lid, LimitSpec::Const(c)));
        }
        return None;
    }
    if let Some(&lim_lid) = local_loads.get(&rhs).or_else(|| all_immut_loads.get(&rhs))
        && lim_lid != iv_lid
        && !addr_taken.contains(&lim_lid)
        && f.locals.get(lim_lid.0 as usize).map(|l| &l.ty) == Some(&MirType::I64)
    {
        return Some((iv_lid, LimitSpec::Local(lim_lid)));
    }
    None
}

fn body_is_unrollable(
    bbb: &BasicBlock,
    iv_lid: LocalId,
    lim_spec: &LimitSpec,
    addr_taken: &BTreeSet<LocalId>,
    all_const_ints: &BTreeMap<VReg, i64>,
    f: &MirFunction,
) -> bool {
    let mut iv_stores = 0usize;
    let mut iv_loads: BTreeSet<VReg> = BTreeSet::new();
    let mut const_ones: BTreeSet<VReg> = all_const_ints
        .iter()
        .filter_map(|(&v, &c)| if c == 1 { Some(v) } else { None })
        .collect();
    let mut iv_inc_vregs: BTreeSet<VReg> = BTreeSet::new();

    for inst in &bbb.insts {
        match inst {
            MirInst::ConstInt(d, c) => {
                if *c == 1 {
                    const_ones.insert(*d);
                }
            }
            MirInst::ConstFloat(_, _)
            | MirInst::ConstBool(_, _)
            | MirInst::UnaryOp(_, _, _)
            | MirInst::CastIntToFloat(_, _)
            | MirInst::CastFloatToInt(_, _)
            | MirInst::F64ToBits(_, _)
            | MirInst::I64ToF64Bits(_, _)
            | MirInst::Sqrt(_, _)
            | MirInst::Fabs(_, _)
            | MirInst::ConstArrayLoad { .. }
            | MirInst::SliceLen(_, _)
            | MirInst::SliceLoad { .. }
            | MirInst::BitStructFieldLoad { .. } => {}
            MirInst::LoadLocal(d, lid) => {
                if addr_taken.contains(lid) {
                    return false;
                }
                if *lid == iv_lid {
                    iv_loads.insert(*d);
                }
            }
            MirInst::BinOp(d, op, a, b) => {
                if matches!(op, MirBinOp::IAdd | MirBinOp::IAddNsw)
                    && ((iv_loads.contains(a) && const_ones.contains(b))
                        || (iv_loads.contains(b) && const_ones.contains(a)))
                {
                    iv_inc_vregs.insert(*d);
                }
            }
            MirInst::StoreLocal(lid, v) => {
                if addr_taken.contains(lid) || !is_scalar_local(f, *lid) {
                    return false;
                }
                if let LimitSpec::Local(lim_lid) = lim_spec
                    && lid == lim_lid
                {
                    return false;
                }
                if *lid == iv_lid {
                    if !iv_inc_vregs.contains(v) {
                        return false;
                    }
                    iv_stores += 1;
                }
            }
            _ => return false,
        }
    }
    iv_stores == 1
}

fn block_vregs_escape(f: &MirFunction, bi: usize) -> bool {
    let mut defs = BTreeSet::new();
    for inst in &f.blocks[bi].insts {
        if let Some(d) = inst_def(inst) {
            defs.insert(d);
        }
    }
    for (oi, obb) in f.blocks.iter().enumerate() {
        if oi == bi {
            continue;
        }
        let mut used = false;
        for inst in &obb.insts {
            visit_inst_uses(inst, &mut |u| {
                if defs.contains(&u) {
                    used = true;
                }
            });
        }
        visit_term_uses(&obb.term, &mut |u| {
            if defs.contains(&u) {
                used = true;
            }
        });
        if used {
            return true;
        }
    }
    false
}

fn clone_inst_fresh_vregs(
    inst: &MirInst,
    body_defs: &BTreeSet<VReg>,
    vmap: &mut BTreeMap<VReg, VReg>,
    next_vreg: &mut u32,
) -> MirInst {
    let mut rv = |v: VReg| -> VReg {
        if !body_defs.contains(&v) {
            return v;
        }
        *vmap.entry(v).or_insert_with(|| {
            let id = VReg(*next_vreg);
            *next_vreg += 1;
            id
        })
    };
    match inst {
        MirInst::ConstInt(d, c) => MirInst::ConstInt(rv(*d), *c),
        MirInst::ConstFloat(d, c) => MirInst::ConstFloat(rv(*d), *c),
        MirInst::ConstBool(d, b) => MirInst::ConstBool(rv(*d), *b),
        MirInst::LoadLocal(d, l) => MirInst::LoadLocal(rv(*d), *l),
        MirInst::StoreLocal(l, s) => MirInst::StoreLocal(*l, rv(*s)),
        MirInst::BinOp(d, op, a, b) => MirInst::BinOp(rv(*d), *op, rv(*a), rv(*b)),
        MirInst::UnaryOp(d, op, s) => MirInst::UnaryOp(rv(*d), *op, rv(*s)),
        MirInst::CastIntToFloat(d, s) => MirInst::CastIntToFloat(rv(*d), rv(*s)),
        MirInst::CastFloatToInt(d, s) => MirInst::CastFloatToInt(rv(*d), rv(*s)),
        MirInst::F64ToBits(d, s) => MirInst::F64ToBits(rv(*d), rv(*s)),
        MirInst::I64ToF64Bits(d, s) => MirInst::I64ToF64Bits(rv(*d), rv(*s)),
        MirInst::Sqrt(d, s) => MirInst::Sqrt(rv(*d), rv(*s)),
        MirInst::Fabs(d, s) => MirInst::Fabs(rv(*d), rv(*s)),
        MirInst::SliceLen(d, l) => MirInst::SliceLen(rv(*d), *l),
        MirInst::SliceLoad {
            dst,
            slice,
            idx,
            elem_ty,
            bounds_elided,
        } => MirInst::SliceLoad {
            dst: rv(*dst),
            slice: *slice,
            idx: rv(*idx),
            elem_ty: elem_ty.clone(),
            bounds_elided: *bounds_elided,
        },
        MirInst::SliceStore {
            slice,
            idx,
            val,
            elem_ty,
            bounds_elided,
        } => MirInst::SliceStore {
            slice: *slice,
            idx: rv(*idx),
            val: rv(*val),
            elem_ty: elem_ty.clone(),
            bounds_elided: *bounds_elided,
        },
        MirInst::BitStructFieldLoad {
            dst,
            base_ptr,
            byte_offset,
            byte_size,
            big_endian,
        } => MirInst::BitStructFieldLoad {
            dst: rv(*dst),
            base_ptr: rv(*base_ptr),
            byte_offset: *byte_offset,
            byte_size: *byte_size,
            big_endian: *big_endian,
        },
        MirInst::ConstArrayLoad { dst, name, idx } => MirInst::ConstArrayLoad {
            dst: rv(*dst),
            name: name.clone(),
            idx: rv(*idx),
        },
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Copy)]
enum ReductionKind {
    DotF64 {
        slice_a: LocalId,
        slice_b: LocalId,
        acc_lid: LocalId,
    },
    SumF64 {
        slice_a: LocalId,
        acc_lid: LocalId,
    },
    SumI64 {
        slice_a: LocalId,
        acc_lid: LocalId,
    },
}

/// Tier-1 MIR Auto-Vectorizer: transforms counted bounds-elided `Slice<f64>` / `Slice<i64>`
/// reduction loops (`dot_product`, `sum_slice`) into 4-wide dual-accumulator 128-bit SIMD loops
/// (`F64x2` / `I64x2`) with an overflow-free scalar tail epilogue.
pub fn vectorize_slice_reductions(f: &mut MirFunction) -> bool {
    if f.blocks.len() < 3 {
        return false;
    }
    let addr_taken = addr_taken_locals(f);
    let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, bb) in f.blocks.iter().enumerate() {
        id_to_idx.insert(bb.id, i);
    }
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (u, bb) in f.blocks.iter().enumerate() {
        for s in term_successors(&bb.term) {
            if let Some(&v) = id_to_idx.get(&s) {
                preds.entry(v).or_default().push(u);
            }
        }
    }

    let mut all_const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut all_mutated_locals: BTreeSet<LocalId> = addr_taken.clone();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match *inst {
                MirInst::ConstInt(d, c) => {
                    all_const_ints.insert(d, c);
                }
                MirInst::StoreLocal(lid, _) => {
                    all_mutated_locals.insert(lid);
                }
                _ => {}
            }
        }
    }
    let mut all_immut_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut all_slice_lens: BTreeMap<VReg, LocalId> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match *inst {
                MirInst::LoadLocal(d, lid) if !all_mutated_locals.contains(&lid) => {
                    all_immut_loads.insert(d, lid);
                }
                MirInst::SliceLen(d, lid) if !all_mutated_locals.contains(&lid) => {
                    all_slice_lens.insert(d, lid);
                }
                _ => {}
            }
        }
    }

    let mut found: Option<(usize, usize, LocalId, VecLimit, ReductionKind)> = None;
    for (hi, hbb) in f.blocks.iter().enumerate() {
        if hi == 0 || hbb.insts.len() > 5 {
            continue;
        }
        let Terminator::Branch {
            cond,
            then_bb: body_id,
            ..
        } = hbb.term
        else {
            continue;
        };
        let Some(&bi) = id_to_idx.get(&body_id) else {
            continue;
        };
        if bi == hi || f.blocks[bi].insts.is_empty() || f.blocks[bi].insts.len() > 16 {
            continue;
        }
        if !matches!(f.blocks[bi].term, Terminator::Jump(t) if t == hbb.id) {
            continue;
        }
        if preds.get(&bi).is_none_or(|ps| ps.len() != 1 || ps[0] != hi) {
            continue;
        }
        let outside_preds: Vec<usize> = preds
            .get(&hi)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&p| p != bi)
            .collect();
        if outside_preds.is_empty() {
            continue;
        }
        let Some((iv_lid, vec_lim)) = match_vec_header(
            hbb,
            cond,
            f,
            &addr_taken,
            &all_const_ints,
            &all_immut_loads,
            &all_slice_lens,
        ) else {
            continue;
        };
        if block_vregs_escape(f, hi) || block_vregs_escape(f, bi) {
            continue;
        }
        if let Some(red) =
            match_reduction_body(&f.blocks[bi], iv_lid, &addr_taken, &all_const_ints, f)
        {
            found = Some((hi, bi, iv_lid, vec_lim, red));
            break;
        }
    }

    let Some((hi, bi, iv_lid, vec_lim, red)) = found else {
        return false;
    };

    let head_id = f.blocks[hi].id;
    let outside_preds: Vec<usize> = preds
        .get(&hi)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&p| p != bi)
        .collect();

    let mut next_vreg = max_vreg(f);
    let mut next_bb = max_block_id(f);
    let mut nv = || {
        let v = VReg(next_vreg);
        next_vreg += 1;
        v
    };

    let vec_ty = match red {
        ReductionKind::DotF64 { .. } | ReductionKind::SumF64 { .. } => MirType::F64x2,
        ReductionKind::SumI64 { .. } => MirType::I64x2,
    };
    let acc0_lid = LocalId(f.locals.len() as u32);
    f.locals.push(MirLocal {
        id: acc0_lid,
        name: format!("__simd_acc0_{}", acc0_lid.0),
        ty: vec_ty.clone(),
        mutable: true,
        is_inout_ptr: false,
    });
    let acc1_lid = LocalId(f.locals.len() as u32);
    f.locals.push(MirLocal {
        id: acc1_lid,
        name: format!("__simd_acc1_{}", acc1_lid.0),
        ty: vec_ty,
        mutable: true,
        is_inout_ptr: false,
    });

    let guard_bb = BlockId(next_bb);
    next_bb += 1;
    let init_bb = BlockId(next_bb);
    next_bb += 1;
    let vhead_bb = BlockId(next_bb);
    next_bb += 1;
    let vbody_bb = BlockId(next_bb);
    next_bb += 1;
    let vepi_bb = BlockId(next_bb);

    let emit_lim = |insts: &mut Vec<MirInst>, nv: &mut dyn FnMut() -> VReg| -> VReg {
        let v = nv();
        match vec_lim {
            VecLimit::Const(c) => insts.push(MirInst::ConstInt(v, c)),
            VecLimit::Local(lid) => insts.push(MirInst::LoadLocal(v, lid)),
            VecLimit::SliceLen(lid) => insts.push(MirInst::SliceLen(v, lid)),
        }
        v
    };

    // guard_bb: `limit >= 4` -> `init_bb` else `head_id`
    let mut guard_insts = Vec::new();
    let lim_g = emit_lim(&mut guard_insts, &mut nv);
    let c4_g = nv();
    let ok_g = nv();
    guard_insts.push(MirInst::ConstInt(c4_g, 4));
    guard_insts.push(MirInst::BinOp(ok_g, MirBinOp::Ge, lim_g, c4_g));

    // init_bb: zero dual 128-bit accumulators
    let mut init_insts = Vec::new();
    let z_vec = nv();
    match red {
        ReductionKind::DotF64 { .. } | ReductionKind::SumF64 { .. } => {
            let z = nv();
            init_insts.push(MirInst::ConstFloat(z, 0.0));
            init_insts.push(MirInst::SimdSplatF64(z_vec, z));
        }
        ReductionKind::SumI64 { .. } => {
            let z = nv();
            init_insts.push(MirInst::ConstInt(z, 0));
            init_insts.push(MirInst::SimdSplatI64(z_vec, z));
        }
    }
    init_insts.push(MirInst::StoreLocal(acc0_lid, z_vec));
    init_insts.push(MirInst::StoreLocal(acc1_lid, z_vec));

    // vhead_bb: `iv <= limit - 4` -> `vbody_bb` else `vepi_bb`
    let mut vhead_insts = Vec::new();
    let v_iv = nv();
    let v_lim = emit_lim(&mut vhead_insts, &mut nv);
    let v_c4 = nv();
    let v_bound = nv();
    let v_cmp = nv();
    vhead_insts.push(MirInst::LoadLocal(v_iv, iv_lid));
    vhead_insts.push(MirInst::ConstInt(v_c4, 4));
    vhead_insts.push(MirInst::BinOp(v_bound, MirBinOp::ISub, v_lim, v_c4));
    vhead_insts.push(MirInst::BinOp(v_cmp, MirBinOp::Le, v_iv, v_bound));

    // vbody_bb: 4-wide (2 x 128-bit) dual-accumulator SIMD body
    let mut vbody_insts = Vec::new();
    let bi_iv = nv();
    let bi_c2 = nv();
    let bi_iv2 = nv();
    let bi_c4 = nv();
    let bi_iv4 = nv();
    let cur_a0 = nv();
    let cur_a1 = nv();
    vbody_insts.push(MirInst::LoadLocal(bi_iv, iv_lid));
    vbody_insts.push(MirInst::ConstInt(bi_c2, 2));
    vbody_insts.push(MirInst::BinOp(bi_iv2, MirBinOp::IAddNsw, bi_iv, bi_c2));
    vbody_insts.push(MirInst::LoadLocal(cur_a0, acc0_lid));
    vbody_insts.push(MirInst::LoadLocal(cur_a1, acc1_lid));

    match red {
        ReductionKind::DotF64 {
            slice_a, slice_b, ..
        } => {
            let va0 = nv();
            let vb0 = nv();
            let vp0 = nv();
            let na0 = nv();
            let va1 = nv();
            let vb1 = nv();
            let vp1 = nv();
            let na1 = nv();
            vbody_insts.push(MirInst::SimdLoadF64x2 {
                dst: va0,
                slice: slice_a,
                idx: bi_iv,
            });
            vbody_insts.push(MirInst::SimdLoadF64x2 {
                dst: vb0,
                slice: slice_b,
                idx: bi_iv,
            });
            vbody_insts.push(MirInst::SimdBinOp(vp0, MirSimdOp::F64x2Mul, va0, vb0));
            vbody_insts.push(MirInst::SimdBinOp(na0, MirSimdOp::F64x2Add, cur_a0, vp0));
            vbody_insts.push(MirInst::SimdLoadF64x2 {
                dst: va1,
                slice: slice_a,
                idx: bi_iv2,
            });
            vbody_insts.push(MirInst::SimdLoadF64x2 {
                dst: vb1,
                slice: slice_b,
                idx: bi_iv2,
            });
            vbody_insts.push(MirInst::SimdBinOp(vp1, MirSimdOp::F64x2Mul, va1, vb1));
            vbody_insts.push(MirInst::SimdBinOp(na1, MirSimdOp::F64x2Add, cur_a1, vp1));
            vbody_insts.push(MirInst::StoreLocal(acc0_lid, na0));
            vbody_insts.push(MirInst::StoreLocal(acc1_lid, na1));
        }
        ReductionKind::SumF64 { slice_a, .. } => {
            let va0 = nv();
            let na0 = nv();
            let va1 = nv();
            let na1 = nv();
            vbody_insts.push(MirInst::SimdLoadF64x2 {
                dst: va0,
                slice: slice_a,
                idx: bi_iv,
            });
            vbody_insts.push(MirInst::SimdBinOp(na0, MirSimdOp::F64x2Add, cur_a0, va0));
            vbody_insts.push(MirInst::SimdLoadF64x2 {
                dst: va1,
                slice: slice_a,
                idx: bi_iv2,
            });
            vbody_insts.push(MirInst::SimdBinOp(na1, MirSimdOp::F64x2Add, cur_a1, va1));
            vbody_insts.push(MirInst::StoreLocal(acc0_lid, na0));
            vbody_insts.push(MirInst::StoreLocal(acc1_lid, na1));
        }
        ReductionKind::SumI64 { slice_a, .. } => {
            let va0 = nv();
            let na0 = nv();
            let va1 = nv();
            let na1 = nv();
            vbody_insts.push(MirInst::SimdLoadI64x2 {
                dst: va0,
                slice: slice_a,
                idx: bi_iv,
            });
            vbody_insts.push(MirInst::SimdBinOp(na0, MirSimdOp::I64x2Add, cur_a0, va0));
            vbody_insts.push(MirInst::SimdLoadI64x2 {
                dst: va1,
                slice: slice_a,
                idx: bi_iv2,
            });
            vbody_insts.push(MirInst::SimdBinOp(na1, MirSimdOp::I64x2Add, cur_a1, va1));
            vbody_insts.push(MirInst::StoreLocal(acc0_lid, na0));
            vbody_insts.push(MirInst::StoreLocal(acc1_lid, na1));
        }
    }
    vbody_insts.push(MirInst::ConstInt(bi_c4, 4));
    vbody_insts.push(MirInst::BinOp(bi_iv4, MirBinOp::IAddNsw, bi_iv, bi_c4));
    vbody_insts.push(MirInst::StoreLocal(iv_lid, bi_iv4));

    // vepi_bb: horizontally reduce `acc0 + acc1` into scalar `acc_lid`, then jump to scalar tail `head_id`
    let mut vepi_insts = Vec::new();
    let e_a0 = nv();
    let e_a1 = nv();
    let e_sumv = nv();
    let e_red = nv();
    let e_old = nv();
    let e_new = nv();
    vepi_insts.push(MirInst::LoadLocal(e_a0, acc0_lid));
    vepi_insts.push(MirInst::LoadLocal(e_a1, acc1_lid));
    match red {
        ReductionKind::DotF64 { acc_lid, .. } | ReductionKind::SumF64 { acc_lid, .. } => {
            vepi_insts.push(MirInst::SimdBinOp(e_sumv, MirSimdOp::F64x2Add, e_a0, e_a1));
            vepi_insts.push(MirInst::SimdReduceAddF64(e_red, e_sumv));
            vepi_insts.push(MirInst::LoadLocal(e_old, acc_lid));
            vepi_insts.push(MirInst::BinOp(e_new, MirBinOp::FAdd, e_old, e_red));
            vepi_insts.push(MirInst::StoreLocal(acc_lid, e_new));
        }
        ReductionKind::SumI64 { acc_lid, .. } => {
            vepi_insts.push(MirInst::SimdBinOp(e_sumv, MirSimdOp::I64x2Add, e_a0, e_a1));
            vepi_insts.push(MirInst::SimdReduceAddI64(e_red, e_sumv));
            vepi_insts.push(MirInst::LoadLocal(e_old, acc_lid));
            vepi_insts.push(MirInst::BinOp(e_new, MirBinOp::IAdd, e_old, e_red));
            vepi_insts.push(MirInst::StoreLocal(acc_lid, e_new));
        }
    }

    for op in outside_preds {
        redirect_terminator(&mut f.blocks[op].term, head_id, guard_bb);
    }
    f.blocks.push(BasicBlock {
        id: guard_bb,
        insts: guard_insts,
        term: Terminator::Branch {
            cond: ok_g,
            then_bb: init_bb,
            else_bb: head_id,
        },
    });
    f.blocks.push(BasicBlock {
        id: init_bb,
        insts: init_insts,
        term: Terminator::Jump(vhead_bb),
    });
    f.blocks.push(BasicBlock {
        id: vhead_bb,
        insts: vhead_insts,
        term: Terminator::Branch {
            cond: v_cmp,
            then_bb: vbody_bb,
            else_bb: vepi_bb,
        },
    });
    f.blocks.push(BasicBlock {
        id: vbody_bb,
        insts: vbody_insts,
        term: Terminator::Jump(vhead_bb),
    });
    f.blocks.push(BasicBlock {
        id: vepi_bb,
        insts: vepi_insts,
        term: Terminator::Jump(head_id),
    });
    f.simd_vectorizable = true;
    true
}

#[derive(Debug, Clone, Copy)]
enum VecLimit {
    Const(i64),
    Local(LocalId),
    SliceLen(LocalId),
}

fn match_vec_header(
    hbb: &BasicBlock,
    cond: VReg,
    f: &MirFunction,
    addr_taken: &BTreeSet<LocalId>,
    all_const_ints: &BTreeMap<VReg, i64>,
    all_immut_loads: &BTreeMap<VReg, LocalId>,
    all_slice_lens: &BTreeMap<VReg, LocalId>,
) -> Option<(LocalId, VecLimit)> {
    let mut local_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut slice_lens: BTreeMap<VReg, LocalId> = all_slice_lens.clone();
    let mut const_ints: BTreeMap<VReg, i64> = all_const_ints.clone();
    let mut cmp_pair: Option<(VReg, VReg)> = None;
    for inst in &hbb.insts {
        match *inst {
            MirInst::LoadLocal(d, lid) => {
                local_loads.insert(d, lid);
            }
            MirInst::SliceLen(d, lid) => {
                slice_lens.insert(d, lid);
            }
            MirInst::ConstInt(d, c) => {
                const_ints.insert(d, c);
            }
            MirInst::BinOp(d, MirBinOp::Lt | MirBinOp::ULt, a, b) if d == cond => {
                cmp_pair = Some((a, b));
            }
            _ => return None,
        }
    }
    let (lhs, rhs) = cmp_pair?;
    let iv_lid = *local_loads.get(&lhs)?;
    if addr_taken.contains(&iv_lid)
        || !matches!(
            f.locals.get(iv_lid.0 as usize).map(|l| &l.ty),
            Some(MirType::I64 | MirType::U64)
        )
    {
        return None;
    }
    if let Some(&c) = const_ints.get(&rhs) {
        return (c >= 4).then_some((iv_lid, VecLimit::Const(c)));
    }
    if let Some(&sl) = slice_lens.get(&rhs) {
        return Some((iv_lid, VecLimit::SliceLen(sl)));
    }
    if let Some(&lim_lid) = local_loads.get(&rhs).or_else(|| all_immut_loads.get(&rhs))
        && lim_lid != iv_lid
        && !addr_taken.contains(&lim_lid)
        && matches!(
            f.locals.get(lim_lid.0 as usize).map(|l| &l.ty),
            Some(MirType::I64 | MirType::U64)
        )
    {
        return Some((iv_lid, VecLimit::Local(lim_lid)));
    }
    None
}

fn match_reduction_body(
    bbb: &BasicBlock,
    iv_lid: LocalId,
    addr_taken: &BTreeSet<LocalId>,
    all_const_ints: &BTreeMap<VReg, i64>,
    f: &MirFunction,
) -> Option<ReductionKind> {
    let mut iv_loads: BTreeSet<VReg> = BTreeSet::new();
    let mut acc_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut const_ones: BTreeSet<VReg> = all_const_ints
        .iter()
        .filter_map(|(&v, &c)| if c == 1 { Some(v) } else { None })
        .collect();
    let mut iv_inc_vregs: BTreeSet<VReg> = BTreeSet::new();
    let mut slice_f64_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut slice_i64_loads: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut mul_f64_pairs: BTreeMap<VReg, (LocalId, LocalId)> = BTreeMap::new();
    let mut acc_updates: Vec<(LocalId, ReductionKind)> = Vec::new();
    let mut iv_stores = 0usize;
    let mut acc_stores = 0usize;

    for inst in &bbb.insts {
        match inst {
            MirInst::ConstInt(d, c) => {
                if *c == 1 {
                    const_ones.insert(*d);
                }
            }
            MirInst::LoadLocal(d, lid) => {
                if addr_taken.contains(lid) {
                    return None;
                }
                if *lid == iv_lid {
                    iv_loads.insert(*d);
                } else {
                    acc_loads.insert(*d, *lid);
                }
            }
            MirInst::SliceLoad {
                dst,
                slice,
                idx,
                elem_ty,
                bounds_elided,
            } => {
                if !*bounds_elided || !iv_loads.contains(idx) {
                    return None;
                }
                match elem_ty {
                    MirType::F64 => {
                        slice_f64_loads.insert(*dst, *slice);
                    }
                    MirType::I64 | MirType::U64 => {
                        slice_i64_loads.insert(*dst, *slice);
                    }
                    _ => return None,
                }
            }
            MirInst::BinOp(d, MirBinOp::FMul, a, b) => {
                let sa = *slice_f64_loads.get(a)?;
                let sb = *slice_f64_loads.get(b)?;
                mul_f64_pairs.insert(*d, (sa, sb));
            }
            MirInst::BinOp(d, MirBinOp::FAdd, a, b) => {
                let (acc_lid, rhs) = if let Some(&lid) = acc_loads.get(a) {
                    (lid, *b)
                } else if let Some(&lid) = acc_loads.get(b) {
                    (lid, *a)
                } else {
                    return None;
                };
                if f.locals.get(acc_lid.0 as usize).map(|l| &l.ty) != Some(&MirType::F64) {
                    return None;
                }
                if let Some(&(sa, sb)) = mul_f64_pairs.get(&rhs) {
                    acc_updates.push((
                        acc_lid,
                        ReductionKind::DotF64 {
                            slice_a: sa,
                            slice_b: sb,
                            acc_lid,
                        },
                    ));
                    // Remember result VReg -> update index by reusing acc_loads? Wait: verify on StoreLocal!
                    acc_loads.insert(*d, acc_lid);
                } else if let Some(&sa) = slice_f64_loads.get(&rhs) {
                    acc_updates.push((
                        acc_lid,
                        ReductionKind::SumF64 {
                            slice_a: sa,
                            acc_lid,
                        },
                    ));
                    acc_loads.insert(*d, acc_lid);
                } else {
                    return None;
                }
            }
            MirInst::BinOp(d, op @ (MirBinOp::IAdd | MirBinOp::IAddNsw), a, b) => {
                if (iv_loads.contains(a) && const_ones.contains(b))
                    || (iv_loads.contains(b) && const_ones.contains(a))
                {
                    iv_inc_vregs.insert(*d);
                } else {
                    let (acc_lid, rhs) = if let Some(&lid) = acc_loads.get(a) {
                        (lid, *b)
                    } else if let Some(&lid) = acc_loads.get(b) {
                        (lid, *a)
                    } else {
                        return None;
                    };
                    if !matches!(
                        f.locals.get(acc_lid.0 as usize).map(|l| &l.ty),
                        Some(MirType::I64 | MirType::U64)
                    ) {
                        return None;
                    }
                    let sa = *slice_i64_loads.get(&rhs)?;
                    let _ = op;
                    acc_updates.push((
                        acc_lid,
                        ReductionKind::SumI64 {
                            slice_a: sa,
                            acc_lid,
                        },
                    ));
                    acc_loads.insert(*d, acc_lid);
                }
            }
            MirInst::StoreLocal(lid, v) => {
                if *lid == iv_lid {
                    if !iv_inc_vregs.contains(v) {
                        return None;
                    }
                    iv_stores += 1;
                } else if acc_loads.get(v) == Some(lid) {
                    acc_stores += 1;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }

    if iv_stores == 1 && acc_stores == 1 && acc_updates.len() == 1 {
        Some(acc_updates[0].1)
    } else {
        None
    }
}
