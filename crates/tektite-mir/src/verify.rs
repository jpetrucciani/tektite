#![forbid(unsafe_code)]

//! Structural SSA/CFG verifier for Tektite MIR (`tektite-mir`).
//!
//! Checks after lowering and after optimization passes:
//! 1. Non-empty CFG with unique `BlockId`s and valid terminator targets.
//! 2. All `LocalId`s in bounds of `func.locals`.
//! 3. Strict single-definition SSA invariant for every `VReg`.
//! 4. Dominance invariant: every `VReg` used in a reachable block is defined
//!    earlier in the same block or in a strictly dominating block.

use crate::{BasicBlock, BlockId, LocalId, MirFunction, MirInst, MirModule, Terminator, VReg};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    pub function: String,
    pub message: String,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MIR verify error in `{}`: {}",
            self.function, self.message
        )
    }
}

/// Compute reachability and immediate dominators (`idom`) for all blocks in `func` in $O(B)$
/// time using the Cooper-Harvey-Kennedy iterative dominator algorithm.
///
/// For any reachable block `b`: `reachable[b] == true`, `idom[0] == 0`, and `idom[b]` is `b`'s
/// immediate dominator block index. For unreachable blocks: `reachable[b] == false`, `idom[b] == usize::MAX`.
#[must_use]
pub fn compute_idom(func: &MirFunction) -> (Vec<bool>, Vec<usize>) {
    let n = func.blocks.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, bb) in func.blocks.iter().enumerate() {
        id_to_idx.insert(bb.id, i);
    }

    // Iterative DFS to build reverse postorder (RPO) and predecessor lists for reachable blocks.
    let mut visited = vec![false; n];
    let mut postorder: Vec<usize> = Vec::with_capacity(n);
    let mut stack: Vec<(usize, bool)> = Vec::with_capacity(n);
    visited[0] = true;
    stack.push((0, false));
    while let Some((u, expanded)) = stack.pop() {
        if expanded {
            postorder.push(u);
            continue;
        }
        stack.push((u, true));
        for succ_id in term_successors(&func.blocks[u].term) {
            if let Some(&v) = id_to_idx.get(&succ_id)
                && !visited[v]
            {
                visited[v] = true;
                stack.push((v, false));
            }
        }
    }
    let rpo_len = postorder.len();
    let mut rpo: Vec<usize> = postorder;
    rpo.reverse();
    let mut rpo_num = vec![usize::MAX; n];
    for (pos, &b) in rpo.iter().enumerate() {
        rpo_num[b] = pos;
    }

    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &u in &rpo {
        for succ_id in term_successors(&func.blocks[u].term) {
            if let Some(&v) = id_to_idx.get(&succ_id)
                && visited[v]
            {
                preds[v].push(u);
            }
        }
    }

    // Cooper-Harvey-Kennedy iterative idom in RPO order (`idom_rpo[pos]` stores RPO position).
    let undef = usize::MAX;
    let mut idom_rpo = vec![undef; rpo_len];
    idom_rpo[0] = 0;

    let intersect = |mut a: usize, mut b: usize, idom_rpo: &[usize]| -> usize {
        while a != b {
            while a > b {
                a = idom_rpo[a];
            }
            while b > a {
                b = idom_rpo[b];
            }
        }
        a
    };

    let mut changed = true;
    while changed {
        changed = false;
        for pos in 1..rpo_len {
            let b = rpo[pos];
            let mut new_idom = undef;
            for &p in &preds[b] {
                let p_pos = rpo_num[p];
                if idom_rpo[p_pos] != undef {
                    new_idom = if new_idom == undef {
                        p_pos
                    } else {
                        intersect(p_pos, new_idom, &idom_rpo)
                    };
                }
            }
            if new_idom != undef && idom_rpo[pos] != new_idom {
                idom_rpo[pos] = new_idom;
                changed = true;
            }
        }
    }

    let mut idom = vec![usize::MAX; n];
    for (pos, &b) in rpo.iter().enumerate() {
        let ip = idom_rpo[pos];
        if ip != undef {
            idom[b] = rpo[ip];
        }
    }
    (visited, idom)
}

/// Returns `true` iff block index `dom` dominates block index `node` according to `idom`.
#[inline]
#[must_use]
pub fn idom_dominates(idom: &[usize], dom: usize, mut node: usize) -> bool {
    if node >= idom.len() || idom[node] == usize::MAX {
        return false;
    }
    while node != dom {
        let parent = idom[node];
        if parent == node || parent == usize::MAX {
            return false;
        }
        node = parent;
    }
    true
}

/// Compute predecessors and dominator sets for all reachable blocks in `func`.
/// Returns `(reachable_indices, doms)` where `doms[idx]` is the set of block indices dominating `idx`.
#[must_use]
pub fn compute_dominators(
    func: &MirFunction,
) -> (BTreeSet<usize>, BTreeMap<usize, BTreeSet<usize>>) {
    let (visited, idom) = compute_idom(func);
    let mut reachable = BTreeSet::new();
    let mut doms: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (b, &is_reach) in visited.iter().enumerate() {
        if !is_reach {
            continue;
        }
        reachable.insert(b);
        let mut set = BTreeSet::new();
        let mut cur = b;
        loop {
            set.insert(cur);
            let parent = idom[cur];
            if parent == cur || parent == usize::MAX {
                break;
            }
            cur = parent;
        }
        doms.insert(b, set);
    }
    (reachable, doms)
}

/// Verify every function in a [`MirModule`].
pub fn verify_module(module: &MirModule) -> Result<(), Vec<VerifyError>> {
    let mut errors = Vec::new();
    for func in &module.functions {
        if let Err(mut fn_errs) = verify_function(func) {
            errors.append(&mut fn_errs);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Verify structural CFG, LocalId bounds, single-def SSA, and VReg dominance for `func`.
pub fn verify_function(func: &MirFunction) -> Result<(), Vec<VerifyError>> {
    let mut errors = Vec::new();
    let err = |errors: &mut Vec<VerifyError>, msg: String| {
        errors.push(VerifyError {
            function: func.name.clone(),
            message: msg,
        });
    };

    if func.blocks.is_empty() {
        err(&mut errors, "function has 0 basic blocks".to_string());
        return Err(errors);
    }

    let mut id_to_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, bb) in func.blocks.iter().enumerate() {
        if id_to_idx.insert(bb.id, i).is_some() {
            err(&mut errors, format!("duplicate block id {:?}", bb.id));
        }
    }

    let num_locals = func.locals.len();
    for (i, loc) in func.locals.iter().enumerate() {
        if loc.id.0 as usize != i {
            err(
                &mut errors,
                format!("local index mismatch: slot {i} has id {:?}", loc.id),
            );
        }
    }

    // Check terminator targets & collect single-definition sites for VRegs
    let mut vreg_def: BTreeMap<VReg, (usize, usize)> = BTreeMap::new();
    for (bi, bb) in func.blocks.iter().enumerate() {
        for succ in term_successors(&bb.term) {
            if !id_to_idx.contains_key(&succ) {
                err(
                    &mut errors,
                    format!("block {:?} jumps to missing block {:?}", bb.id, succ),
                );
            }
        }
        for (ii, inst) in bb.insts.iter().enumerate() {
            visit_inst_locals(inst, &mut |lid| {
                if (lid.0 as usize) >= num_locals {
                    err(
                        &mut errors,
                        format!(
                            "block {:?} inst {ii} references out-of-bounds local {:?} (locals={num_locals})",
                            bb.id, lid
                        ),
                    );
                }
            });
            if let Some(d) = inst_def(inst)
                && let Some((prev_b, prev_i)) = vreg_def.insert(d, (bi, ii))
            {
                err(
                    &mut errors,
                    format!(
                        "VReg {:?} defined multiple times: block {prev_b} inst {prev_i} and block {bi} inst {ii}",
                        d
                    ),
                );
            }
        }
    }

    let (reachable, doms) = compute_dominators(func);
    for &bi in &reachable {
        let bb: &BasicBlock = &func.blocks[bi];
        let dom_set = &doms[&bi];
        for (ii, inst) in bb.insts.iter().enumerate() {
            visit_inst_uses(inst, &mut |u| match vreg_def.get(&u) {
                None => err(
                    &mut errors,
                    format!("block {:?} inst {ii} uses undefined VReg {:?}", bb.id, u),
                ),
                Some(&(def_b, def_i)) => {
                    let ok = if def_b == bi {
                        def_i < ii
                    } else {
                        dom_set.contains(&def_b)
                    };
                    if !ok {
                        err(
                            &mut errors,
                            format!(
                                "block {:?} inst {ii} uses VReg {:?} defined in non-dominating block {def_b} inst {def_i}",
                                bb.id, u
                            ),
                        );
                    }
                }
            });
        }
        visit_term_uses(&bb.term, &mut |u| match vreg_def.get(&u) {
            None => err(
                &mut errors,
                format!("block {:?} terminator uses undefined VReg {:?}", bb.id, u),
            ),
            Some(&(def_b, _)) => {
                if def_b != bi && !dom_set.contains(&def_b) {
                    err(
                        &mut errors,
                        format!(
                            "block {:?} terminator uses VReg {:?} defined in non-dominating block {def_b}",
                            bb.id, u
                        ),
                    );
                }
            }
        });
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[must_use]
pub fn term_successors(term: &Terminator) -> Vec<BlockId> {
    match term {
        Terminator::Jump(t) => vec![*t],
        Terminator::Branch {
            then_bb, else_bb, ..
        } => vec![*then_bb, *else_bb],
        Terminator::SwitchInt {
            targets, otherwise, ..
        } => {
            let mut out: Vec<BlockId> = targets.iter().map(|(_, b)| *b).collect();
            out.push(*otherwise);
            out
        }
        Terminator::Return(_) => Vec::new(),
    }
}

#[must_use]
pub fn inst_def(inst: &MirInst) -> Option<VReg> {
    match inst {
        MirInst::ConstInt(d, _)
        | MirInst::ConstFloat(d, _)
        | MirInst::ConstBool(d, _)
        | MirInst::ConstStr(d, _)
        | MirInst::ConstAsset { dst: d, .. }
        | MirInst::FnAddr(d, _)
        | MirInst::LoadLocal(d, _)
        | MirInst::AddrOfLocal(d, _)
        | MirInst::LoadPtr(d, _, _)
        | MirInst::BinOp(d, _, _, _)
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
        | MirInst::SliceLoad { dst: d, .. }
        | MirInst::SliceRangeEq { dst: d, .. }
        | MirInst::BitStructView { dst: d, .. }
        | MirInst::BitStructFieldLoad { dst: d, .. }
        | MirInst::ConstArrayLoad { dst: d, .. }
        | MirInst::EmbedBytes { dst: d, .. }
        | MirInst::StructConstruct { dst: d, .. }
        | MirInst::StructField { dst: d, .. }
        | MirInst::ClockNow(d)
        | MirInst::RandNext(d)
        | MirInst::TraceBegin(d, _)
        | MirInst::ParquetVwap { dst: d, .. } => Some(*d),
        MirInst::Call { dst, .. } => *dst,
        MirInst::StoreLocal(_, _)
        | MirInst::StorePtr(_, _)
        | MirInst::SliceStore { .. }
        | MirInst::Assume(_)
        | MirInst::Assert { .. }
        | MirInst::AssertEq { .. }
        | MirInst::ClockSleep(_)
        | MirInst::TraceEnd(_)
        | MirInst::PrintStr(_)
        | MirInst::PrintInt(_)
        | MirInst::PrintFloat(_) => None,
    }
}

pub fn visit_inst_uses(inst: &MirInst, f: &mut impl FnMut(VReg)) {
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
        | MirInst::PrintFloat(s) => f(*s),
        MirInst::StorePtr(a, b)
        | MirInst::SliceStore { idx: a, val: b, .. }
        | MirInst::BinOp(_, _, a, b)
        | MirInst::SimdBinOp(_, _, a, b)
        | MirInst::SliceRangeEq {
            start: a, end: b, ..
        }
        | MirInst::AssertEq { lhs: a, rhs: b, .. } => {
            f(*a);
            f(*b);
        }
        MirInst::StructConstruct { fields, .. } => {
            for (_, v) in fields {
                f(*v);
            }
        }
        MirInst::Call { args, .. } => {
            for a in args {
                f(*a);
            }
        }
        MirInst::ConstInt(_, _)
        | MirInst::ConstFloat(_, _)
        | MirInst::ConstBool(_, _)
        | MirInst::ConstStr(_, _)
        | MirInst::ConstAsset { .. }
        | MirInst::FnAddr(_, _)
        | MirInst::LoadLocal(_, _)
        | MirInst::AddrOfLocal(_, _)
        | MirInst::SliceLen(_, _)
        | MirInst::BitStructView { .. }
        | MirInst::EmbedBytes { .. }
        | MirInst::ClockNow(_)
        | MirInst::RandNext(_)
        | MirInst::TraceBegin(_, _)
        | MirInst::TraceEnd(_)
        | MirInst::PrintStr(_) => {}
    }
}

pub fn visit_term_uses(term: &Terminator, f: &mut impl FnMut(VReg)) {
    match term {
        Terminator::Branch { cond, .. } => f(*cond),
        Terminator::SwitchInt { scrutinee, .. } => f(*scrutinee),
        Terminator::Return(Some(v)) => f(*v),
        Terminator::Jump(_) | Terminator::Return(None) => {}
    }
}

pub fn visit_inst_locals(inst: &MirInst, f: &mut impl FnMut(LocalId)) {
    match inst {
        MirInst::LoadLocal(_, l)
        | MirInst::StoreLocal(l, _)
        | MirInst::AddrOfLocal(_, l)
        | MirInst::SliceLen(_, l)
        | MirInst::SliceLoad { slice: l, .. }
        | MirInst::SliceStore { slice: l, .. }
        | MirInst::SimdLoadF64x2 { slice: l, .. }
        | MirInst::SimdLoadI64x2 { slice: l, .. }
        | MirInst::BitStructView { slice: l, .. } => f(*l),
        MirInst::SliceRangeEq {
            haystack, needle, ..
        } => {
            f(*haystack);
            f(*needle);
        }
        MirInst::ParquetVwap {
            in_path, out_path, ..
        } => {
            f(*in_path);
            f(*out_path);
        }
        _ => {}
    }
}
