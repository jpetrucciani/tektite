//! MIR optimization passes:
//! 1. Bottom-up iterative cross-function inlining for small non-recursive functions.
//! 2. Inlined `inout` pointer promotion (`AddrOfLocal` -> direct register `LoadLocal`/`StoreLocal`).
//! 3. Intra-block constant folding, algebraic simplification, and constant-branch folding.

use crate::{
    BasicBlock, BlockId, LocalId, MirBinOp, MirFunction, MirInst, MirLocal, MirModule, MirType,
    MirUnaryOp, Terminator, VReg,
};
use std::collections::{BTreeMap, BTreeSet};

/// Run all MIR optimization passes on `module`.
pub fn optimize_module(module: &mut MirModule) {
    let show_t = std::env::var_os("TEKTITE_TIMINGS").is_some_and(|v| v != "0" && !v.is_empty());
    let t_inl0 = std::time::Instant::now();
    // 4 rounds of leaf-first inlining handles nested helpers (e.g. main -> has_quorum -> quorum_size)
    // while strictly preventing infinite expansion on recursive functions.
    for _ in 0..4 {
        let changed = inline_leaf_functions(module);
        if !changed {
            break;
        }
    }
    let t_inl = t_inl0.elapsed();

    let mut dt = [std::time::Duration::ZERO; 9];
    let n_fns = module.functions.len();
    let workers = if n_fns >= 8 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(n_fns / 2)
            .min(16)
    } else {
        1
    };
    let opt_one = |func: &mut MirFunction| {
        promote_inlined_inout_ptrs(func);
        fuse_temp_composite_locals(func);
        sroa_non_escaping_composites(func);
        sroa_flat_struct_vecs(func);
        simplify_constants(func);
        hoist_loop_accumulator_masks(func);
        lower_nonneg_div_rem(func);
        if_convert_pure_diamonds(func);
        crate::ssa_opt::optimize_function_ssa(func);
    };
    if workers > 1 {
        let t_par0 = std::time::Instant::now();
        let mut buckets: Vec<Vec<(usize, MirFunction)>> =
            (0..workers).map(|_| Vec::new()).collect();
        let all_fns = std::mem::take(&mut module.functions);
        // LPT bin-packing across workers so huge functions run in parallel on separate cores
        let mut indexed: Vec<(usize, usize, MirFunction)> = all_fns
            .into_iter()
            .enumerate()
            .map(|(i, f)| (count_insts(&f), i, f))
            .collect();
        indexed.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut loads = vec![0usize; workers];
        for (sz, i, f) in indexed {
            let best = loads
                .iter()
                .enumerate()
                .min_by_key(|&(_, &l)| l)
                .map_or(0, |(w, _)| w);
            loads[best] += sz.max(1);
            buckets[best].push((i, f));
        }
        std::thread::scope(|s| {
            for bucket in &mut buckets {
                s.spawn(move || {
                    for (_, func) in bucket.iter_mut() {
                        opt_one(func);
                    }
                });
            }
        });
        let mut restored: Vec<Option<MirFunction>> = (0..n_fns).map(|_| None).collect();
        for bucket in buckets {
            for (i, f) in bucket {
                restored[i] = Some(f);
            }
        }
        module.functions = restored.into_iter().flatten().collect();
        if show_t {
            dt[8] = t_par0.elapsed();
        }
    } else {
        for func in &mut module.functions {
            if show_t {
                let t0 = std::time::Instant::now();
                promote_inlined_inout_ptrs(func);
                dt[0] += t0.elapsed();
                let t1 = std::time::Instant::now();
                fuse_temp_composite_locals(func);
                dt[1] += t1.elapsed();
                let t2 = std::time::Instant::now();
                sroa_non_escaping_composites(func);
                dt[2] += t2.elapsed();
                let t3 = std::time::Instant::now();
                sroa_flat_struct_vecs(func);
                dt[3] += t3.elapsed();
                let t4 = std::time::Instant::now();
                simplify_constants(func);
                dt[4] += t4.elapsed();
                let t5 = std::time::Instant::now();
                hoist_loop_accumulator_masks(func);
                dt[5] += t5.elapsed();
                let t6 = std::time::Instant::now();
                lower_nonneg_div_rem(func);
                dt[6] += t6.elapsed();
                let t7 = std::time::Instant::now();
                if_convert_pure_diamonds(func);
                dt[7] += t7.elapsed();
                let t8 = std::time::Instant::now();
                crate::ssa_opt::optimize_function_ssa(func);
                dt[8] += t8.elapsed();
            } else {
                opt_one(func);
            }
        }
    }
    if show_t {
        eprintln!(
            "[timings:mir-opt] inline={:.2}ms inout={:.2}ms fuse={:.2}ms sroa={:.2}ms sroa_vec={:.2}ms const={:.2}ms mask={:.2}ms div={:.2}ms ifcvt={:.2}ms ssa={:.2}ms",
            t_inl.as_secs_f64() * 1e3,
            dt[0].as_secs_f64() * 1e3,
            dt[1].as_secs_f64() * 1e3,
            dt[2].as_secs_f64() * 1e3,
            dt[3].as_secs_f64() * 1e3,
            dt[4].as_secs_f64() * 1e3,
            dt[5].as_secs_f64() * 1e3,
            dt[6].as_secs_f64() * 1e3,
            dt[7].as_secs_f64() * 1e3,
            dt[8].as_secs_f64() * 1e3,
        );
    }
}

fn is_scalar_or_void(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::Void
            | MirType::Bool
            | MirType::I64
            | MirType::U64
            | MirType::F64
            | MirType::Ptr
            | MirType::Str
            | MirType::Vec
            | MirType::Map
            | MirType::StrMap
            | MirType::StrVec
            | MirType::Bytes
            | MirType::ByteBuf
            | MirType::IntArr
            | MirType::Slice(_)
            | MirType::Enum(_)
            | MirType::Struct(_)
    )
}

fn count_insts(f: &MirFunction) -> usize {
    f.blocks.iter().map(|b| b.insts.len()).sum()
}

fn has_local_call(f: &MirFunction, local_names: &BTreeSet<String>) -> bool {
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::Call { callee, .. } = inst
                && local_names.contains(callee)
            {
                return true;
            }
        }
    }
    false
}

fn is_inlinable_leaf(f: &MirFunction, local_names: &BTreeSet<String>) -> bool {
    if f.name == "main"
        || f.name.starts_with("__test_")
        || f.name.starts_with("__bench_")
        || f.name.starts_with("__tk_drop_")
        || f.codegen_hints.cold
        || f.codegen_hints.inline == tektite_syntax::ast::InlineHint::Never
    {
        return false;
    }
    let force_inline = f.codegen_hints.inline == tektite_syntax::ast::InlineHint::Always;
    let has_heavy_container = f.params.iter().any(|p| {
        matches!(
            p.ty,
            MirType::Str
                | MirType::StrVec
                | MirType::StrMap
                | MirType::ByteBuf
                | MirType::IntArr
                | MirType::Bytes
        )
    }) || f.locals.iter().any(|l| {
        matches!(
            l.ty,
            MirType::Str
                | MirType::StrVec
                | MirType::StrMap
                | MirType::ByteBuf
                | MirType::IntArr
                | MirType::Bytes
        )
    });
    let (max_blocks, max_insts) = if force_inline {
        (24, 160)
    } else if has_heavy_container {
        (6, 32)
    } else {
        (18, 96)
    };
    if f.blocks.is_empty() || f.blocks.len() > max_blocks || count_insts(f) > max_insts {
        return false;
    }
    if !is_scalar_or_void(&f.ret_ty) {
        return false;
    }
    if !f.params.iter().all(|p| is_scalar_or_void(&p.ty)) {
        return false;
    }
    if !f.locals.iter().all(|l| is_scalar_or_void(&l.ty)) {
        return false;
    }
    // Only inline leaf functions in this pass (bottom-up iteration handles chains cleanly!)
    if has_local_call(f, local_names) {
        return false;
    }
    // Do not inline functions with slices or parquet/embed ops (keep slice ABI/view metadata exact);
    // scalar structs & bitstruct field loads are safe to inline and remapped below.
    for bb in &f.blocks {
        for inst in &bb.insts {
            if matches!(
                inst,
                MirInst::SliceLen(..)
                    | MirInst::SliceLoad { .. }
                    | MirInst::SliceStore { .. }
                    | MirInst::SliceRangeEq { .. }
                    | MirInst::BitStructView { .. }
                    | MirInst::ParquetVwap { .. }
                    | MirInst::EmbedBytes { .. }
            ) {
                return false;
            }
        }
    }
    true
}

fn max_vreg_in_fn(f: &MirFunction) -> u32 {
    let mut m = 0u32;
    let mut bump = |v: VReg| {
        if v.0 >= m {
            m = v.0 + 1;
        }
    };
    for bb in &f.blocks {
        for inst in &bb.insts {
            visit_vregs(inst, &mut bump);
        }
        match &bb.term {
            Terminator::Branch { cond, .. } => bump(*cond),
            Terminator::SwitchInt { scrutinee, .. } => bump(*scrutinee),
            Terminator::Return(Some(v)) => bump(*v),
            Terminator::Jump(_) | Terminator::Return(None) => {}
        }
    }
    m
}

fn max_block_id_in_fn(f: &MirFunction) -> u32 {
    f.blocks.iter().map(|b| b.id.0 + 1).max().unwrap_or(0)
}

fn max_local_id_in_fn(f: &MirFunction) -> u32 {
    f.locals.iter().map(|l| l.id.0 + 1).max().unwrap_or(0)
}

fn visit_vregs(inst: &MirInst, f: &mut impl FnMut(VReg)) {
    match inst {
        MirInst::ConstInt(d, _)
        | MirInst::ConstFloat(d, _)
        | MirInst::ConstBool(d, _)
        | MirInst::ConstStr(d, _)
        | MirInst::ConstAsset { dst: d, .. }
        | MirInst::FnAddr(d, _)
        | MirInst::LoadLocal(d, _)
        | MirInst::AddrOfLocal(d, _)
        | MirInst::SliceLen(d, _)
        | MirInst::BitStructView { dst: d, .. }
        | MirInst::EmbedBytes { dst: d, .. }
        | MirInst::ClockNow(d)
        | MirInst::RandNext(d)
        | MirInst::TraceBegin(d, _) => f(*d),
        MirInst::StoreLocal(_, s)
        | MirInst::Assume(s)
        | MirInst::ClockSleep(s)
        | MirInst::PrintInt(s)
        | MirInst::PrintFloat(s)
        | MirInst::Assert { cond: s, .. } => f(*s),
        MirInst::LoadPtr(d, p, _)
        | MirInst::UnaryOp(d, _, p)
        | MirInst::CastIntToFloat(d, p)
        | MirInst::CastFloatToInt(d, p)
        | MirInst::F64ToBits(d, p)
        | MirInst::I64ToF64Bits(d, p)
        | MirInst::Sqrt(d, p)
        | MirInst::Fabs(d, p)
        | MirInst::SimdSplatF64(d, p)
        | MirInst::SimdSplatI64(d, p)
        | MirInst::SimdLoadF64x2 { dst: d, idx: p, .. }
        | MirInst::SimdLoadI64x2 { dst: d, idx: p, .. }
        | MirInst::SimdReduceAddF64(d, p)
        | MirInst::SimdReduceAddI64(d, p)
        | MirInst::ConstArrayLoad { dst: d, idx: p, .. }
        | MirInst::SliceLoad { dst: d, idx: p, .. }
        | MirInst::BitStructFieldLoad {
            dst: d,
            base_ptr: p,
            ..
        }
        | MirInst::StructField {
            dst: d, base: p, ..
        }
        | MirInst::ParquetVwap {
            dst: d, min_px: p, ..
        } => {
            f(*d);
            f(*p);
        }
        MirInst::StorePtr(a, b)
        | MirInst::SliceStore { idx: a, val: b, .. }
        | MirInst::AssertEq { lhs: a, rhs: b, .. } => {
            f(*a);
            f(*b);
        }
        MirInst::BinOp(d, _, a, b)
        | MirInst::SimdBinOp(d, _, a, b)
        | MirInst::SliceRangeEq {
            dst: d,
            start: a,
            end: b,
            ..
        } => {
            f(*d);
            f(*a);
            f(*b);
        }
        MirInst::StructConstruct { dst, fields, .. } => {
            f(*dst);
            for (_, v) in fields {
                f(*v);
            }
        }
        MirInst::Call { dst, args, .. } => {
            if let Some(d) = dst {
                f(*d);
            }
            for a in args {
                f(*a);
            }
        }
        MirInst::TraceEnd(_) | MirInst::PrintStr(_) => {}
    }
}

fn remap_inst(
    inst: &MirInst,
    vmap: &mut BTreeMap<VReg, VReg>,
    lmap: &BTreeMap<LocalId, LocalId>,
    next_vreg: &mut u32,
) -> MirInst {
    let mut rv = |v: VReg| -> VReg {
        *vmap.entry(v).or_insert_with(|| {
            let id = VReg(*next_vreg);
            *next_vreg += 1;
            id
        })
    };
    let rl = |l: LocalId| -> LocalId { lmap.get(&l).copied().unwrap_or(l) };
    match inst {
        MirInst::ConstInt(d, c) => MirInst::ConstInt(rv(*d), *c),
        MirInst::ConstFloat(d, c) => MirInst::ConstFloat(rv(*d), *c),
        MirInst::ConstBool(d, c) => MirInst::ConstBool(rv(*d), *c),
        MirInst::ConstStr(d, s) => MirInst::ConstStr(rv(*d), s.clone()),
        MirInst::ConstAsset {
            dst,
            path,
            mime,
            etag,
            raw,
            gzip,
            brotli,
        } => MirInst::ConstAsset {
            dst: rv(*dst),
            path: path.clone(),
            mime: mime.clone(),
            etag: etag.clone(),
            raw: raw.clone(),
            gzip: gzip.clone(),
            brotli: brotli.clone(),
        },
        MirInst::FnAddr(d, name) => MirInst::FnAddr(rv(*d), name.clone()),
        MirInst::LoadLocal(d, l) => MirInst::LoadLocal(rv(*d), rl(*l)),
        MirInst::StoreLocal(l, s) => MirInst::StoreLocal(rl(*l), rv(*s)),
        MirInst::AddrOfLocal(d, l) => MirInst::AddrOfLocal(rv(*d), rl(*l)),
        MirInst::LoadPtr(d, p, ty) => MirInst::LoadPtr(rv(*d), rv(*p), ty.clone()),
        MirInst::StorePtr(p, s) => MirInst::StorePtr(rv(*p), rv(*s)),
        MirInst::BinOp(d, op, a, b) => MirInst::BinOp(rv(*d), *op, rv(*a), rv(*b)),
        MirInst::UnaryOp(d, op, s) => MirInst::UnaryOp(rv(*d), *op, rv(*s)),
        MirInst::CastIntToFloat(d, s) => MirInst::CastIntToFloat(rv(*d), rv(*s)),
        MirInst::CastFloatToInt(d, s) => MirInst::CastFloatToInt(rv(*d), rv(*s)),
        MirInst::F64ToBits(d, s) => MirInst::F64ToBits(rv(*d), rv(*s)),
        MirInst::I64ToF64Bits(d, s) => MirInst::I64ToF64Bits(rv(*d), rv(*s)),
        MirInst::Sqrt(d, s) => MirInst::Sqrt(rv(*d), rv(*s)),
        MirInst::Fabs(d, s) => MirInst::Fabs(rv(*d), rv(*s)),
        MirInst::SimdSplatF64(d, s) => MirInst::SimdSplatF64(rv(*d), rv(*s)),
        MirInst::SimdSplatI64(d, s) => MirInst::SimdSplatI64(rv(*d), rv(*s)),
        MirInst::SimdLoadF64x2 { dst, slice, idx } => MirInst::SimdLoadF64x2 {
            dst: rv(*dst),
            slice: rl(*slice),
            idx: rv(*idx),
        },
        MirInst::SimdLoadI64x2 { dst, slice, idx } => MirInst::SimdLoadI64x2 {
            dst: rv(*dst),
            slice: rl(*slice),
            idx: rv(*idx),
        },
        MirInst::SimdBinOp(d, op, a, b) => MirInst::SimdBinOp(rv(*d), *op, rv(*a), rv(*b)),
        MirInst::SimdReduceAddF64(d, s) => MirInst::SimdReduceAddF64(rv(*d), rv(*s)),
        MirInst::SimdReduceAddI64(d, s) => MirInst::SimdReduceAddI64(rv(*d), rv(*s)),
        MirInst::ConstArrayLoad { dst, name, idx } => MirInst::ConstArrayLoad {
            dst: rv(*dst),
            name: name.clone(),
            idx: rv(*idx),
        },
        MirInst::Call { dst, callee, args } => MirInst::Call {
            dst: dst.map(&mut rv),
            callee: callee.clone(),
            args: args.iter().map(|a| rv(*a)).collect(),
        },
        MirInst::Assume(v) => MirInst::Assume(rv(*v)),
        MirInst::Assert { cond, line } => MirInst::Assert {
            cond: rv(*cond),
            line: *line,
        },
        MirInst::AssertEq { lhs, rhs, line } => MirInst::AssertEq {
            lhs: rv(*lhs),
            rhs: rv(*rhs),
            line: *line,
        },
        MirInst::ClockNow(d) => MirInst::ClockNow(rv(*d)),
        MirInst::ClockSleep(v) => MirInst::ClockSleep(rv(*v)),
        MirInst::RandNext(d) => MirInst::RandNext(rv(*d)),
        MirInst::TraceBegin(d, s) => MirInst::TraceBegin(rv(*d), s.clone()),
        MirInst::TraceEnd(s) => MirInst::TraceEnd(s.clone()),
        MirInst::PrintStr(s) => MirInst::PrintStr(s.clone()),
        MirInst::PrintInt(v) => MirInst::PrintInt(rv(*v)),
        MirInst::PrintFloat(v) => MirInst::PrintFloat(rv(*v)),
        MirInst::SliceLen(d, l) => MirInst::SliceLen(rv(*d), rl(*l)),
        MirInst::SliceLoad {
            dst,
            slice,
            idx,
            elem_ty,
            bounds_elided,
        } => MirInst::SliceLoad {
            dst: rv(*dst),
            slice: rl(*slice),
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
            slice: rl(*slice),
            idx: rv(*idx),
            val: rv(*val),
            elem_ty: elem_ty.clone(),
            bounds_elided: *bounds_elided,
        },
        MirInst::SliceRangeEq {
            dst,
            haystack,
            start,
            end,
            needle,
        } => MirInst::SliceRangeEq {
            dst: rv(*dst),
            haystack: rl(*haystack),
            start: rv(*start),
            end: rv(*end),
            needle: rl(*needle),
        },
        MirInst::BitStructView {
            dst,
            slice,
            struct_name,
        } => MirInst::BitStructView {
            dst: rv(*dst),
            slice: rl(*slice),
            struct_name: struct_name.clone(),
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
        MirInst::StructConstruct {
            dst,
            struct_name,
            fields,
        } => MirInst::StructConstruct {
            dst: rv(*dst),
            struct_name: struct_name.clone(),
            fields: fields.iter().map(|(k, v)| (k.clone(), rv(*v))).collect(),
        },
        MirInst::StructField {
            dst,
            base,
            struct_name,
            field,
            field_index,
        } => MirInst::StructField {
            dst: rv(*dst),
            base: rv(*base),
            struct_name: struct_name.clone(),
            field: field.clone(),
            field_index: *field_index,
        },
        other => other.clone(),
    }
}

fn inline_leaf_functions(module: &mut MirModule) -> bool {
    let local_names: BTreeSet<String> = module.functions.iter().map(|f| f.name.clone()).collect();
    let mut any_changed = false;

    // Multi-level bottom-up inlining (up to 3 rounds): e.g. `mix64` -> `fnv1a_bytes` -> `fnv1a_str` -> caller.
    // Because each round only inlines functions with `!has_local_call`, recursion is impossible.
    for _round in 0..3 {
        let mut leaves: BTreeMap<String, MirFunction> = BTreeMap::new();
        for f in &module.functions {
            if is_inlinable_leaf(f, &local_names) {
                leaves.insert(f.name.clone(), f.clone());
            }
        }
        if leaves.is_empty() {
            break;
        }

        let mut round_changed = false;
        for caller in &mut module.functions {
            let mut guard = 0usize;
            while guard < 128 {
                guard += 1;
                let caller_insts = count_insts(caller);
                let mut found: Option<(usize, usize, String)> = None;
                'outer: for (bi, bb) in caller.blocks.iter().enumerate() {
                    for (ii, inst) in bb.insts.iter().enumerate() {
                        if let MirInst::Call { callee, args, .. } = inst
                            && callee != &caller.name
                            && let Some(cf) = leaves.get(callee)
                            && args.len() == cf.params.len()
                            && caller_insts + count_insts(cf) <= 640
                        {
                            found = Some((bi, ii, callee.clone()));
                            break 'outer;
                        }
                    }
                }
                let Some((bi, ii, callee_name)) = found else {
                    break;
                };
                let callee = &leaves[&callee_name];
                inline_call_site(caller, bi, ii, callee);
                round_changed = true;
                any_changed = true;
            }
        }
        if !round_changed {
            break;
        }
    }
    any_changed
}

fn inline_call_site(
    caller: &mut MirFunction,
    bb_idx: usize,
    inst_idx: usize,
    callee: &MirFunction,
) {
    let mut next_vreg = max_vreg_in_fn(caller);
    let mut next_bb = max_block_id_in_fn(caller);
    let mut next_local = max_local_id_in_fn(caller);

    let (call_dst, call_args) = match &caller.blocks[bb_idx].insts[inst_idx] {
        MirInst::Call { dst, args, .. } => (*dst, args.clone()),
        _ => return,
    };

    // Split caller block at `inst_idx`
    let tail_insts = caller.blocks[bb_idx].insts.split_off(inst_idx + 1);
    let _removed_call = caller.blocks[bb_idx].insts.pop();
    let old_term = std::mem::replace(&mut caller.blocks[bb_idx].term, Terminator::Return(None));

    let cont_bb_id = BlockId(next_bb);
    next_bb += 1;

    // Optional return local for transferring callee return value to `call_dst`
    let ret_local = if call_dst.is_some() && callee.ret_ty != MirType::Void {
        let lid = LocalId(next_local);
        next_local += 1;
        caller.locals.push(MirLocal {
            id: lid,
            name: format!("__inl_ret_{}", lid.0),
            ty: callee.ret_ty.clone(),
            mutable: true,
            is_inout_ptr: false,
        });
        Some(lid)
    } else {
        None
    };

    // Map callee locals -> fresh caller locals
    let mut lmap: BTreeMap<LocalId, LocalId> = BTreeMap::new();
    for cl in &callee.locals {
        let nl = LocalId(next_local);
        next_local += 1;
        lmap.insert(cl.id, nl);
        caller.locals.push(MirLocal {
            id: nl,
            name: format!("__inl_{}_{}", callee.name, nl.0),
            ty: cl.ty.clone(),
            mutable: true,
            is_inout_ptr: cl.is_inout_ptr,
        });
    }

    // Store caller arguments into remapped parameter locals
    for (param, &arg_vreg) in callee.params.iter().zip(call_args.iter()) {
        let target_l = lmap[&param.local];
        caller.blocks[bb_idx]
            .insts
            .push(MirInst::StoreLocal(target_l, arg_vreg));
    }

    // Map callee blocks -> fresh caller blocks
    let mut bmap: BTreeMap<BlockId, BlockId> = BTreeMap::new();
    for cb in &callee.blocks {
        let nb = BlockId(next_bb);
        next_bb += 1;
        bmap.insert(cb.id, nb);
    }
    let callee_entry = bmap[&callee.blocks[0].id];
    caller.blocks[bb_idx].term = Terminator::Jump(callee_entry);

    // Clone & remap callee blocks
    let mut vmap: BTreeMap<VReg, VReg> = BTreeMap::new();
    let mut inlined_blocks = Vec::with_capacity(callee.blocks.len() + 1);
    for cb in &callee.blocks {
        let mut new_insts = Vec::with_capacity(cb.insts.len() + 1);
        for inst in &cb.insts {
            new_insts.push(remap_inst(inst, &mut vmap, &lmap, &mut next_vreg));
        }
        let new_term = match &cb.term {
            Terminator::Jump(t) => Terminator::Jump(bmap[t]),
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = *vmap.entry(*cond).or_insert_with(|| {
                    let id = VReg(next_vreg);
                    next_vreg += 1;
                    id
                });
                Terminator::Branch {
                    cond: c,
                    then_bb: bmap[then_bb],
                    else_bb: bmap[else_bb],
                }
            }
            Terminator::SwitchInt {
                scrutinee,
                targets,
                otherwise,
            } => {
                let s = *vmap.entry(*scrutinee).or_insert_with(|| {
                    let id = VReg(next_vreg);
                    next_vreg += 1;
                    id
                });
                let mapped_targets = targets.iter().map(|(val, tb)| (*val, bmap[tb])).collect();
                Terminator::SwitchInt {
                    scrutinee: s,
                    targets: mapped_targets,
                    otherwise: bmap[otherwise],
                }
            }
            Terminator::Return(opt_v) => {
                if let (Some(rl), Some(rv)) = (ret_local, *opt_v) {
                    let mapped_v = *vmap.entry(rv).or_insert_with(|| {
                        let id = VReg(next_vreg);
                        next_vreg += 1;
                        id
                    });
                    new_insts.push(MirInst::StoreLocal(rl, mapped_v));
                }
                Terminator::Jump(cont_bb_id)
            }
        };
        inlined_blocks.push(BasicBlock {
            id: bmap[&cb.id],
            insts: new_insts,
            term: new_term,
        });
    }

    // Build continuation block
    let mut cont_insts = Vec::with_capacity(tail_insts.len() + 1);
    if let (Some(dst_v), Some(rl)) = (call_dst, ret_local) {
        cont_insts.push(MirInst::LoadLocal(dst_v, rl));
    }
    cont_insts.extend(tail_insts);
    inlined_blocks.push(BasicBlock {
        id: cont_bb_id,
        insts: cont_insts,
        term: old_term,
    });

    // Insert inlined callee blocks + continuation block immediately after `bb_idx`
    // so topological dominance order is strictly preserved for linear VReg lowering!
    caller
        .blocks
        .splice((bb_idx + 1)..(bb_idx + 1), inlined_blocks);
}

/// Promote inlined `inout` pointer locals back to direct register `LoadLocal`/`StoreLocal`
/// when every store to a pointer local comes (directly or transitively) from a single
/// `AddrOfLocal(_, target)` and the pointer never escapes into a remaining `Call` or
/// non-promoted local, AND collapse inlined pointer locals that merely forward an immutable
/// `is_inout_ptr` function parameter (`rec(inout p) -> adv(inout p)`).
fn promote_inlined_inout_ptrs(func: &mut MirFunction) {
    let param_locals: BTreeSet<LocalId> = func.params.iter().map(|p| p.local).collect();
    let inout_ptr_locals: BTreeSet<LocalId> = func
        .locals
        .iter()
        .filter(|l| l.is_inout_ptr)
        .map(|l| l.id)
        .collect();
    if inout_ptr_locals.is_empty() {
        return;
    }

    // Helper: visit every VReg read by an instruction (other than the ptr operand of LoadPtr/StorePtr
    // or a StoreLocal into a specific set of locals, when checking escapes).
    let inst_reads_vreg = |inst: &MirInst, v: VReg| -> bool {
        match inst {
            MirInst::StoreLocal(_, s)
            | MirInst::LoadPtr(_, s, _)
            | MirInst::UnaryOp(_, _, s)
            | MirInst::CastIntToFloat(_, s)
            | MirInst::CastFloatToInt(_, s)
            | MirInst::F64ToBits(_, s)
            | MirInst::I64ToF64Bits(_, s)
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
            | MirInst::PrintFloat(s) => *s == v,
            MirInst::StorePtr(p, val) => *p == v || *val == v,
            MirInst::SliceStore { idx: a, val: b, .. }
            | MirInst::BinOp(_, _, a, b)
            | MirInst::SimdBinOp(_, _, a, b)
            | MirInst::SliceRangeEq {
                start: a, end: b, ..
            }
            | MirInst::AssertEq { lhs: a, rhs: b, .. } => *a == v || *b == v,
            MirInst::StructConstruct { fields, .. } => fields.iter().any(|(_, fv)| *fv == v),
            MirInst::Call { args, .. } => args.contains(&v),
            _ => false,
        }
    };
    let term_reads_vreg = |term: &Terminator, v: VReg| -> bool {
        match term {
            Terminator::Branch { cond, .. } => *cond == v,
            Terminator::SwitchInt { scrutinee, .. } => *scrutinee == v,
            Terminator::Return(Some(rv)) => *rv == v,
            _ => false,
        }
    };

    // Pass 1: Collapse inlined non-param `is_inout_ptr` locals that strictly copy an immutable
    // `is_inout_ptr` parameter (transitively), e.g. `rec(inout p) -> adv(inout p)`.
    // Only collapse when the local's own address is never taken.
    let mut addr_taken_locals: BTreeSet<LocalId> = BTreeSet::new();
    let mut written_params: BTreeSet<LocalId> = BTreeSet::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::AddrOfLocal(_, target) => {
                    addr_taken_locals.insert(*target);
                }
                MirInst::StoreLocal(lid, _) if param_locals.contains(lid) => {
                    written_params.insert(*lid);
                }
                _ => {}
            }
        }
    }
    let mut vreg_load_local: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut ptr_store_srcs: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::LoadLocal(v, lid) => {
                    vreg_load_local.insert(*v, *lid);
                }
                MirInst::StoreLocal(lid, src) if inout_ptr_locals.contains(lid) => {
                    ptr_store_srcs.entry(*lid).or_default().push(*src);
                }
                _ => {}
            }
        }
    }
    let mut param_alias: BTreeMap<LocalId, LocalId> = BTreeMap::new();
    for &pl in &param_locals {
        if inout_ptr_locals.contains(&pl) && !written_params.contains(&pl) {
            param_alias.insert(pl, pl);
        }
    }
    loop {
        let mut changed = false;
        for (&pl, srcs) in &ptr_store_srcs {
            if param_locals.contains(&pl)
                || addr_taken_locals.contains(&pl)
                || param_alias.contains_key(&pl)
                || srcs.is_empty()
            {
                continue;
            }
            let mut root: Option<LocalId> = None;
            let mut ok = true;
            for sv in srcs {
                if let Some(&src_lid) = vreg_load_local.get(sv)
                    && let Some(&r) = param_alias.get(&src_lid)
                {
                    if let Some(prev) = root {
                        if prev != r {
                            ok = false;
                            break;
                        }
                    } else {
                        root = Some(r);
                    }
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && let Some(r) = root {
                param_alias.insert(pl, r);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let non_param_aliases: BTreeMap<LocalId, LocalId> = param_alias
        .into_iter()
        .filter(|(k, _)| !param_locals.contains(k))
        .collect();
    if !non_param_aliases.is_empty() {
        for bb in &mut func.blocks {
            let mut new_insts = Vec::with_capacity(bb.insts.len());
            for inst in &bb.insts {
                match inst {
                    MirInst::StoreLocal(lid, _) if non_param_aliases.contains_key(lid) => {}
                    MirInst::LoadLocal(dst, lid) => {
                        if let Some(&root) = non_param_aliases.get(lid) {
                            new_insts.push(MirInst::LoadLocal(*dst, root));
                        } else {
                            new_insts.push(inst.clone());
                        }
                    }
                    other => new_insts.push(other.clone()),
                }
            }
            bb.insts = new_insts;
        }
    }

    // Pass 2: Promote chains of non-param `is_inout_ptr` locals rooted at a single
    // `AddrOfLocal(_, target)` back to direct `LoadLocal`/`StoreLocal` on `target`!
    let mut addr_of_vreg: BTreeMap<VReg, LocalId> = BTreeMap::new();
    vreg_load_local.clear();
    ptr_store_srcs.clear();
    addr_taken_locals.clear();
    for bb in &func.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::AddrOfLocal(v, target) => {
                    addr_of_vreg.insert(*v, *target);
                    addr_taken_locals.insert(*target);
                }
                MirInst::LoadLocal(v, lid) => {
                    vreg_load_local.insert(*v, *lid);
                }
                MirInst::StoreLocal(lid, src) if inout_ptr_locals.contains(lid) => {
                    ptr_store_srcs.entry(*lid).or_default().push(*src);
                }
                _ => {}
            }
        }
    }

    // Fixed-point transitive resolution: `pl -> target` if every StoreLocal to `pl` is either
    // `AddrOfLocal(target)` or `LoadLocal(prev_pl)` where `prev_pl -> target`.
    let mut ptr_local_to_target: BTreeMap<LocalId, LocalId> = BTreeMap::new();
    loop {
        let mut changed = false;
        for (&pl, srcs) in &ptr_store_srcs {
            if param_locals.contains(&pl)
                || addr_taken_locals.contains(&pl)
                || ptr_local_to_target.contains_key(&pl)
                || srcs.is_empty()
            {
                continue;
            }
            let mut target_opt: Option<LocalId> = None;
            let mut ok = true;
            for sv in srcs {
                let resolved = addr_of_vreg.get(sv).copied().or_else(|| {
                    vreg_load_local
                        .get(sv)
                        .and_then(|src_lid| ptr_local_to_target.get(src_lid).copied())
                });
                if let Some(t) = resolved {
                    if let Some(prev) = target_opt {
                        if prev != t {
                            ok = false;
                            break;
                        }
                    } else {
                        target_opt = Some(t);
                    }
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && let Some(t) = target_opt {
                ptr_local_to_target.insert(pl, t);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    if ptr_local_to_target.is_empty() {
        return;
    }

    // Iteratively drop any `pl` from `ptr_local_to_target` whose loaded pointer VReg escapes
    // into any use other than `LoadPtr(_, v, _)`, `StorePtr(v, _)`, or `StoreLocal(dst, v)`
    // where `dst` is also in `ptr_local_to_target`!
    loop {
        let mut bad: BTreeSet<LocalId> = BTreeSet::new();
        let mut ptr_vreg_owner: BTreeMap<VReg, LocalId> = BTreeMap::new();
        for bb in &func.blocks {
            for inst in &bb.insts {
                if let MirInst::LoadLocal(v, lid) = inst
                    && ptr_local_to_target.contains_key(lid)
                {
                    ptr_vreg_owner.insert(*v, *lid);
                }
            }
        }
        for bb in &func.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::LoadPtr(_, _, _) => {}
                    MirInst::StorePtr(_, val) => {
                        if let Some(&owner) = ptr_vreg_owner.get(val) {
                            bad.insert(owner);
                        }
                    }
                    MirInst::StoreLocal(dst_lid, src) => {
                        if let Some(&owner) = ptr_vreg_owner.get(src)
                            && !ptr_local_to_target.contains_key(dst_lid)
                        {
                            bad.insert(owner);
                        }
                    }
                    other => {
                        for (&pv, &owner) in &ptr_vreg_owner {
                            if inst_reads_vreg(other, pv) {
                                bad.insert(owner);
                            }
                        }
                    }
                }
            }
            for (&pv, &owner) in &ptr_vreg_owner {
                if term_reads_vreg(&bb.term, pv) {
                    bad.insert(owner);
                }
            }
        }
        // Also drop any `pl` whose source depended on a `bad` local.
        for (&pl, srcs) in &ptr_store_srcs {
            if ptr_local_to_target.contains_key(&pl)
                && srcs.iter().any(|sv| {
                    vreg_load_local
                        .get(sv)
                        .is_some_and(|src_lid| bad.contains(src_lid))
                })
            {
                bad.insert(pl);
            }
        }
        if bad.is_empty() {
            break;
        }
        for pl in bad {
            ptr_local_to_target.remove(&pl);
        }
        if ptr_local_to_target.is_empty() {
            return;
        }
    }

    // Track `LoadLocal(v, pl)` where `pl -> target`
    let mut ptr_vreg_to_target: BTreeMap<VReg, LocalId> = BTreeMap::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let MirInst::LoadLocal(v, lid) = inst
                && let Some(&target) = ptr_local_to_target.get(lid)
            {
                ptr_vreg_to_target.insert(*v, target);
            }
        }
    }

    // Rewrite LoadPtr/StorePtr into direct LoadLocal/StoreLocal and drop dead StoreLocal/LoadLocal
    for bb in &mut func.blocks {
        let mut new_insts = Vec::with_capacity(bb.insts.len());
        for inst in &bb.insts {
            match inst {
                MirInst::LoadPtr(dst, ptr, _) => {
                    if let Some(&target) = ptr_vreg_to_target.get(ptr) {
                        new_insts.push(MirInst::LoadLocal(*dst, target));
                    } else {
                        new_insts.push(inst.clone());
                    }
                }
                MirInst::StorePtr(ptr, val) => {
                    if let Some(&target) = ptr_vreg_to_target.get(ptr) {
                        new_insts.push(MirInst::StoreLocal(target, *val));
                    } else {
                        new_insts.push(inst.clone());
                    }
                }
                MirInst::StoreLocal(lid, _) if ptr_local_to_target.contains_key(lid) => {}
                MirInst::LoadLocal(_, lid) if ptr_local_to_target.contains_key(lid) => {}
                other => new_insts.push(other.clone()),
            }
        }
        bb.insts = new_insts;
    }

    // Remove dead `AddrOfLocal(v, _)` ONLY when `v` has zero remaining reads anywhere in `func`!
    let mut still_used: BTreeSet<VReg> = BTreeSet::new();
    for &av in addr_of_vreg.keys() {
        for bb in &func.blocks {
            if bb.insts.iter().any(|ins| inst_reads_vreg(ins, av)) || term_reads_vreg(&bb.term, av)
            {
                still_used.insert(av);
                break;
            }
        }
    }
    for bb in &mut func.blocks {
        bb.insts.retain(|inst| {
            if let MirInst::AddrOfLocal(v, _) = inst
                && !still_used.contains(v)
            {
                return false;
            }
            true
        });
    }
}

/// Intra-block constant folding, algebraic simplification, and constant-branch folding.
fn simplify_constants(func: &mut MirFunction) {
    for bb in &mut func.blocks {
        let mut const_i: BTreeMap<VReg, i64> = BTreeMap::new();
        let mut const_b: BTreeMap<VReg, bool> = BTreeMap::new();

        for inst in &mut bb.insts {
            match inst {
                MirInst::ConstInt(d, c) => {
                    const_i.insert(*d, *c);
                }
                MirInst::ConstBool(d, b) => {
                    const_b.insert(*d, *b);
                    const_i.insert(*d, i64::from(*b));
                }
                MirInst::UnaryOp(d, op, s) => {
                    let (dst, op, src) = (*d, *op, *s);
                    match op {
                        MirUnaryOp::INeg => {
                            if let Some(&v) = const_i.get(&src) {
                                let r = v.wrapping_neg();
                                *inst = MirInst::ConstInt(dst, r);
                                const_i.insert(dst, r);
                            }
                        }
                        MirUnaryOp::Not => {
                            if let Some(&v) = const_i.get(&src) {
                                let b = v == 0;
                                *inst = MirInst::ConstBool(dst, b);
                                const_b.insert(dst, b);
                                const_i.insert(dst, i64::from(b));
                            }
                        }
                        MirUnaryOp::FNeg => {}
                    }
                }
                MirInst::BinOp(d, op, a, b) => {
                    let (dst, op, a, b) = (*d, *op, *a, *b);
                    if let (Some(&la), Some(&rb)) = (const_i.get(&a), const_i.get(&b)) {
                        let folded = match op {
                            MirBinOp::IAdd | MirBinOp::IAddNsw => Some(la.wrapping_add(rb)),
                            MirBinOp::ISub => Some(la.wrapping_sub(rb)),
                            MirBinOp::IMul => Some(la.wrapping_mul(rb)),
                            MirBinOp::IDiv if rb != 0 && !(la == i64::MIN && rb == -1) => {
                                Some(la / rb)
                            }
                            MirBinOp::IRem if rb != 0 && !(la == i64::MIN && rb == -1) => {
                                Some(la % rb)
                            }
                            MirBinOp::UDiv if rb != 0 => Some(((la as u64) / (rb as u64)) as i64),
                            MirBinOp::URem if rb != 0 => Some(((la as u64) % (rb as u64)) as i64),
                            MirBinOp::Eq => Some(i64::from(la == rb)),
                            MirBinOp::Ne => Some(i64::from(la != rb)),
                            MirBinOp::Lt => Some(i64::from(la < rb)),
                            MirBinOp::Le => Some(i64::from(la <= rb)),
                            MirBinOp::Gt => Some(i64::from(la > rb)),
                            MirBinOp::Ge => Some(i64::from(la >= rb)),
                            MirBinOp::ULt => Some(i64::from((la as u64) < (rb as u64))),
                            MirBinOp::ULe => Some(i64::from((la as u64) <= (rb as u64))),
                            MirBinOp::UGt => Some(i64::from((la as u64) > (rb as u64))),
                            MirBinOp::UGe => Some(i64::from((la as u64) >= (rb as u64))),
                            MirBinOp::UShr => Some(((la as u64) >> ((rb as u32) & 63)) as i64),
                            MirBinOp::BitAnd | MirBinOp::And => Some(la & rb),
                            MirBinOp::BitOr | MirBinOp::Or => Some(la | rb),
                            MirBinOp::BitXor => Some(la ^ rb),
                            _ => None,
                        };
                        if let Some(val) = folded {
                            *inst = MirInst::ConstInt(dst, val);
                            const_i.insert(dst, val);
                        }
                    }
                }
                _ => {}
            }
        }

        if let Terminator::Branch {
            cond,
            then_bb,
            else_bb,
        } = bb.term
            && let Some(&c) = const_i.get(&cond)
        {
            bb.term = Terminator::Jump(if c != 0 { then_bb } else { else_bb });
        } else if let Terminator::SwitchInt {
            scrutinee,
            ref targets,
            otherwise,
        } = bb.term
            && let Some(&c) = const_i.get(&scrutinee)
        {
            let target_bb = targets
                .iter()
                .find_map(|&(val, tb)| (val == c).then_some(tb))
                .unwrap_or(otherwise);
            bb.term = Terminator::Jump(target_bb);
        }
    }
}

/// Fuse single-use temporary expression locals (such as `__match_expr` / `__if_expr` / `__inl_ret_*`)
/// into their sole destination local when `l_tmp` is only ever loaded once to immediately store into `l_dst`,
/// and `l_dst` has no other stores. This exposes `if`/`match`-constructed structs and enums to SROA!
fn fuse_temp_composite_locals(f: &mut MirFunction) {
    let param_locals: BTreeSet<LocalId> = f.params.iter().map(|p| p.local).collect();
    let mut addr_taken: BTreeSet<LocalId> = BTreeSet::new();
    let mut load_count: BTreeMap<LocalId, usize> = BTreeMap::new();
    let mut store_count: BTreeMap<LocalId, usize> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::AddrOfLocal(_, l) => {
                    addr_taken.insert(*l);
                }
                MirInst::LoadLocal(_, l) => {
                    *load_count.entry(*l).or_insert(0) += 1;
                }
                MirInst::StoreLocal(l, _) => {
                    *store_count.entry(*l).or_insert(0) += 1;
                }
                _ => {}
            }
        }
    }

    // Find pairs `(tmp_lid, dst_lid)` where `LoadLocal(v, tmp_lid)` is immediately followed by
    // `StoreLocal(dst_lid, v)`, `tmp_lid` has load_count == 1, `dst_lid` has store_count == 1,
    // and `v` is not used anywhere else.
    let mut vreg_use_count: BTreeMap<VReg, usize> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            visit_vregs(inst, &mut |v| {
                *vreg_use_count.entry(v).or_insert(0) += 1;
            });
        }
        match &bb.term {
            Terminator::Branch { cond, .. } => *vreg_use_count.entry(*cond).or_insert(0) += 1,
            Terminator::SwitchInt { scrutinee, .. } => {
                *vreg_use_count.entry(*scrutinee).or_insert(0) += 1
            }
            Terminator::Return(Some(v)) => *vreg_use_count.entry(*v).or_insert(0) += 1,
            _ => {}
        }
    }

    let mut rewrites: BTreeMap<LocalId, LocalId> = BTreeMap::new();
    let mut dead_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (bi, bb) in f.blocks.iter().enumerate() {
        for ii in 0..bb.insts.len().saturating_sub(1) {
            if let (MirInst::LoadLocal(v1, tmp_l), MirInst::StoreLocal(dst_l, v2)) =
                (&bb.insts[ii], &bb.insts[ii + 1])
                && v1 == v2
                && tmp_l != dst_l
                && !param_locals.contains(tmp_l)
                && !param_locals.contains(dst_l)
                && !addr_taken.contains(tmp_l)
                && !addr_taken.contains(dst_l)
                && load_count.get(tmp_l).copied().unwrap_or(0) == 1
                && store_count.get(dst_l).copied().unwrap_or(0) == 1
                && vreg_use_count.get(v1).copied().unwrap_or(0) == 2
                && !rewrites.contains_key(tmp_l)
                && !rewrites.contains_key(dst_l)
                && !rewrites.values().any(|&d| d == *tmp_l || d == *dst_l)
            {
                rewrites.insert(*tmp_l, *dst_l);
                dead_pairs.insert((bi, ii));
            }
        }
    }

    if rewrites.is_empty() {
        return;
    }

    for (bi, bb) in f.blocks.iter_mut().enumerate() {
        let mut new_insts = Vec::with_capacity(bb.insts.len());
        let mut ii = 0;
        while ii < bb.insts.len() {
            if dead_pairs.contains(&(bi, ii)) {
                ii += 2;
                continue;
            }
            let mut inst = bb.insts[ii].clone();
            if let MirInst::StoreLocal(ref mut l, _) = inst
                && let Some(&dst_l) = rewrites.get(l)
            {
                *l = dst_l;
            }
            new_insts.push(inst);
            ii += 1;
        }
        bb.insts = new_insts;
    }
}

/// Scalar Replacement of Aggregates (SROA) for non-escaping local `struct` (<= 8 fields) and
/// payload `enum` values! Replaces heap slab handles (`__obj_new`/`__obj_get`/`__obj_set`/
/// `__enum_make`/`__enum_tag`/`__enum_field`/`__drop_handle`) with plain scalar `MirLocal`
/// registers so GCC/Clang/Cranelift keep them 100% in CPU registers with ZERO heap allocations!
fn sroa_non_escaping_composites(f: &mut MirFunction) {
    let param_locals: BTreeSet<LocalId> = f.params.iter().map(|p| p.local).collect();

    // 1. Collect global constant integers, address-taken locals, and VReg definitions
    let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut addr_taken: BTreeSet<LocalId> = BTreeSet::new();
    let mut obj_new_def: BTreeMap<VReg, usize> = BTreeMap::new(); // dst_vreg -> nfields
    let mut enum_make_def: BTreeMap<VReg, [VReg; 4]> = BTreeMap::new(); // dst_vreg -> [tag,a0,a1,a2]
    let mut stores_to: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();
    let mut loads_from: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();

    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, c) => {
                    const_ints.insert(*d, *c);
                }
                MirInst::AddrOfLocal(_, l) => {
                    addr_taken.insert(*l);
                }
                MirInst::LoadLocal(d, l) => {
                    loads_from.entry(*l).or_default().push(*d);
                }
                MirInst::StoreLocal(l, s) => {
                    stores_to.entry(*l).or_default().push(*s);
                }
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    args,
                } => {
                    if callee == "__obj_new"
                        && args.len() == 1
                        && let Some(&n) = const_ints.get(&args[0])
                        && (0..=8).contains(&n)
                    {
                        obj_new_def.insert(*d, n as usize);
                    } else if callee == "__enum_make" && args.len() == 4 {
                        enum_make_def.insert(*d, [args[0], args[1], args[2], args[3]]);
                    }
                }
                _ => {}
            }
        }
    }

    enum SroaKind {
        Struct(usize),
        Enum,
    }

    // 2. Identify SROA-eligible locals and prove they NEVER escape!
    let mut candidates: BTreeMap<LocalId, (SroaKind, BTreeSet<VReg>)> = BTreeMap::new();
    for loc in &f.locals {
        if param_locals.contains(&loc.id) || loc.is_inout_ptr || addr_taken.contains(&loc.id) {
            continue;
        }
        let Some(srcs) = stores_to.get(&loc.id) else {
            continue;
        };
        if srcs.is_empty() {
            continue;
        }

        let kind = if srcs.iter().all(|v| obj_new_def.contains_key(v)) {
            let max_n = srcs.iter().map(|v| obj_new_def[v]).max().unwrap_or(0);
            // Safety: ensure no LoadLocal(_, loc.id) occurs between an __obj_new(src) and
            // StoreLocal(loc.id, src) (which would happen on `p = Point { x: p.x + 1, ... }`).
            let mut safe_order = true;
            for bb in &f.blocks {
                let mut open_new = false;
                for inst in &bb.insts {
                    match inst {
                        MirInst::Call {
                            dst: Some(d),
                            callee,
                            ..
                        } if callee == "__obj_new" && srcs.contains(d) => {
                            open_new = true;
                        }
                        MirInst::LoadLocal(_, l) if *l == loc.id && open_new => {
                            safe_order = false;
                        }
                        MirInst::StoreLocal(l, s) if *l == loc.id && srcs.contains(s) => {
                            open_new = false;
                        }
                        _ => {}
                    }
                }
                if open_new {
                    // __obj_new and StoreLocal were in different blocks -> stay conservative!
                    safe_order = false;
                }
            }
            if !safe_order {
                continue;
            }
            SroaKind::Struct(max_n)
        } else if srcs.iter().all(|v| enum_make_def.contains_key(v)) {
            SroaKind::Enum
        } else {
            continue;
        };

        let mut handle_vregs: BTreeSet<VReg> = srcs.iter().copied().collect();
        if let Some(lds) = loads_from.get(&loc.id) {
            handle_vregs.extend(lds.iter().copied());
        }

        // Verify EVERY use of every `v ∈ handle_vregs` across all blocks & terminators!
        let mut escapes = false;
        'check: for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::LoadLocal(d, l) if *l == loc.id && handle_vregs.contains(d) => {}
                    MirInst::StoreLocal(l, s) if *l == loc.id && handle_vregs.contains(s) => {}
                    MirInst::Call { dst, callee, args } => {
                        let touches = dst.is_some_and(|d| handle_vregs.contains(&d))
                            || args.iter().any(|a| handle_vregs.contains(a));
                        if !touches {
                            continue;
                        }
                        let allowed = match (&kind, callee.as_str()) {
                            (SroaKind::Struct(_), "__obj_new") => {
                                dst.is_some_and(|d| handle_vregs.contains(&d))
                                    && !args.iter().any(|a| handle_vregs.contains(a))
                            }
                            (SroaKind::Struct(max_n), "__obj_set") => {
                                args.len() == 3
                                    && handle_vregs.contains(&args[0])
                                    && !handle_vregs.contains(&args[1])
                                    && !handle_vregs.contains(&args[2])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                                    && const_ints
                                        .get(&args[1])
                                        .is_some_and(|&k| k >= 0 && (k as usize) < *max_n)
                            }
                            (SroaKind::Struct(max_n), "__obj_get") => {
                                args.len() == 2
                                    && handle_vregs.contains(&args[0])
                                    && !handle_vregs.contains(&args[1])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                                    && const_ints
                                        .get(&args[1])
                                        .is_some_and(|&k| k >= 0 && (k as usize) < *max_n)
                            }
                            (SroaKind::Struct(_), "__drop_handle") => {
                                args.len() == 2
                                    && const_ints.get(&args[0]) == Some(&4)
                                    && handle_vregs.contains(&args[1])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                            }
                            (SroaKind::Struct(_), "__obj_free") => {
                                args.len() == 1
                                    && handle_vregs.contains(&args[0])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                            }
                            (SroaKind::Enum, "__enum_make") => {
                                dst.is_some_and(|d| handle_vregs.contains(&d))
                                    && !args.iter().any(|a| handle_vregs.contains(a))
                            }
                            (SroaKind::Enum, "__enum_tag") => {
                                args.len() == 1
                                    && handle_vregs.contains(&args[0])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                            }
                            (SroaKind::Enum, "__enum_field") => {
                                args.len() == 2
                                    && handle_vregs.contains(&args[0])
                                    && !handle_vregs.contains(&args[1])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                                    && const_ints
                                        .get(&args[1])
                                        .is_some_and(|&k| (0..3).contains(&k))
                            }
                            (SroaKind::Enum, "__drop_handle") => {
                                args.len() == 2
                                    && const_ints.get(&args[0]) == Some(&5)
                                    && handle_vregs.contains(&args[1])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                            }
                            (SroaKind::Enum, "__enum_free") => {
                                args.len() == 1
                                    && handle_vregs.contains(&args[0])
                                    && !dst.is_some_and(|d| handle_vregs.contains(&d))
                            }
                            _ => false,
                        };
                        if !allowed {
                            escapes = true;
                            break 'check;
                        }
                    }
                    other => {
                        let mut hit = false;
                        visit_vregs(other, &mut |v| {
                            if handle_vregs.contains(&v) {
                                hit = true;
                            }
                        });
                        if hit {
                            escapes = true;
                            break 'check;
                        }
                    }
                }
            }
            match &bb.term {
                Terminator::Branch { cond, .. } if handle_vregs.contains(cond) => {
                    escapes = true;
                    break 'check;
                }
                Terminator::SwitchInt { scrutinee, .. } if handle_vregs.contains(scrutinee) => {
                    escapes = true;
                    break 'check;
                }
                Terminator::Return(Some(v)) if handle_vregs.contains(v) => {
                    escapes = true;
                    break 'check;
                }
                _ => {}
            }
        }

        if !escapes {
            candidates.insert(loc.id, (kind, handle_vregs));
        }
    }

    if candidates.is_empty() {
        return;
    }

    // 3. Allocate scalar field locals for every SROA'd composite local
    let mut next_local = max_local_id_in_fn(f);
    let mut next_vreg = max_vreg_in_fn(f);
    let mut struct_fields: BTreeMap<LocalId, Vec<LocalId>> = BTreeMap::new();
    let mut enum_fields: BTreeMap<LocalId, [LocalId; 4]> = BTreeMap::new(); // [tag, f0, f1, f2]
    let mut vreg_to_owner: BTreeMap<VReg, LocalId> = BTreeMap::new();

    for (lid, (kind, hvregs)) in &candidates {
        for &v in hvregs {
            vreg_to_owner.insert(v, *lid);
        }
        match kind {
            SroaKind::Struct(n) => {
                let mut flids = Vec::with_capacity(*n);
                for fi in 0..*n {
                    let fl = LocalId(next_local);
                    next_local += 1;
                    f.locals.push(MirLocal {
                        id: fl,
                        name: format!("__sroa_{}_f{fi}", lid.0),
                        ty: MirType::I64,
                        mutable: true,
                        is_inout_ptr: false,
                    });
                    flids.push(fl);
                }
                struct_fields.insert(*lid, flids);
            }
            SroaKind::Enum => {
                let mut arr = [LocalId(0); 4];
                for (slot, label) in ["tag", "f0", "f1", "f2"].iter().enumerate() {
                    let fl = LocalId(next_local);
                    next_local += 1;
                    f.locals.push(MirLocal {
                        id: fl,
                        name: format!("__sroa_{}_{label}", lid.0),
                        ty: MirType::I64,
                        mutable: true,
                        is_inout_ptr: false,
                    });
                    arr[slot] = fl;
                }
                enum_fields.insert(*lid, arr);
            }
        }
    }

    // 4. Rewrite instructions in-place to pure scalar `LoadLocal` / `StoreLocal`!
    for bb in &mut f.blocks {
        let mut new_insts = Vec::with_capacity(bb.insts.len());
        for inst in &bb.insts {
            match inst {
                MirInst::LoadLocal(_, l) | MirInst::StoreLocal(l, _)
                    if candidates.contains_key(l) => {}
                MirInst::Call { dst, callee, args } => {
                    if callee == "__obj_new"
                        && let Some(d) = dst
                        && let Some(&owner) = vreg_to_owner.get(d)
                        && let Some(flids) = struct_fields.get(&owner)
                    {
                        let z = VReg(next_vreg);
                        next_vreg += 1;
                        new_insts.push(MirInst::ConstInt(z, 0));
                        for &fl in flids {
                            new_insts.push(MirInst::StoreLocal(fl, z));
                        }
                        continue;
                    }
                    if callee == "__obj_set"
                        && args.len() == 3
                        && let Some(&owner) = vreg_to_owner.get(&args[0])
                        && let Some(flids) = struct_fields.get(&owner)
                        && let Some(&k) = const_ints.get(&args[1])
                        && let Some(&fl) = flids.get(k as usize)
                    {
                        new_insts.push(MirInst::StoreLocal(fl, args[2]));
                        if let Some(d) = dst {
                            new_insts.push(MirInst::ConstInt(*d, 0));
                        }
                        continue;
                    }
                    if callee == "__obj_get"
                        && args.len() == 2
                        && let Some(d) = dst
                        && let Some(&owner) = vreg_to_owner.get(&args[0])
                        && let Some(flids) = struct_fields.get(&owner)
                        && let Some(&k) = const_ints.get(&args[1])
                        && let Some(&fl) = flids.get(k as usize)
                    {
                        new_insts.push(MirInst::LoadLocal(*d, fl));
                        continue;
                    }
                    if callee == "__enum_make"
                        && args.len() == 4
                        && let Some(d) = dst
                        && let Some(&owner) = vreg_to_owner.get(d)
                        && let Some(elids) = enum_fields.get(&owner)
                    {
                        for i in 0..4 {
                            new_insts.push(MirInst::StoreLocal(elids[i], args[i]));
                        }
                        continue;
                    }
                    if callee == "__enum_tag"
                        && args.len() == 1
                        && let Some(d) = dst
                        && let Some(&owner) = vreg_to_owner.get(&args[0])
                        && let Some(elids) = enum_fields.get(&owner)
                    {
                        new_insts.push(MirInst::LoadLocal(*d, elids[0]));
                        continue;
                    }
                    if callee == "__enum_field"
                        && args.len() == 2
                        && let Some(d) = dst
                        && let Some(&owner) = vreg_to_owner.get(&args[0])
                        && let Some(elids) = enum_fields.get(&owner)
                        && let Some(&k) = const_ints.get(&args[1])
                        && (0..3).contains(&k)
                    {
                        new_insts.push(MirInst::LoadLocal(*d, elids[(k as usize) + 1]));
                        continue;
                    }
                    if (callee == "__drop_handle"
                        && args.len() == 2
                        && vreg_to_owner.contains_key(&args[1]))
                        || ((callee == "__obj_free" || callee == "__enum_free")
                            && args.len() == 1
                            && vreg_to_owner.contains_key(&args[0]))
                    {
                        if let Some(d) = dst {
                            new_insts.push(MirInst::ConstInt(*d, 0));
                        }
                        continue;
                    }
                    new_insts.push(inst.clone());
                }
                other => new_insts.push(other.clone()),
            }
        }
        bb.insts = new_insts;
    }
}

/// Modular accumulator mask hoisting (loop strength reduction):
/// For loops accumulating `acc = (acc + delta) & M` (or `-`, `*`) where `M = (1<<k)-1`
/// (e.g. `0x7FFFFFFFFFFFFFFF`, `0xFFFFFFFF`, `255`), `((a & M) op b) & M == (a op b) & M`
/// in 2's-complement modular arithmetic. Hoisting `& M` from the loop body to the unique
/// loop exit cuts the loop-carried dependency chain in half (2 cycles -> 1 cycle) while
/// remaining 100% bit-for-bit identical (including 0 iterations when `init & M == init`).
fn hoist_loop_accumulator_masks(f: &mut MirFunction) {
    let mut bb_index: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (idx, bb) in f.blocks.iter().enumerate() {
        bb_index.insert(bb.id, idx);
    }

    // Compute predecessor lists and global constant integers + address-taken locals + BitAnd mask candidates
    let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut addr_taken: BTreeSet<LocalId> = BTreeSet::new();
    let mut mask_vregs: BTreeSet<VReg> = BTreeSet::new();
    let mut candidate_locals: BTreeSet<LocalId> = BTreeSet::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, c) => {
                    const_ints.insert(*d, *c);
                }
                MirInst::AddrOfLocal(_, lid) => {
                    addr_taken.insert(*lid);
                }
                _ => {}
            }
        }
    }
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::BinOp(d, MirBinOp::BitAnd, a, b) => {
                    let is_mask = |v: &VReg| {
                        const_ints
                            .get(v)
                            .is_some_and(|&m| m > 0 && (m & (m.wrapping_add(1))) == 0)
                    };
                    if is_mask(a) || is_mask(b) {
                        mask_vregs.insert(*d);
                    }
                }
                MirInst::StoreLocal(lid, sv) if mask_vregs.contains(sv) => {
                    candidate_locals.insert(*lid);
                }
                _ => {}
            }
        }
    }
    if candidate_locals.is_empty() {
        return;
    }
    for bb in &f.blocks {
        match &bb.term {
            Terminator::Jump(t) => preds.entry(*t).or_default().push(bb.id),
            Terminator::Branch {
                then_bb, else_bb, ..
            } => {
                preds.entry(*then_bb).or_default().push(bb.id);
                preds.entry(*else_bb).or_default().push(bb.id);
            }
            Terminator::SwitchInt {
                targets, otherwise, ..
            } => {
                for &(_, tb) in targets {
                    preds.entry(tb).or_default().push(bb.id);
                }
                preds.entry(*otherwise).or_default().push(bb.id);
            }
            Terminator::Return(_) => {}
        }
    }

    let mut next_vreg = max_vreg_in_fn(f);
    let mut pending_exit_masks: Vec<(BlockId, LocalId, i64)> = Vec::new();
    let mut pending_rewrites: Vec<(BlockId, usize, LocalId, VReg)> = Vec::new();

    for head_bb in &f.blocks {
        let Terminator::Branch {
            then_bb, else_bb, ..
        } = head_bb.term
        else {
            continue;
        };
        let head_id = head_bb.id;
        // Identify which arm is the loop body (reaches back to `head_id`) and which is `exit_bb`
        let try_loop = |body_start: BlockId, exit_id: BlockId| -> Option<BTreeSet<BlockId>> {
            // Require `exit_id` to have `head_id` as its sole predecessor (no early `break` bypassing exit mask)
            let exit_preds = preds.get(&exit_id)?;
            if exit_preds.len() != 1 || exit_preds[0] != head_id {
                return None;
            }
            let mut body_set: BTreeSet<BlockId> = BTreeSet::new();
            let mut stack = vec![body_start];
            let mut saw_backedge = false;
            while let Some(cur) = stack.pop() {
                if cur == head_id {
                    saw_backedge = true;
                    continue;
                }
                if cur == exit_id {
                    // Internal branch to exit_id (shouldn't happen since exit_preds == [head_id])
                    return None;
                }
                if !body_set.insert(cur) {
                    continue;
                }
                let &ci = bb_index.get(&cur)?;
                match &f.blocks[ci].term {
                    Terminator::Jump(t) => stack.push(*t),
                    Terminator::Branch {
                        then_bb: a,
                        else_bb: b,
                        ..
                    } => {
                        stack.push(*a);
                        stack.push(*b);
                    }
                    Terminator::SwitchInt {
                        targets, otherwise, ..
                    } => {
                        for &(_, tb) in targets {
                            stack.push(tb);
                        }
                        stack.push(*otherwise);
                    }
                    Terminator::Return(_) => return None,
                }
            }
            // Verify every predecessor of every body block (except body_start) is inside body_set
            for &bid in &body_set {
                if let Some(ps) = preds.get(&bid) {
                    for &p in ps {
                        if p != head_id && !body_set.contains(&p) {
                            return None;
                        }
                    }
                }
            }
            saw_backedge.then_some(body_set)
        };

        let (body_set, exit_id) = if let Some(bs) = try_loop(then_bb, else_bb) {
            (bs, else_bb)
        } else if let Some(bs) = try_loop(else_bb, then_bb) {
            (bs, then_bb)
        } else {
            continue;
        };

        // Check candidate `I64`/`U64` locals that have a masked `StoreLocal`
        for loc in &f.locals {
            if !candidate_locals.contains(&loc.id)
                || !matches!(loc.ty, MirType::I64 | MirType::U64)
                || loc.is_inout_ptr
                || addr_taken.contains(&loc.id)
            {
                continue;
            }
            // `acc` must not be touched in `head_bb`
            let touched_in_head = head_bb.insts.iter().any(|i| {
                matches!(i, MirInst::LoadLocal(_, l) | MirInst::StoreLocal(l, _) if *l == loc.id)
            });
            if touched_in_head {
                continue;
            }
            // Count loads and stores of `loc.id` across `body_set`
            let mut body_loads: Vec<(BlockId, usize, VReg)> = Vec::new();
            let mut body_stores: Vec<(BlockId, usize, VReg)> = Vec::new();
            for &bid in &body_set {
                let bb = &f.blocks[bb_index[&bid]];
                for (ii, inst) in bb.insts.iter().enumerate() {
                    match inst {
                        MirInst::LoadLocal(d, l) if *l == loc.id => body_loads.push((bid, ii, *d)),
                        MirInst::StoreLocal(l, s) if *l == loc.id => {
                            body_stores.push((bid, ii, *s))
                        }
                        _ => {}
                    }
                }
            }
            if body_loads.len() != 1 || body_stores.len() != 1 {
                continue;
            }
            let (ld_bb, ld_idx, ld_vreg) = body_loads[0];
            let (st_bb, st_idx, st_vreg) = body_stores[0];
            if ld_bb != st_bb || ld_idx >= st_idx {
                continue;
            }

            let bb = &f.blocks[bb_index[&st_bb]];
            // Locate `st_vreg = BinOp(BitAnd, sum_v, mask_v)` in `bb`
            let mut found_mask: Option<(VReg, i64)> = None;
            for inst in &bb.insts[ld_idx + 1..st_idx] {
                if let MirInst::BinOp(d, MirBinOp::BitAnd, a, b) = inst
                    && *d == st_vreg
                {
                    if let Some(&m) = const_ints.get(b)
                        && m > 0
                        && (m & (m.wrapping_add(1))) == 0
                    {
                        found_mask = Some((*a, m));
                    } else if let Some(&m) = const_ints.get(a)
                        && m > 0
                        && (m & (m.wrapping_add(1))) == 0
                    {
                        found_mask = Some((*b, m));
                    }
                }
            }
            let Some((sum_v, mask_val)) = found_mask else {
                continue;
            };

            // Verify every instruction consuming `ld_vreg` (or anything derived from it)
            // stays strictly within modular ops (`IAdd`, `ISub`, `IMul`, `BitAnd`) up to `st_vreg`,
            // and `st_vreg` is only used by `StoreLocal(loc.id, st_vreg)`.
            let mut tainted: BTreeSet<VReg> = BTreeSet::new();
            tainted.insert(ld_vreg);
            let mut valid_chain = true;
            for (ii, inst) in bb.insts.iter().enumerate() {
                if ii == ld_idx || ii == st_idx {
                    continue;
                }
                let mut uses_tainted = false;
                visit_vregs(inst, &mut |v| {
                    if tainted.contains(&v) {
                        uses_tainted = true;
                    }
                });
                if !uses_tainted {
                    continue;
                }
                match inst {
                    MirInst::BinOp(
                        d,
                        MirBinOp::IAdd | MirBinOp::IAddNsw | MirBinOp::ISub | MirBinOp::IMul,
                        _,
                        _,
                    ) => {
                        tainted.insert(*d);
                    }
                    MirInst::BinOp(d, MirBinOp::BitAnd, _, _) if *d == st_vreg => {
                        tainted.insert(*d);
                    }
                    _ => {
                        valid_chain = false;
                        break;
                    }
                }
            }
            if !valid_chain || !tainted.contains(&sum_v) {
                continue;
            }
            // Ensure no other block or terminator uses any tainted VReg
            for other_bb in &f.blocks {
                if other_bb.id != st_bb {
                    for inst in &other_bb.insts {
                        visit_vregs(inst, &mut |v| {
                            if tainted.contains(&v) {
                                valid_chain = false;
                            }
                        });
                    }
                }
                match &other_bb.term {
                    Terminator::Branch { cond, .. } if tainted.contains(cond) => {
                        valid_chain = false;
                    }
                    Terminator::SwitchInt { scrutinee, .. } if tainted.contains(scrutinee) => {
                        valid_chain = false;
                    }
                    Terminator::Return(Some(v)) if tainted.contains(v) => {
                        valid_chain = false;
                    }
                    _ => {}
                }
            }
            if !valid_chain {
                continue;
            }

            // Soundness for 0-iteration loops: verify every non-loop store to `loc.id`
            // is already in `0..=mask_val` (e.g. `var acc = 0`) and `loc.id` is not a param.
            if f.params.iter().any(|p| p.local == loc.id) {
                continue;
            }
            let mut init_safe = true;
            for other_bb in &f.blocks {
                if body_set.contains(&other_bb.id) {
                    continue;
                }
                for inst in &other_bb.insts {
                    if let MirInst::StoreLocal(l, src) = inst
                        && *l == loc.id
                        && !const_ints.get(src).is_some_and(|&c| (c & mask_val) == c)
                    {
                        init_safe = false;
                    }
                }
            }
            if !init_safe {
                continue;
            }

            pending_rewrites.push((st_bb, st_idx, loc.id, sum_v));
            pending_exit_masks.push((exit_id, loc.id, mask_val));
        }
    }

    for (bb_id, st_idx, lid, sum_v) in pending_rewrites {
        if let Some(&bi) = bb_index.get(&bb_id) {
            f.blocks[bi].insts[st_idx] = MirInst::StoreLocal(lid, sum_v);
        }
    }
    for (exit_id, lid, mask_val) in pending_exit_masks {
        if let Some(&ei) = bb_index.get(&exit_id) {
            let v_old = VReg(next_vreg);
            next_vreg += 1;
            let v_mask = VReg(next_vreg);
            next_vreg += 1;
            let v_res = VReg(next_vreg);
            next_vreg += 1;
            let prefix = [
                MirInst::LoadLocal(v_old, lid),
                MirInst::ConstInt(v_mask, mask_val),
                MirInst::BinOp(v_res, MirBinOp::BitAnd, v_old, v_mask),
                MirInst::StoreLocal(lid, v_res),
            ];
            f.blocks[ei].insts.splice(0..0, prefix);
        }
    }
}

/// Overflow-sound non-negative upper-bound analysis (`0 <= v <= hi <= i64::MAX`):
/// Whenever both operands of signed `IDiv` / `IRem` are proven non-negative, lower them to
/// unsigned `UDiv` / `URem` so power-of-2 divisors compile to single `>> k` / `& (2^k - 1)`
/// instructions with zero signed negative-fixup overhead!
fn lower_nonneg_div_rem(f: &mut MirFunction) {
    const I64_MAX_U: u64 = i64::MAX as u64;
    let param_locals: BTreeSet<LocalId> = f.params.iter().map(|p| p.local).collect();
    let mut addr_taken: BTreeSet<LocalId> = BTreeSet::new();
    let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut loads_of: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut stores_to: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();

    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, c) => {
                    const_ints.insert(*d, *c);
                }
                MirInst::AddrOfLocal(_, l) => {
                    addr_taken.insert(*l);
                }
                MirInst::LoadLocal(d, l) => {
                    loads_of.insert(*d, *l);
                }
                MirInst::StoreLocal(l, s) => {
                    stores_to.entry(*l).or_default().push(*s);
                }
                _ => {}
            }
        }
    }

    // Resolve single-store constant/container-length locals (e.g. `for i in 0..5000000` stores
    // `5000000` into `__end`, or `let n = buf.len()` stores a non-negative length `<= 2^40`).
    let mut bounded_vreg_hi: BTreeMap<VReg, u64> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, c) if *c >= 0 => {
                    bounded_vreg_hi.insert(*d, *c as u64);
                }
                MirInst::SliceLen(d, _) => {
                    bounded_vreg_hi.insert(*d, 1u64 << 40);
                }
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    ..
                } if matches!(
                    callee.as_str(),
                    "buf_len"
                        | "arr_len"
                        | "vec_len"
                        | "soa_len"
                        | "map_len"
                        | "str_len"
                        | "slice_len_val"
                ) =>
                {
                    bounded_vreg_hi.insert(*d, 1u64 << 40);
                }
                _ => {}
            }
        }
    }
    let mut local_bound_hi: BTreeMap<LocalId, u64> = BTreeMap::new();
    for (&lid, srcs) in &stores_to {
        if !param_locals.contains(&lid)
            && !addr_taken.contains(&lid)
            && srcs.len() == 1
            && let Some(&hi) = bounded_vreg_hi.get(&srcs[0])
        {
            local_bound_hi.insert(lid, hi);
        }
    }
    let resolve_bound_hi = |v: &VReg| -> Option<u64> {
        bounded_vreg_hi
            .get(v)
            .copied()
            .or_else(|| loads_of.get(v).and_then(|l| local_bound_hi.get(l).copied()))
    };

    // Identify bounded induction variables: initialized to `c >= 0`, incremented only by `l + k`
    // (`0 <= k <= 1024`), and compared via `Lt(l, N)` or `Le(l, N)` with `0 <= N <= I64_MAX_U - 1024`.
    // Identify induction-variable bounds ONLY from `CondBranch` terminators whose `then_bb`
    // dominates every increment store to `lid` (preventing dead/non-gating comparisons like
    // `let _ = i < 10` from miscompiling wrapping signed division or emitting UB `IAddNsw`).
    let mut iv_upper: BTreeMap<LocalId, u64> = BTreeMap::new();
    let mut cmp_bounds: BTreeMap<LocalId, u64> = BTreeMap::new();
    let mut cond_lt_iv: BTreeMap<VReg, (LocalId, u64)> = BTreeMap::new();
    let mut vreg_cmp_info: BTreeMap<VReg, (LocalId, u64)> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::BinOp(d, op @ (MirBinOp::Lt | MirBinOp::Le), a, b) = inst
                && let Some(&lid) = loads_of.get(a)
                && let Some(bound) = resolve_bound_hi(b)
            {
                let hi = if *op == MirBinOp::Lt {
                    bound
                } else {
                    bound.saturating_add(1)
                };
                vreg_cmp_info.insert(*d, (lid, hi));
            }
        }
    }
    let mut succs_map: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for bb in &f.blocks {
        let mut s = Vec::new();
        match &bb.term {
            Terminator::Jump(t) => s.push(*t),
            Terminator::Branch {
                then_bb, else_bb, ..
            } => {
                s.push(*then_bb);
                s.push(*else_bb);
            }
            Terminator::SwitchInt {
                targets, otherwise, ..
            } => {
                for &(_, tb) in targets {
                    s.push(tb);
                }
                s.push(*otherwise);
            }
            Terminator::Return(_) => {}
        }
        succs_map.insert(bb.id, s);
    }
    let entry_bb = f.blocks.first().map(|b| b.id);
    // Collect `cond_lt_iv` only from actual `Terminator::Branch` guards, and record each
    // `(lid, hi, then_bb)` guard so we can verify `then_bb` dominates all increments of `lid`.
    let mut guard_blocks_for_iv: BTreeMap<LocalId, Vec<(BlockId, u64)>> = BTreeMap::new();
    for bb in &f.blocks {
        if let Terminator::Branch { cond, then_bb, .. } = &bb.term
            && let Some(&(lid, hi)) = vreg_cmp_info.get(cond)
        {
            cond_lt_iv.insert(*cond, (lid, hi));
            guard_blocks_for_iv
                .entry(lid)
                .or_default()
                .push((*then_bb, hi));
        }
    }

    // Check which locals are strictly non-negative bounded IVs (`init >= 0` + `l + k` step <= bound)
    let mut vreg_add_inc: BTreeMap<VReg, (LocalId, u64)> = BTreeMap::new();
    let mut inc_store_blocks: BTreeMap<LocalId, BTreeSet<BlockId>> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::BinOp(d, MirBinOp::IAdd, a, b) = inst {
                if let (Some(&lid), Some(&k)) = (loads_of.get(a), const_ints.get(b))
                    && (0..=1024).contains(&k)
                {
                    vreg_add_inc.insert(*d, (lid, k as u64));
                } else if let (Some(&lid), Some(&k)) = (loads_of.get(b), const_ints.get(a))
                    && (0..=1024).contains(&k)
                {
                    vreg_add_inc.insert(*d, (lid, k as u64));
                }
            }
        }
        for inst in &bb.insts {
            if let MirInst::StoreLocal(lid, src) = inst
                && vreg_add_inc.contains_key(src)
            {
                inc_store_blocks.entry(*lid).or_default().insert(bb.id);
            }
        }
    }
    // Helper: does `guard_bb` strictly dominate every block in `inc_bbs`?
    let guard_dominates_all = |guard_bb: BlockId, inc_bbs: &BTreeSet<BlockId>| -> bool {
        let Some(entry) = entry_bb else {
            return false;
        };
        if entry == guard_bb {
            return true;
        }
        // BFS from `entry` avoiding `guard_bb`: if any `inc_bb` is reachable without passing
        // through `guard_bb`, then `guard_bb` does NOT dominate that increment!
        let mut seen = BTreeSet::new();
        let mut work = vec![entry];
        seen.insert(entry);
        while let Some(cur) = work.pop() {
            if inc_bbs.contains(&cur) {
                return false;
            }
            if let Some(ns) = succs_map.get(&cur) {
                for &nxt in ns {
                    if nxt != guard_bb && seen.insert(nxt) {
                        work.push(nxt);
                    }
                }
            }
        }
        true
    };
    for (&lid, guards) in &guard_blocks_for_iv {
        let Some(inc_bbs) = inc_store_blocks.get(&lid) else {
            continue;
        };
        for &(then_bb, hi) in guards {
            if guard_dominates_all(then_bb, inc_bbs) {
                cmp_bounds
                    .entry(lid)
                    .and_modify(|cur| *cur = (*cur).min(hi))
                    .or_insert(hi);
            }
        }
    }
    for (&lid, &bound) in &cmp_bounds {
        if param_locals.contains(&lid) || addr_taken.contains(&lid) || bound > I64_MAX_U - 1024 {
            continue;
        }
        let Some(srcs) = stores_to.get(&lid) else {
            continue;
        };
        let mut ok = !srcs.is_empty();
        let mut max_step = 0u64;
        for &s in srcs {
            if let Some(&c) = const_ints.get(&s)
                && c >= 0
                && (c as u64) <= bound
            {
                continue;
            }
            if let Some(&(inc_lid, step)) = vreg_add_inc.get(&s)
                && inc_lid == lid
            {
                max_step = max_step.max(step);
                continue;
            }
            ok = false;
            break;
        }
        if ok && bound.saturating_add(max_step) <= I64_MAX_U {
            iv_upper.insert(lid, bound + max_step);
        }
    }

    // Fixed-point propagation of `local_hi` and `vreg_hi` (at most 4 iterations)
    let mut local_hi: BTreeMap<LocalId, u64> = iv_upper.clone();
    let mut vreg_hi: BTreeMap<VReg, u64> = BTreeMap::new();

    for _ in 0..4 {
        vreg_hi.clear();
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::ConstInt(d, c) if *c >= 0 => {
                        vreg_hi.insert(*d, *c as u64);
                    }
                    MirInst::ConstBool(d, _) => {
                        vreg_hi.insert(*d, 1);
                    }
                    MirInst::LoadLocal(d, l) => {
                        if let Some(&hi) = local_hi.get(l) {
                            vreg_hi.insert(*d, hi);
                        }
                    }
                    MirInst::SliceLen(d, _) => {
                        vreg_hi.insert(*d, 1u64 << 48);
                    }
                    MirInst::BitStructFieldLoad { dst, byte_size, .. } if *byte_size <= 4 => {
                        let bits = (*byte_size as u32) * 8;
                        vreg_hi.insert(*dst, (1u64 << bits) - 1);
                    }
                    MirInst::Call {
                        dst: Some(d),
                        callee,
                        ..
                    } if matches!(
                        callee.as_str(),
                        "buf_len"
                            | "arr_len"
                            | "vec_len"
                            | "map_len"
                            | "str_len"
                            | "svec_len"
                            | "smap_len"
                            | "ctz64"
                            | "clz64"
                    ) =>
                    {
                        vreg_hi.insert(*d, 1u64 << 48);
                    }
                    MirInst::BinOp(d, op, a, b) => match op {
                        MirBinOp::BitAnd => {
                            let hi = match (vreg_hi.get(a), vreg_hi.get(b)) {
                                (Some(&ha), Some(&hb)) => Some(ha.min(hb)),
                                (Some(&ha), None) => Some(ha),
                                (None, Some(&hb)) => Some(hb),
                                (None, None) => None,
                            };
                            if let Some(h) = hi {
                                vreg_hi.insert(*d, h);
                            }
                        }
                        MirBinOp::UShr => {
                            if let Some(&s) = const_ints.get(b)
                                && (1..=63).contains(&s)
                            {
                                vreg_hi.insert(*d, u64::MAX >> (s as u32));
                            }
                        }
                        MirBinOp::IAdd | MirBinOp::IAddNsw => {
                            if let (Some(&ha), Some(&hb)) = (vreg_hi.get(a), vreg_hi.get(b))
                                && let Some(s) = ha.checked_add(hb)
                                && s <= I64_MAX_U
                            {
                                vreg_hi.insert(*d, s);
                            }
                        }
                        MirBinOp::IMul => {
                            if let (Some(&ha), Some(&hb)) = (vreg_hi.get(a), vreg_hi.get(b))
                                && let Some(p) = ha.checked_mul(hb)
                                && p <= I64_MAX_U
                            {
                                vreg_hi.insert(*d, p);
                            }
                        }
                        MirBinOp::IDiv | MirBinOp::UDiv => {
                            if let (Some(&ha), Some(&cb)) = (vreg_hi.get(a), const_ints.get(b))
                                && cb > 0
                            {
                                vreg_hi.insert(*d, ha / (cb as u64));
                            }
                        }
                        MirBinOp::IRem | MirBinOp::URem => {
                            if let (Some(&ha), Some(&cb)) = (vreg_hi.get(a), const_ints.get(b))
                                && cb > 0
                            {
                                vreg_hi.insert(*d, ha.min((cb - 1) as u64));
                            }
                        }
                        MirBinOp::Eq
                        | MirBinOp::Ne
                        | MirBinOp::Lt
                        | MirBinOp::Le
                        | MirBinOp::Gt
                        | MirBinOp::Ge
                        | MirBinOp::ULt
                        | MirBinOp::ULe
                        | MirBinOp::UGt
                        | MirBinOp::UGe
                        | MirBinOp::FEq
                        | MirBinOp::FNe
                        | MirBinOp::FLt
                        | MirBinOp::FLe
                        | MirBinOp::FGt
                        | MirBinOp::FGe => {
                            vreg_hi.insert(*d, 1);
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }

        let mut changed = false;
        for (lid, srcs) in &stores_to {
            if param_locals.contains(lid) || addr_taken.contains(lid) || local_hi.contains_key(lid)
            {
                continue;
            }
            if !srcs.is_empty() && srcs.iter().all(|s| vreg_hi.contains_key(s)) {
                let max_h = srcs.iter().map(|s| vreg_hi[s]).max().unwrap_or(0);
                local_hi.insert(*lid, max_h);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Collect blocks directly entered via a loop-header branch `if (iv < bound)` where
    // `iv` is a proven non-negative bounded IV (`bound <= I64_MAX_U - 1024`), and promote
    // `iv + k` increments inside those guarded loop bodies to `IAddNsw` so GCC/LLVM SCEV
    // proves `iv >= 0`, eliminates bounds checks, and auto-vectorizes!
    let mut nsw_iv_vregs: BTreeSet<VReg> = BTreeSet::new();
    if !iv_upper.is_empty() {
        let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        let mut guarded_then: BTreeMap<BlockId, LocalId> = BTreeMap::new();
        for bb in &f.blocks {
            match &bb.term {
                Terminator::Jump(t) => preds.entry(*t).or_default().push(bb.id),
                Terminator::Branch {
                    cond,
                    then_bb,
                    else_bb,
                } => {
                    preds.entry(*then_bb).or_default().push(bb.id);
                    preds.entry(*else_bb).or_default().push(bb.id);
                    if let Some(&(lid, hi)) = cond_lt_iv.get(cond)
                        && iv_upper.contains_key(&lid)
                        && hi <= I64_MAX_U - 1024
                    {
                        guarded_then.insert(*then_bb, lid);
                    }
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, tb) in targets {
                        preds.entry(tb).or_default().push(bb.id);
                    }
                    preds.entry(*otherwise).or_default().push(bb.id);
                }
                Terminator::Return(_) => {}
            }
        }
        // Any `iv + k` in a block whose sole predecessor is the `iv < bound` branch (or
        // whose `iv` is in `iv_upper` and has at most 1 non-init store in the function!)
        // is guaranteed strictly `< I64_MAX_U` before adding `k <= 1024`.
        for bb in &f.blocks {
            let sole_guarded_iv = preds
                .get(&bb.id)
                .filter(|ps| ps.len() == 1)
                .and_then(|_| guarded_then.get(&bb.id).copied());
            for inst in &bb.insts {
                if let MirInst::BinOp(d, MirBinOp::IAdd, _, _) = inst
                    && let Some(&(inc_lid, step)) = vreg_add_inc.get(d)
                    && let Some(&hi) = iv_upper.get(&inc_lid)
                    && hi.saturating_add(step) <= I64_MAX_U
                    && (sole_guarded_iv == Some(inc_lid)
                        || stores_to.get(&inc_lid).is_some_and(|ss| {
                            ss.iter().filter(|s| vreg_add_inc.contains_key(s)).count() == 1
                                && guarded_then.values().any(|&g| g == inc_lid)
                        }))
                {
                    nsw_iv_vregs.insert(*d);
                }
            }
        }
    }

    // Rewrite proven non-negative signed `IDiv`/`IRem` -> unsigned `UDiv`/`URem`,
    // and proven non-overflowing bounded IV increments -> `IAddNsw`!
    for bb in &mut f.blocks {
        for inst in &mut bb.insts {
            if let MirInst::BinOp(d, op, a, b) = inst {
                if *op == MirBinOp::IAdd && nsw_iv_vregs.contains(d) {
                    *op = MirBinOp::IAddNsw;
                } else if vreg_hi.contains_key(a) && vreg_hi.contains_key(b) {
                    match op {
                        MirBinOp::IDiv => *op = MirBinOp::UDiv,
                        MirBinOp::IRem => *op = MirBinOp::URem,
                        _ => {}
                    }
                }
            }
        }
    }
}

/// Structure-of-Arrays (SoA) scalarization for non-escaping local `Vec<FlatStruct>` (`1..=4` fields):
/// Replaces boxed `TkObj` heap allocations inside a local `Vec` with `N` contiguous `IntArr`
/// column arrays (`col_0..col_{N-1}`), turning `pts.push(Point { x, y })` into flat column pushes
/// and `pts[i].x` / `for p in pts { p.x }` into direct contiguous `arr_get(col_0, i)` loads!
fn sroa_flat_struct_vecs(f: &mut MirFunction) {
    let param_locals: BTreeSet<LocalId> = f.params.iter().map(|p| p.local).collect();
    let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut addr_taken: BTreeSet<LocalId> = BTreeSet::new();
    let mut stores_to: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();
    let mut loads_from: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();
    let mut vec_ctor_cap: BTreeMap<VReg, Option<VReg>> = BTreeMap::new(); // dst -> optional cap VReg
    let mut obj_new_n: BTreeMap<VReg, usize> = BTreeMap::new();

    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, c) => {
                    const_ints.insert(*d, *c);
                }
                MirInst::AddrOfLocal(_, l) => {
                    addr_taken.insert(*l);
                }
                MirInst::StoreLocal(l, s) => {
                    stores_to.entry(*l).or_default().push(*s);
                }
                MirInst::LoadLocal(d, l) => {
                    loads_from.entry(*l).or_default().push(*d);
                }
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    args,
                } => {
                    if callee == "vec_new" && args.is_empty() {
                        vec_ctor_cap.insert(*d, None);
                    } else if callee == "vec_with_capacity" && args.len() == 1 {
                        vec_ctor_cap.insert(*d, Some(args[0]));
                    } else if callee == "__obj_new"
                        && args.len() == 1
                        && let Some(&n) = const_ints.get(&args[0])
                        && (1..=4).contains(&n)
                    {
                        obj_new_n.insert(*d, n as usize);
                    }
                }
                _ => {}
            }
        }
    }

    struct SoaPlan {
        vec_lid: LocalId,
        nfields: usize,
        vec_vregs: BTreeSet<VReg>,
        pushed_objs: BTreeMap<VReg, Vec<Option<VReg>>>, // obj_vreg -> field vals[0..N]
        get_vregs: BTreeSet<VReg>,
        elem_locals: BTreeSet<LocalId>,
    }

    let mut plans: Vec<SoaPlan> = Vec::new();
    let mut claimed_objs: BTreeSet<VReg> = BTreeSet::new();

    for loc in &f.locals {
        if loc.ty != MirType::Vec
            || param_locals.contains(&loc.id)
            || loc.is_inout_ptr
            || addr_taken.contains(&loc.id)
        {
            continue;
        }
        let Some(srcs) = stores_to.get(&loc.id) else {
            continue;
        };
        if srcs.len() != 1 || !vec_ctor_cap.contains_key(&srcs[0]) {
            continue;
        }
        let mut vec_vregs: BTreeSet<VReg> = BTreeSet::new();
        vec_vregs.insert(srcs[0]);
        if let Some(lds) = loads_from.get(&loc.id) {
            vec_vregs.extend(lds.iter().copied());
        }

        let mut ok = true;
        let mut nfields: Option<usize> = None;
        let mut pushed_obj_set: BTreeSet<VReg> = BTreeSet::new();
        let mut get_vregs: BTreeSet<VReg> = BTreeSet::new();

        'scan_vec: for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::LoadLocal(d, l) if *l == loc.id && vec_vregs.contains(d) => {}
                    MirInst::StoreLocal(l, s) if *l == loc.id && vec_vregs.contains(s) => {}
                    MirInst::Call { dst, callee, args } => {
                        let touches = dst.is_some_and(|d| vec_vregs.contains(&d))
                            || args.iter().any(|a| vec_vregs.contains(a));
                        if !touches {
                            continue;
                        }
                        match callee.as_str() {
                            "vec_new" | "vec_with_capacity"
                                if dst.is_some_and(|d| vec_vregs.contains(&d)) => {}
                            "vec_push"
                                if args.len() == 2
                                    && vec_vregs.contains(&args[0])
                                    && !vec_vregs.contains(&args[1]) =>
                            {
                                let Some(&nf) = obj_new_n.get(&args[1]) else {
                                    ok = false;
                                    break 'scan_vec;
                                };
                                if claimed_objs.contains(&args[1]) {
                                    ok = false;
                                    break 'scan_vec;
                                }
                                if let Some(prev) = nfields {
                                    if prev != nf {
                                        ok = false;
                                        break 'scan_vec;
                                    }
                                } else {
                                    nfields = Some(nf);
                                }
                                pushed_obj_set.insert(args[1]);
                            }
                            "vec_len" if args.len() == 1 && vec_vregs.contains(&args[0]) => {}
                            "vec_get"
                                if args.len() == 2
                                    && vec_vregs.contains(&args[0])
                                    && !vec_vregs.contains(&args[1]) =>
                            {
                                if let Some(d) = dst {
                                    get_vregs.insert(*d);
                                }
                            }
                            "__drop_handle"
                                if args.len() == 2
                                    && const_ints.get(&args[0]) == Some(&1)
                                    && vec_vregs.contains(&args[1]) => {}
                            "vec_free" if args.len() == 1 && vec_vregs.contains(&args[0]) => {}
                            _ => {
                                ok = false;
                                break 'scan_vec;
                            }
                        }
                    }
                    other => {
                        let mut hit = false;
                        visit_vregs(other, &mut |v| {
                            if vec_vregs.contains(&v) {
                                hit = true;
                            }
                        });
                        if hit {
                            ok = false;
                            break 'scan_vec;
                        }
                    }
                }
            }
            match &bb.term {
                Terminator::Branch { cond, .. } if vec_vregs.contains(cond) => {
                    ok = false;
                    break;
                }
                Terminator::SwitchInt { scrutinee, .. } if vec_vregs.contains(scrutinee) => {
                    ok = false;
                    break;
                }
                Terminator::Return(Some(v)) if vec_vregs.contains(v) => {
                    ok = false;
                    break;
                }
                _ => {}
            }
        }
        let Some(nf) = nfields else { continue };
        if !ok || pushed_obj_set.is_empty() {
            continue;
        }

        // Verify pushed `__obj_new` objects NEVER escape outside `__obj_set` + `vec_push`,
        // and collect their field value VRegs!
        let mut pushed_objs: BTreeMap<VReg, Vec<Option<VReg>>> = BTreeMap::new();
        for &ov in &pushed_obj_set {
            pushed_objs.insert(ov, vec![None; nf]);
        }
        'scan_objs: for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::Call { dst, callee, args } => {
                        let touches = dst.is_some_and(|d| pushed_obj_set.contains(&d))
                            || args.iter().any(|a| pushed_obj_set.contains(a));
                        if !touches {
                            continue;
                        }
                        if callee == "__obj_new" && dst.is_some_and(|d| pushed_obj_set.contains(&d))
                        {
                            continue;
                        }
                        if callee == "__obj_set"
                            && args.len() == 3
                            && pushed_obj_set.contains(&args[0])
                            && !pushed_obj_set.contains(&args[2])
                            && let Some(&k) = const_ints.get(&args[1])
                            && k >= 0
                            && (k as usize) < nf
                        {
                            if let Some(slot) = pushed_objs.get_mut(&args[0]) {
                                slot[k as usize] = Some(args[2]);
                            }
                            continue;
                        }
                        if callee == "vec_push"
                            && args.len() == 2
                            && vec_vregs.contains(&args[0])
                            && pushed_obj_set.contains(&args[1])
                        {
                            continue;
                        }
                        ok = false;
                        break 'scan_objs;
                    }
                    other => {
                        let mut hit = false;
                        visit_vregs(other, &mut |v| {
                            if pushed_obj_set.contains(&v) {
                                hit = true;
                            }
                        });
                        if hit {
                            ok = false;
                            break 'scan_objs;
                        }
                    }
                }
            }
            match &bb.term {
                Terminator::Branch { cond, .. } if pushed_obj_set.contains(cond) => {
                    ok = false;
                    break;
                }
                Terminator::SwitchInt { scrutinee, .. } if pushed_obj_set.contains(scrutinee) => {
                    ok = false;
                    break;
                }
                Terminator::Return(Some(v)) if pushed_obj_set.contains(v) => {
                    ok = false;
                    break;
                }
                _ => {}
            }
        }
        if !ok {
            continue;
        }

        // Verify `vec_get` results (and any local they're stored into, e.g. `for p in pts`)
        // are ONLY read via `__obj_get(_, k)` and never escape!
        let mut elem_locals: BTreeSet<LocalId> = BTreeSet::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::StoreLocal(l, s) = inst
                    && get_vregs.contains(s)
                {
                    if param_locals.contains(l) || addr_taken.contains(l) {
                        ok = false;
                        break;
                    }
                    if let Some(all_s) = stores_to.get(l)
                        && all_s.iter().all(|sv| get_vregs.contains(sv))
                    {
                        elem_locals.insert(*l);
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if !ok {
            continue;
        }
        let mut all_elem_vregs = get_vregs.clone();
        for &el in &elem_locals {
            if let Some(lds) = loads_from.get(&el) {
                all_elem_vregs.extend(lds.iter().copied());
            }
        }
        'scan_elems: for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::LoadLocal(d, l)
                        if elem_locals.contains(l) && all_elem_vregs.contains(d) => {}
                    MirInst::StoreLocal(l, s)
                        if elem_locals.contains(l) && get_vregs.contains(s) => {}
                    MirInst::Call { dst, callee, args } => {
                        let touches = dst.is_some_and(|d| all_elem_vregs.contains(&d))
                            || args.iter().any(|a| all_elem_vregs.contains(a));
                        if !touches {
                            continue;
                        }
                        if callee == "vec_get"
                            && dst.is_some_and(|d| get_vregs.contains(&d))
                            && !args.iter().any(|a| all_elem_vregs.contains(a))
                        {
                            continue;
                        }
                        if callee == "__obj_get"
                            && args.len() == 2
                            && all_elem_vregs.contains(&args[0])
                            && !dst.is_some_and(|d| all_elem_vregs.contains(&d))
                            && let Some(&k) = const_ints.get(&args[1])
                            && k >= 0
                            && (k as usize) < nf
                        {
                            continue;
                        }
                        ok = false;
                        break 'scan_elems;
                    }
                    other => {
                        let mut hit = false;
                        visit_vregs(other, &mut |v| {
                            if all_elem_vregs.contains(&v) {
                                hit = true;
                            }
                        });
                        if hit {
                            ok = false;
                            break 'scan_elems;
                        }
                    }
                }
            }
            match &bb.term {
                Terminator::Branch { cond, .. } if all_elem_vregs.contains(cond) => {
                    ok = false;
                    break;
                }
                Terminator::SwitchInt { scrutinee, .. } if all_elem_vregs.contains(scrutinee) => {
                    ok = false;
                    break;
                }
                Terminator::Return(Some(v)) if all_elem_vregs.contains(v) => {
                    ok = false;
                    break;
                }
                _ => {}
            }
        }
        if !ok {
            continue;
        }

        claimed_objs.extend(pushed_obj_set);
        plans.push(SoaPlan {
            vec_lid: loc.id,
            nfields: nf,
            vec_vregs,
            pushed_objs,
            get_vregs: all_elem_vregs,
            elem_locals,
        });
    }

    if plans.is_empty() {
        return;
    }

    // Rewrite every planned `Vec<FlatStruct>` into a single-allocation `TkSoa` container!
    let mut next_vreg = max_vreg_in_fn(f);

    for plan in plans {
        // Change any `elem_locals` type from `Struct(_)` to `I64` (they now store the element index!)
        for el in &plan.elem_locals {
            if let Some(l) = f.locals.get_mut(el.0 as usize) {
                l.ty = MirType::I64;
            }
        }
        // Track VReg -> VReg replacement for `vec_get(v, idx)` -> `idx`
        let mut get_dst_to_idx: BTreeMap<VReg, VReg> = BTreeMap::new();
        for bb in &mut f.blocks {
            let mut new_insts = Vec::with_capacity(bb.insts.len() + 4);
            for inst in &bb.insts {
                match inst {
                    MirInst::StoreLocal(l, s) if plan.elem_locals.contains(l) => {
                        let idx_v = get_dst_to_idx.get(s).copied().unwrap_or(*s);
                        new_insts.push(MirInst::StoreLocal(*l, idx_v));
                    }
                    MirInst::Call { dst, callee, args } => {
                        if matches!(callee.as_str(), "vec_new" | "vec_with_capacity")
                            && dst.is_some_and(|d| plan.vec_vregs.contains(&d))
                        {
                            let nf_v = VReg(next_vreg);
                            next_vreg += 1;
                            new_insts.push(MirInst::ConstInt(nf_v, plan.nfields as i64));
                            let cap_v = if callee == "vec_with_capacity" && !args.is_empty() {
                                args[0]
                            } else {
                                let c = VReg(next_vreg);
                                next_vreg += 1;
                                new_insts.push(MirInst::ConstInt(c, 16));
                                c
                            };
                            new_insts.push(MirInst::Call {
                                dst: *dst,
                                callee: "soa_new".to_string(),
                                args: vec![nf_v, cap_v],
                            });
                            continue;
                        }
                        if callee == "__obj_new"
                            && dst.is_some_and(|d| plan.pushed_objs.contains_key(&d))
                        {
                            continue;
                        }
                        if callee == "__obj_set"
                            && args.len() == 3
                            && plan.pushed_objs.contains_key(&args[0])
                        {
                            if let Some(d) = dst {
                                new_insts.push(MirInst::ConstInt(*d, 0));
                            }
                            continue;
                        }
                        if callee == "vec_push"
                            && args.len() == 2
                            && plan.vec_vregs.contains(&args[0])
                            && let Some(fvals) = plan.pushed_objs.get(&args[1])
                        {
                            let mut push_args = Vec::with_capacity(1 + plan.nfields);
                            push_args.push(args[0]);
                            for fv_opt in fvals {
                                let fv = if let Some(v) = *fv_opt {
                                    v
                                } else {
                                    let z = VReg(next_vreg);
                                    next_vreg += 1;
                                    new_insts.push(MirInst::ConstInt(z, 0));
                                    z
                                };
                                push_args.push(fv);
                            }
                            new_insts.push(MirInst::Call {
                                dst: *dst,
                                callee: format!("soa_push{}", plan.nfields),
                                args: push_args,
                            });
                            continue;
                        }
                        if callee == "vec_len"
                            && args.len() == 1
                            && plan.vec_vregs.contains(&args[0])
                        {
                            new_insts.push(MirInst::Call {
                                dst: *dst,
                                callee: "soa_len".to_string(),
                                args: vec![args[0]],
                            });
                            continue;
                        }
                        if callee == "vec_get"
                            && args.len() == 2
                            && plan.vec_vregs.contains(&args[0])
                        {
                            if let Some(d) = dst {
                                get_dst_to_idx.insert(*d, args[1]);
                            }
                            continue;
                        }
                        if callee == "__obj_get"
                            && args.len() == 2
                            && plan.get_vregs.contains(&args[0])
                            && let Some(&k) = const_ints.get(&args[1])
                            && k >= 0
                            && (k as usize) < plan.nfields
                        {
                            let sv = VReg(next_vreg);
                            next_vreg += 1;
                            new_insts.push(MirInst::LoadLocal(sv, plan.vec_lid));
                            let kv = VReg(next_vreg);
                            next_vreg += 1;
                            new_insts.push(MirInst::ConstInt(kv, k));
                            let idx_v = get_dst_to_idx.get(&args[0]).copied().unwrap_or(args[0]);
                            new_insts.push(MirInst::Call {
                                dst: *dst,
                                callee: "soa_get".to_string(),
                                args: vec![sv, kv, idx_v],
                            });
                            continue;
                        }
                        if (callee == "__drop_handle"
                            && args.len() == 2
                            && plan.vec_vregs.contains(&args[1]))
                            || (callee == "vec_free"
                                && args.len() == 1
                                && plan.vec_vregs.contains(&args[0]))
                        {
                            let h_v = if callee == "__drop_handle" {
                                args[1]
                            } else {
                                args[0]
                            };
                            let kv = VReg(next_vreg);
                            next_vreg += 1;
                            new_insts.push(MirInst::ConstInt(kv, 11));
                            new_insts.push(MirInst::Call {
                                dst: *dst,
                                callee: "__drop_handle".to_string(),
                                args: vec![kv, h_v],
                            });
                            continue;
                        }
                        new_insts.push(inst.clone());
                    }
                    other => new_insts.push(other.clone()),
                }
            }
            bb.insts = new_insts;
        }
    }
}

/// If-convert small pure one-sided CFG diamonds (`if (cond) { acc = acc +/–/^ pure_expr }` or
/// `if (cond) { x = pure_expr }`) into branchless masked arithmetic (`acc = acc + ((0 - cond) & delta)`),
/// then merge single-predecessor fallthrough blocks and prune dead blocks.
/// Breaks serialized `cmov` dependency chains and unlocks AVX-512 auto-vectorization in GCC/LLVM!
fn if_convert_pure_diamonds(f: &mut MirFunction) {
    let is_pure_hoistable = |inst: &MirInst, const_ints: &BTreeMap<VReg, i64>| -> bool {
        match inst {
            MirInst::ConstInt(..)
            | MirInst::ConstBool(..)
            | MirInst::LoadLocal(..)
            | MirInst::UnaryOp(..) => true,
            MirInst::BinOp(_, op, _, b) => match op {
                MirBinOp::IDiv | MirBinOp::IRem => {
                    const_ints.get(b).is_some_and(|&c| c != 0 && c != -1)
                }
                MirBinOp::UDiv | MirBinOp::URem => const_ints.get(b).is_some_and(|&c| c != 0),
                MirBinOp::FAdd
                | MirBinOp::FSub
                | MirBinOp::FMul
                | MirBinOp::FDiv
                | MirBinOp::FEq
                | MirBinOp::FNe
                | MirBinOp::FLt
                | MirBinOp::FLe
                | MirBinOp::FGt
                | MirBinOp::FGe => false,
                _ => true,
            },
            _ => false,
        }
    };

    let prune_unreachable = |f: &mut MirFunction| {
        let mut bmap: BTreeMap<BlockId, usize> = BTreeMap::new();
        for (i, bb) in f.blocks.iter().enumerate() {
            bmap.insert(bb.id, i);
        }
        let mut reachable: BTreeSet<BlockId> = BTreeSet::new();
        if let Some(entry) = f.blocks.first() {
            let mut work = vec![entry.id];
            while let Some(id) = work.pop() {
                if !reachable.insert(id) {
                    continue;
                }
                if let Some(&idx) = bmap.get(&id) {
                    match &f.blocks[idx].term {
                        Terminator::Jump(t) => work.push(*t),
                        Terminator::Branch {
                            then_bb, else_bb, ..
                        } => {
                            work.push(*then_bb);
                            work.push(*else_bb);
                        }
                        Terminator::SwitchInt {
                            targets, otherwise, ..
                        } => {
                            for &(_, tb) in targets {
                                work.push(tb);
                            }
                            work.push(*otherwise);
                        }
                        Terminator::Return(_) => {}
                    }
                }
            }
            f.blocks.retain(|bb| reachable.contains(&bb.id));
        }
    };

    let merge_linear_blocks = |f: &mut MirFunction| -> bool {
        let n = f.blocks.len();
        if n <= 1 {
            return false;
        }
        let mut bmap: BTreeMap<BlockId, usize> = BTreeMap::new();
        for (i, bb) in f.blocks.iter().enumerate() {
            bmap.insert(bb.id, i);
        }
        let mut pcnt = vec![0usize; n];
        for bb in &f.blocks {
            match &bb.term {
                Terminator::Jump(t) => {
                    if let Some(&ti) = bmap.get(t) {
                        pcnt[ti] += 1;
                    }
                }
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    if let Some(&ti) = bmap.get(then_bb) {
                        pcnt[ti] += 1;
                    }
                    if let Some(&ei) = bmap.get(else_bb) {
                        pcnt[ei] += 1;
                    }
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, tb) in targets {
                        if let Some(&ti) = bmap.get(&tb) {
                            pcnt[ti] += 1;
                        }
                    }
                    if let Some(&oi) = bmap.get(otherwise) {
                        pcnt[oi] += 1;
                    }
                }
                Terminator::Return(_) => {}
            }
        }
        let mut dead = vec![false; n];
        let mut did_merge = false;
        for i in 0..n {
            if dead[i] {
                continue;
            }
            while let Terminator::Jump(t) = f.blocks[i].term {
                if t == f.blocks[i].id || t == BlockId(0) {
                    break;
                }
                let Some(&ti) = bmap.get(&t) else {
                    break;
                };
                if dead[ti] || ti == i || pcnt[ti] != 1 {
                    break;
                }
                let mut tail_insts = Vec::new();
                std::mem::swap(&mut tail_insts, &mut f.blocks[ti].insts);
                let tail_term = std::mem::replace(&mut f.blocks[ti].term, Terminator::Return(None));
                f.blocks[i].insts.extend(tail_insts);
                f.blocks[i].term = tail_term;
                dead[ti] = true;
                pcnt[ti] = 0;
                did_merge = true;
            }
        }
        did_merge
    };

    let mut next_vreg = max_vreg_in_fn(f);

    for _round in 0..4 {
        // Prune dead blocks first so predecessor counts are exact (e.g. dead blocks left by inlining),
        // then merge single-predecessor fallthrough chains before scanning for pure diamonds!
        prune_unreachable(f);
        let mut round_changed = merge_linear_blocks(f);
        if round_changed {
            prune_unreachable(f);
        }

        // First, thread any empty trampoline blocks (`insts.is_empty()` + `Jump(t)`) so
        // `if cond { body }` with an empty `else_bb -> merge_bb` becomes a direct one-sided diamond!
        let mut tramp: BTreeMap<BlockId, BlockId> = BTreeMap::new();
        for bb in &f.blocks {
            if bb.id != BlockId(0)
                && bb.insts.is_empty()
                && let Terminator::Jump(t) = bb.term
                && t != bb.id
            {
                tramp.insert(bb.id, t);
            }
        }
        if !tramp.is_empty() {
            let resolve_t = |mut id: BlockId| -> BlockId {
                for _ in 0..8 {
                    if let Some(&next) = tramp.get(&id) {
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
                        let nt = resolve_t(*t);
                        if nt != *t {
                            *t = nt;
                            round_changed = true;
                        }
                    }
                    Terminator::Branch {
                        then_bb, else_bb, ..
                    } => {
                        let nt = resolve_t(*then_bb);
                        let ne = resolve_t(*else_bb);
                        if nt != *then_bb || ne != *else_bb {
                            *then_bb = nt;
                            *else_bb = ne;
                            round_changed = true;
                        }
                    }
                    Terminator::SwitchInt {
                        targets, otherwise, ..
                    } => {
                        for (_, tb) in targets.iter_mut() {
                            let nt = resolve_t(*tb);
                            if nt != *tb {
                                *tb = nt;
                                round_changed = true;
                            }
                        }
                        let no = resolve_t(*otherwise);
                        if no != *otherwise {
                            *otherwise = no;
                            round_changed = true;
                        }
                    }
                    Terminator::Return(_) => {}
                }
            }
        }

        let mut bb_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
        let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
        for (i, bb) in f.blocks.iter().enumerate() {
            bb_idx.insert(bb.id, i);
            for inst in &bb.insts {
                if let MirInst::ConstInt(d, c) = inst {
                    const_ints.insert(*d, *c);
                }
            }
            match &bb.term {
                Terminator::Jump(t) => preds.entry(*t).or_default().push(bb.id),
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    preds.entry(*then_bb).or_default().push(bb.id);
                    preds.entry(*else_bb).or_default().push(bb.id);
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, tb) in targets {
                        preds.entry(tb).or_default().push(bb.id);
                    }
                    preds.entry(*otherwise).or_default().push(bb.id);
                }
                Terminator::Return(_) => {}
            }
        }

        const VREG_UNUSED: u32 = u32::MAX;
        const VREG_MULTI: u32 = u32::MAX - 1;
        let rebuild_use_maps = |f: &MirFunction| -> (Vec<u32>, Vec<u32>) {
            let n_locals = f.locals.len();
            let mut local_bb_cnt = vec![0u32; n_locals];
            let mut local_last_bb = vec![u32::MAX; n_locals];
            let max_v = max_vreg_in_fn(f) as usize;
            let mut vreg_use_bb = vec![VREG_UNUSED; max_v.max(1)];
            for (bi, bb) in f.blocks.iter().enumerate() {
                let bi_u32 = bi as u32;
                let mut record_v = |v: VReg| {
                    let idx = v.0 as usize;
                    if idx >= vreg_use_bb.len() {
                        vreg_use_bb.resize(idx + 1, VREG_UNUSED);
                    }
                    let cur = vreg_use_bb[idx];
                    if cur == VREG_UNUSED {
                        vreg_use_bb[idx] = bi_u32;
                    } else if cur != bi_u32 {
                        vreg_use_bb[idx] = VREG_MULTI;
                    }
                };
                for inst in &bb.insts {
                    match inst {
                        MirInst::LoadLocal(_, l)
                        | MirInst::StoreLocal(l, _)
                        | MirInst::AddrOfLocal(_, l) => {
                            let li = l.0 as usize;
                            if li < n_locals && local_last_bb[li] != bi_u32 {
                                local_last_bb[li] = bi_u32;
                                local_bb_cnt[li] += 1;
                            }
                        }
                        _ => {}
                    }
                    visit_vregs(inst, &mut record_v);
                }
                match &bb.term {
                    Terminator::Branch { cond: c, .. } => record_v(*c),
                    Terminator::SwitchInt { scrutinee: s, .. } => record_v(*s),
                    Terminator::Return(Some(v)) => record_v(*v),
                    _ => {}
                }
            }
            (local_bb_cnt, vreg_use_bb)
        };
        let (mut local_bb_cnt, mut vreg_use_bb) = rebuild_use_maps(f);
        let mut maps_dirty = false;

        let num_blocks = f.blocks.len();
        for pi in 0..num_blocks {
            if maps_dirty {
                let (lbc, vub) = rebuild_use_maps(f);
                local_bb_cnt = lbc;
                vreg_use_bb = vub;
                maps_dirty = false;
            }
            let pred_id = f.blocks[pi].id;
            // (A) Pure multi-arm `SwitchInt` diamond if-conversion (up to 8 pure arms -> branchless selects!)
            if let Terminator::SwitchInt {
                scrutinee,
                ref targets,
                otherwise,
            } = f.blocks[pi].term
                && !targets.is_empty()
                && targets.len() <= 8
            {
                let targets_owned = targets.clone();
                // Collect unique arm blocks (excluding a direct `otherwise == merge_id` edge)
                // and find the single common `merge_id` jumped to by all non-merge arms.
                let mut merge_id: Option<BlockId> = None;
                let mut all_arms_ok = true;
                let mut arm_blocks: Vec<BlockId> = Vec::new();
                let mut seen_arms: BTreeSet<BlockId> = BTreeSet::new();
                for &(_, tb) in &targets_owned {
                    if tb == pred_id || tb == BlockId(0) {
                        all_arms_ok = false;
                        break;
                    }
                    if seen_arms.insert(tb) {
                        arm_blocks.push(tb);
                    }
                }
                // Determine `merge_id` from the first target arm's `Jump(m)`
                if all_arms_ok
                    && let Some(&first_arm) = arm_blocks.first()
                    && let Some(&fi) = bb_idx.get(&first_arm)
                    && let Terminator::Jump(m) = f.blocks[fi].term
                    && m != pred_id
                {
                    merge_id = Some(m);
                } else {
                    all_arms_ok = false;
                }
                if all_arms_ok && let Some(m) = merge_id {
                    let otherwise_is_merge = otherwise == m;
                    if !otherwise_is_merge {
                        if otherwise == pred_id || otherwise == BlockId(0) {
                            all_arms_ok = false;
                        } else if seen_arms.insert(otherwise) {
                            arm_blocks.push(otherwise);
                        }
                    }
                    // Verify every arm block has single pred `pred_id`, jumps to `m`, and <= 16 insts
                    for &ab in &arm_blocks {
                        let Some(&ai) = bb_idx.get(&ab) else {
                            all_arms_ok = false;
                            break;
                        };
                        let pred_list = preds.get(&ab);
                        if pred_list.is_none_or(|ps| ps.len() != 1 || ps[0] != pred_id) {
                            all_arms_ok = false;
                            break;
                        }
                        if !matches!(f.blocks[ai].term, Terminator::Jump(t) if t == m)
                            || f.blocks[ai].insts.len() > 16
                        {
                            all_arms_ok = false;
                            break;
                        }
                    }
                    if all_arms_ok && !arm_blocks.is_empty() {
                        // Validate every arm is pure, defines no escaping VRegs, writes <= 4 live
                        // integer/bool locals (at most once per arm, with no read-after-write!).
                        let mut out_locals: BTreeSet<LocalId> = BTreeSet::new();
                        let mut arm_stores: BTreeMap<BlockId, BTreeMap<LocalId, VReg>> =
                            BTreeMap::new();
                        let mut all_arm_defs: Vec<(usize, VReg)> = Vec::new();

                        for &ab in &arm_blocks {
                            let ai = bb_idx[&ab];
                            let mut stores_here: BTreeMap<LocalId, VReg> = BTreeMap::new();
                            let mut written_out: BTreeSet<LocalId> = BTreeSet::new();
                            for inst in &f.blocks[ai].insts {
                                match inst {
                                    MirInst::StoreLocal(lid, val) => {
                                        let Some(loc) = f.locals.get(lid.0 as usize) else {
                                            all_arms_ok = false;
                                            break;
                                        };
                                        if loc.is_inout_ptr
                                            || !matches!(
                                                loc.ty,
                                                MirType::I64 | MirType::U64 | MirType::Bool
                                            )
                                        {
                                            all_arms_ok = false;
                                            break;
                                        }
                                        // Live outside this single arm iff touched in > 1 block total.
                                        let is_live_out =
                                            local_bb_cnt.get(lid.0 as usize).copied().unwrap_or(0)
                                                > 1;
                                        if !is_live_out {
                                            // Strictly private to this single arm!
                                            continue;
                                        }
                                        if stores_here.contains_key(lid) {
                                            all_arms_ok = false;
                                            break;
                                        }
                                        stores_here.insert(*lid, *val);
                                        written_out.insert(*lid);
                                        out_locals.insert(*lid);
                                    }
                                    MirInst::LoadLocal(d, lid) => {
                                        if written_out.contains(lid) {
                                            all_arms_ok = false;
                                            break;
                                        }
                                        all_arm_defs.push((ai, *d));
                                    }
                                    other => {
                                        if !is_pure_hoistable(other, &const_ints) {
                                            all_arms_ok = false;
                                            break;
                                        }
                                        match other {
                                            MirInst::ConstInt(d, _)
                                            | MirInst::ConstBool(d, _)
                                            | MirInst::UnaryOp(d, _, _)
                                            | MirInst::BinOp(d, _, _, _) => {
                                                all_arm_defs.push((ai, *d));
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            if !all_arms_ok {
                                break;
                            }
                            arm_stores.insert(ab, stores_here);
                        }

                        if all_arms_ok && !out_locals.is_empty() && out_locals.len() <= 4 {
                            // Verify no arm-defined VReg escapes outside its defining arm in O(1)!
                            let escapes = all_arm_defs.iter().any(|&(ai, v)| {
                                let u = vreg_use_bb
                                    .get(v.0 as usize)
                                    .copied()
                                    .unwrap_or(VREG_UNUSED);
                                u != VREG_UNUSED && u != ai as u32
                            });
                            if !escapes {
                                let mut nv = || {
                                    let v = VReg(next_vreg);
                                    next_vreg += 1;
                                    v
                                };
                                // Snapshot pre-switch values of any `out_local` that might be
                                // untouched on some arm (`otherwise == merge_id` or partial arm).
                                let mut orig_vals: BTreeMap<LocalId, VReg> = BTreeMap::new();
                                for &lid in &out_locals {
                                    let needs_orig = otherwise_is_merge
                                        || arm_blocks.iter().any(|ab| {
                                            !arm_stores
                                                .get(ab)
                                                .is_some_and(|s| s.contains_key(&lid))
                                        });
                                    if needs_orig {
                                        let ov = nv();
                                        f.blocks[pi].insts.push(MirInst::LoadLocal(ov, lid));
                                        orig_vals.insert(lid, ov);
                                    }
                                }
                                // Hoist all pure non-out-store instructions from every arm
                                for &ab in &arm_blocks {
                                    let ai = bb_idx[&ab];
                                    let body_insts = f.blocks[ai].insts.clone();
                                    for inst in body_insts {
                                        if let MirInst::StoreLocal(lid, _) = &inst
                                            && out_locals.contains(lid)
                                        {
                                            continue;
                                        }
                                        f.blocks[pi].insts.push(inst);
                                    }
                                    f.blocks[ai].insts.clear();
                                }
                                // Precompute one branchless all-0 / all-1 mask per `(case_val, tb)`
                                let z = nv();
                                f.blocks[pi].insts.push(MirInst::ConstInt(z, 0));
                                let mut case_masks: Vec<(BlockId, VReg)> =
                                    Vec::with_capacity(targets_owned.len());
                                for &(case_val, tb) in &targets_owned {
                                    let cv = nv();
                                    let eq = nv();
                                    let mask = nv();
                                    f.blocks[pi].insts.push(MirInst::ConstInt(cv, case_val));
                                    f.blocks[pi].insts.push(MirInst::BinOp(
                                        eq,
                                        MirBinOp::Eq,
                                        scrutinee,
                                        cv,
                                    ));
                                    f.blocks[pi].insts.push(MirInst::BinOp(
                                        mask,
                                        MirBinOp::ISub,
                                        z,
                                        eq,
                                    ));
                                    case_masks.push((tb, mask));
                                }
                                // Emit branchless select chain for each `out_local`
                                for &lid in &out_locals {
                                    let mut acc = if otherwise_is_merge {
                                        orig_vals[&lid]
                                    } else {
                                        arm_stores
                                            .get(&otherwise)
                                            .and_then(|s| s.get(&lid).copied())
                                            .unwrap_or_else(|| orig_vals[&lid])
                                    };
                                    for &(tb, mask) in &case_masks {
                                        let arm_v = arm_stores
                                            .get(&tb)
                                            .and_then(|s| s.get(&lid).copied())
                                            .unwrap_or_else(|| orig_vals[&lid]);
                                        if arm_v == acc {
                                            continue;
                                        }
                                        let diff = nv();
                                        let mdiff = nv();
                                        let next_acc = nv();
                                        f.blocks[pi].insts.push(MirInst::BinOp(
                                            diff,
                                            MirBinOp::BitXor,
                                            arm_v,
                                            acc,
                                        ));
                                        f.blocks[pi].insts.push(MirInst::BinOp(
                                            mdiff,
                                            MirBinOp::BitAnd,
                                            diff,
                                            mask,
                                        ));
                                        f.blocks[pi].insts.push(MirInst::BinOp(
                                            next_acc,
                                            MirBinOp::BitXor,
                                            acc,
                                            mdiff,
                                        ));
                                        acc = next_acc;
                                    }
                                    f.blocks[pi].insts.push(MirInst::StoreLocal(lid, acc));
                                }
                                f.blocks[pi].term = Terminator::Jump(m);
                                round_changed = true;
                                maps_dirty = true;
                                continue;
                            }
                        }
                    }
                }
            }

            let Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } = f.blocks[pi].term
            else {
                continue;
            };
            if then_bb == else_bb {
                continue;
            }
            // (B) Two-sided pure `Branch` diamond (`if cond { l = a } else { l = b }`)
            if then_bb != pred_id
                && else_bb != pred_id
                && then_bb != BlockId(0)
                && else_bb != BlockId(0)
                && let (Some(&ti), Some(&ei)) = (bb_idx.get(&then_bb), bb_idx.get(&else_bb))
                && preds
                    .get(&then_bb)
                    .is_some_and(|ps| ps.len() == 1 && ps[0] == pred_id)
                && preds
                    .get(&else_bb)
                    .is_some_and(|ps| ps.len() == 1 && ps[0] == pred_id)
                && let (Terminator::Jump(tm), Terminator::Jump(em)) =
                    (f.blocks[ti].term.clone(), f.blocks[ei].term.clone())
                && tm == em
                && tm != pred_id
                && f.blocks[ti].insts.len() <= 16
                && f.blocks[ei].insts.len() <= 16
            {
                let mut in_pair_cnt: BTreeMap<LocalId, u32> = BTreeMap::new();
                for ai in [ti, ei] {
                    let mut seen_here: BTreeSet<LocalId> = BTreeSet::new();
                    for inst in &f.blocks[ai].insts {
                        if let MirInst::LoadLocal(_, l)
                        | MirInst::StoreLocal(l, _)
                        | MirInst::AddrOfLocal(_, l) = inst
                            && seen_here.insert(*l)
                        {
                            *in_pair_cnt.entry(*l).or_default() += 1;
                        }
                    }
                }
                let mut ok = true;
                let mut out_locals: BTreeSet<LocalId> = BTreeSet::new();
                let mut then_stores: BTreeMap<LocalId, VReg> = BTreeMap::new();
                let mut else_stores: BTreeMap<LocalId, VReg> = BTreeMap::new();
                let mut arm_defs: Vec<(usize, VReg)> = Vec::new();
                for (ai, stores_map) in [(ti, &mut then_stores), (ei, &mut else_stores)] {
                    let mut written_out: BTreeSet<LocalId> = BTreeSet::new();
                    for inst in &f.blocks[ai].insts {
                        match inst {
                            MirInst::StoreLocal(lid, val) => {
                                let Some(loc) = f.locals.get(lid.0 as usize) else {
                                    ok = false;
                                    break;
                                };
                                if loc.is_inout_ptr
                                    || !matches!(
                                        loc.ty,
                                        MirType::I64 | MirType::U64 | MirType::Bool
                                    )
                                {
                                    ok = false;
                                    break;
                                }
                                let used_outside =
                                    local_bb_cnt.get(lid.0 as usize).copied().unwrap_or(0)
                                        > in_pair_cnt.get(lid).copied().unwrap_or(0);
                                if !used_outside {
                                    continue;
                                }
                                if stores_map.contains_key(lid) {
                                    ok = false;
                                    break;
                                }
                                stores_map.insert(*lid, *val);
                                written_out.insert(*lid);
                                out_locals.insert(*lid);
                            }
                            MirInst::LoadLocal(d, lid) => {
                                if written_out.contains(lid) {
                                    ok = false;
                                    break;
                                }
                                arm_defs.push((ai, *d));
                            }
                            other => {
                                if !is_pure_hoistable(other, &const_ints) {
                                    ok = false;
                                    break;
                                }
                                match other {
                                    MirInst::ConstInt(d, _)
                                    | MirInst::ConstBool(d, _)
                                    | MirInst::UnaryOp(d, _, _)
                                    | MirInst::BinOp(d, _, _, _) => {
                                        arm_defs.push((ai, *d));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if !ok {
                        break;
                    }
                }
                if ok && !out_locals.is_empty() && out_locals.len() <= 4 {
                    let escapes = arm_defs.iter().any(|&(ai, v)| {
                        let u = vreg_use_bb
                            .get(v.0 as usize)
                            .copied()
                            .unwrap_or(VREG_UNUSED);
                        u != VREG_UNUSED && u != ai as u32
                    });
                    // Also reject if any non-live scratch local is shared between `ti` and `ei`
                    let mut then_scratch: BTreeSet<LocalId> = BTreeSet::new();
                    for inst in &f.blocks[ti].insts {
                        if let MirInst::StoreLocal(l, _) = inst
                            && !out_locals.contains(l)
                        {
                            then_scratch.insert(*l);
                        }
                    }
                    let mut shared_scratch = false;
                    for inst in &f.blocks[ei].insts {
                        match inst {
                            MirInst::LoadLocal(_, l) | MirInst::StoreLocal(l, _)
                                if then_scratch.contains(l) =>
                            {
                                shared_scratch = true;
                            }
                            _ => {}
                        }
                    }
                    if !escapes && !shared_scratch {
                        let mut nv = || {
                            let v = VReg(next_vreg);
                            next_vreg += 1;
                            v
                        };
                        let mut orig_vals: BTreeMap<LocalId, VReg> = BTreeMap::new();
                        for &lid in &out_locals {
                            if !then_stores.contains_key(&lid) || !else_stores.contains_key(&lid) {
                                let ov = nv();
                                f.blocks[pi].insts.push(MirInst::LoadLocal(ov, lid));
                                orig_vals.insert(lid, ov);
                            }
                        }
                        for ai in [ti, ei] {
                            let body_insts = f.blocks[ai].insts.clone();
                            for inst in body_insts {
                                if let MirInst::StoreLocal(lid, _) = &inst
                                    && out_locals.contains(lid)
                                {
                                    continue;
                                }
                                f.blocks[pi].insts.push(inst);
                            }
                            f.blocks[ai].insts.clear();
                        }
                        let z = nv();
                        let c01 = nv();
                        let mask = nv();
                        f.blocks[pi].insts.push(MirInst::ConstInt(z, 0));
                        f.blocks[pi]
                            .insts
                            .push(MirInst::BinOp(c01, MirBinOp::Ne, cond, z));
                        f.blocks[pi]
                            .insts
                            .push(MirInst::BinOp(mask, MirBinOp::ISub, z, c01));
                        for &lid in &out_locals {
                            let tv = then_stores
                                .get(&lid)
                                .copied()
                                .unwrap_or_else(|| orig_vals[&lid]);
                            let ev = else_stores
                                .get(&lid)
                                .copied()
                                .unwrap_or_else(|| orig_vals[&lid]);
                            if tv == ev {
                                f.blocks[pi].insts.push(MirInst::StoreLocal(lid, tv));
                                continue;
                            }
                            let diff = nv();
                            let mdiff = nv();
                            let sel = nv();
                            f.blocks[pi]
                                .insts
                                .push(MirInst::BinOp(diff, MirBinOp::BitXor, tv, ev));
                            f.blocks[pi].insts.push(MirInst::BinOp(
                                mdiff,
                                MirBinOp::BitAnd,
                                diff,
                                mask,
                            ));
                            f.blocks[pi].insts.push(MirInst::BinOp(
                                sel,
                                MirBinOp::BitXor,
                                ev,
                                mdiff,
                            ));
                            f.blocks[pi].insts.push(MirInst::StoreLocal(lid, sel));
                        }
                        f.blocks[pi].term = Terminator::Jump(tm);
                        round_changed = true;
                        maps_dirty = true;
                        continue;
                    }
                }
            }
            // Check either `(then_bb -> else_bb)` or `(else_bb -> then_bb)` one-sided diamond!
            let candidate = [(then_bb, else_bb, true), (else_bb, then_bb, false)]
                .into_iter()
                .find(|&(body_id, merge_id, _)| {
                    if body_id == pred_id || body_id == BlockId(0) {
                        return false;
                    }
                    let Some(&bi) = bb_idx.get(&body_id) else {
                        return false;
                    };
                    if preds
                        .get(&body_id)
                        .is_none_or(|ps| ps.len() != 1 || ps[0] != pred_id)
                    {
                        return false;
                    }
                    matches!(f.blocks[bi].term, Terminator::Jump(t) if t == merge_id)
                        && f.blocks[bi].insts.len() <= 28
                });
            let Some((body_id, merge_id, on_then)) = candidate else {
                continue;
            };
            let bi = bb_idx[&body_id];

            // Verify body_bb contains ONLY pure hoistable instructions + at most ONE StoreLocal
            // to a local that is live outside `body_bb` (scratch/inlined-temp locals used purely
            // inside `body_bb` are 100% safe to hoist unconditionally!).
            let mut store_idx: Option<(usize, LocalId, VReg)> = None;
            let mut ok = true;
            for (ii, inst) in f.blocks[bi].insts.iter().enumerate() {
                if let MirInst::StoreLocal(lid, val) = inst {
                    let Some(loc) = f.locals.get(lid.0 as usize) else {
                        ok = false;
                        break;
                    };
                    if loc.is_inout_ptr
                        || !matches!(loc.ty, MirType::I64 | MirType::U64 | MirType::Bool)
                    {
                        ok = false;
                        break;
                    }
                    if local_bb_cnt.get(lid.0 as usize).copied().unwrap_or(0) <= 1 {
                        // Purely body-local scratch variable (e.g. inlined helper param/ret)
                        continue;
                    }
                    if store_idx.is_some() {
                        ok = false;
                        break;
                    }
                    store_idx = Some((ii, *lid, *val));
                } else if !is_pure_hoistable(inst, &const_ints) {
                    ok = false;
                    break;
                }
            }
            if !ok {
                continue;
            }
            // Ensure no VReg defined in `body_bb` is referenced outside `body_bb` in O(1)!
            let mut escapes = false;
            for inst in &f.blocks[bi].insts {
                if let MirInst::ConstInt(d, _)
                | MirInst::ConstBool(d, _)
                | MirInst::LoadLocal(d, _)
                | MirInst::UnaryOp(d, _, _)
                | MirInst::BinOp(d, _, _, _) = inst
                {
                    let u = vreg_use_bb
                        .get(d.0 as usize)
                        .copied()
                        .unwrap_or(VREG_UNUSED);
                    if u != VREG_UNUSED && u != bi as u32 {
                        escapes = true;
                        break;
                    }
                }
            }
            if escapes {
                continue;
            }

            let body_insts = f.blocks[bi].insts.clone();
            if let Some((s_idx, dst_lid, val_v)) = store_idx {
                // Ensure no LoadLocal(dst_lid) happens *after* StoreLocal(dst_lid) in body_bb
                if body_insts[s_idx + 1..]
                    .iter()
                    .any(|i| matches!(i, MirInst::LoadLocal(_, l) if *l == dst_lid))
                {
                    continue;
                }
                // Check if `val_v` is `BinOp(op @ (IAdd | IAddNsw | ISub | BitXor), old_dst, delta)`
                // OR 2-step associative add `(old_dst + d1) + d2` -> `old_dst + (d1 + d2)`!
                struct AccumPat {
                    skip: Vec<usize>,
                    op: MirBinOp,
                    old_v: VReg,
                    d1: VReg,
                    d2: Option<VReg>,
                }
                let mut accum_pattern: Option<AccumPat> = None;
                let is_dst_load = |v: VReg, before: usize| {
                    body_insts[..before].iter().any(
                        |x| matches!(x, MirInst::LoadLocal(ld, l) if *ld == v && *l == dst_lid),
                    )
                };
                for (ii, inst) in body_insts[..s_idx].iter().enumerate() {
                    if let MirInst::BinOp(d, op, a, b) = inst
                        && *d == val_v
                        && matches!(
                            op,
                            MirBinOp::IAdd | MirBinOp::IAddNsw | MirBinOp::ISub | MirBinOp::BitXor
                        )
                    {
                        if is_dst_load(*a, ii) {
                            accum_pattern = Some(AccumPat {
                                skip: vec![ii],
                                op: *op,
                                old_v: *a,
                                d1: *b,
                                d2: None,
                            });
                        } else if is_dst_load(*b, ii) && *op != MirBinOp::ISub {
                            accum_pattern = Some(AccumPat {
                                skip: vec![ii],
                                op: *op,
                                old_v: *b,
                                d1: *a,
                                d2: None,
                            });
                        } else if matches!(op, MirBinOp::IAdd | MirBinOp::IAddNsw) {
                            // Check `(old_dst + d1) + d2`
                            for (jj, inner) in body_insts[..ii].iter().enumerate() {
                                if let MirInst::BinOp(id, iop, ia, ib) = inner
                                    && matches!(iop, MirBinOp::IAdd | MirBinOp::IAddNsw)
                                {
                                    let matched = if *id == *a && is_dst_load(*ia, jj) {
                                        Some((*ia, *ib, *b))
                                    } else if *id == *a && is_dst_load(*ib, jj) {
                                        Some((*ib, *ia, *b))
                                    } else if *id == *b && is_dst_load(*ia, jj) {
                                        Some((*ia, *ib, *a))
                                    } else if *id == *b && is_dst_load(*ib, jj) {
                                        Some((*ib, *ia, *a))
                                    } else {
                                        None
                                    };
                                    if let Some((old_v, d1, d2)) = matched {
                                        accum_pattern = Some(AccumPat {
                                            skip: vec![jj, ii],
                                            op: MirBinOp::IAdd,
                                            old_v,
                                            d1,
                                            d2: Some(d2),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                // Hoist body arithmetic into `pred_bb`
                let skip_idxs: Vec<usize> = accum_pattern
                    .as_ref()
                    .map(|p| p.skip.clone())
                    .unwrap_or_default();
                for (ii, inst) in body_insts.iter().enumerate() {
                    if ii == s_idx || skip_idxs.contains(&ii) {
                        continue;
                    }
                    f.blocks[pi].insts.push(inst.clone());
                }
                let mut nv = || {
                    let v = VReg(next_vreg);
                    next_vreg += 1;
                    v
                };
                // Normalize cond to 0/1 and build all-0s / all-1s mask
                let z = nv();
                let c01 = nv();
                let mask = nv();
                f.blocks[pi].insts.push(MirInst::ConstInt(z, 0));
                f.blocks[pi]
                    .insts
                    .push(MirInst::BinOp(c01, MirBinOp::Ne, cond, z));
                if on_then {
                    f.blocks[pi]
                        .insts
                        .push(MirInst::BinOp(mask, MirBinOp::ISub, z, c01));
                } else {
                    let one = nv();
                    f.blocks[pi].insts.push(MirInst::ConstInt(one, 1));
                    f.blocks[pi]
                        .insts
                        .push(MirInst::BinOp(mask, MirBinOp::ISub, c01, one));
                }
                if let Some(pat) = accum_pattern {
                    let delta_v = if let Some(d2) = pat.d2 {
                        let sum_d = nv();
                        f.blocks[pi]
                            .insts
                            .push(MirInst::BinOp(sum_d, MirBinOp::IAdd, pat.d1, d2));
                        sum_d
                    } else {
                        pat.d1
                    };
                    let mdelta = nv();
                    let new_v = nv();
                    f.blocks[pi].insts.push(MirInst::BinOp(
                        mdelta,
                        MirBinOp::BitAnd,
                        delta_v,
                        mask,
                    ));
                    let safe_op = if pat.op == MirBinOp::IAddNsw {
                        MirBinOp::IAdd
                    } else {
                        pat.op
                    };
                    f.blocks[pi]
                        .insts
                        .push(MirInst::BinOp(new_v, safe_op, pat.old_v, mdelta));
                    f.blocks[pi].insts.push(MirInst::StoreLocal(dst_lid, new_v));
                } else {
                    let old_v = nv();
                    let diff = nv();
                    let mdiff = nv();
                    let new_v = nv();
                    f.blocks[pi].insts.push(MirInst::LoadLocal(old_v, dst_lid));
                    f.blocks[pi]
                        .insts
                        .push(MirInst::BinOp(diff, MirBinOp::BitXor, val_v, old_v));
                    f.blocks[pi]
                        .insts
                        .push(MirInst::BinOp(mdiff, MirBinOp::BitAnd, diff, mask));
                    f.blocks[pi]
                        .insts
                        .push(MirInst::BinOp(new_v, MirBinOp::BitXor, old_v, mdiff));
                    f.blocks[pi].insts.push(MirInst::StoreLocal(dst_lid, new_v));
                }
            }
            f.blocks[pi].term = Terminator::Jump(merge_id);
            f.blocks[bi].insts.clear();
            round_changed = true;
            maps_dirty = true;
        }

        if merge_linear_blocks(f) {
            round_changed = true;
        }
        prune_unreachable(f);

        if !round_changed {
            break;
        }
    }
}
