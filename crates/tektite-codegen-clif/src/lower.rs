//! MIR-to-Cranelift IR function lowering and constant-divisor arithmetic optimization.

use crate::CodegenError;
use crate::jit_slab::{JitFuncId, JitModule};
use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::immediates::Imm64;
use cranelift_codegen::ir::{
    AbiParam, ArgumentPurpose, Block as ClifBlock, ExternalName, FuncRef, GlobalValueData,
    InstBuilder, MemFlags, Signature, StackSlot, StackSlotData, StackSlotKind, UserExternalName,
    Value, types,
};
use cranelift_codegen::isa::CallConv;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use std::collections::{BTreeMap, BTreeSet};
use tektite_mir::{
    BlockId, LocalId, MirBinOp, MirFunction, MirInst, MirModule, MirType, MirUnaryOp, Terminator,
    VReg,
};

pub(crate) struct RtFuncIds {
    pub(crate) print_i64: JitFuncId,
    pub(crate) print_f64: JitFuncId,
    pub(crate) print_str: JitFuncId,
    pub(crate) assert: JitFuncId,
    pub(crate) assert_eq: JitFuncId,
    pub(crate) slice_eq_u8: JitFuncId,
    pub(crate) clock_now: JitFuncId,
    pub(crate) clock_sleep: JitFuncId,
    pub(crate) rand_next: JitFuncId,
    pub(crate) trace_begin: JitFuncId,
    pub(crate) trace_end: JitFuncId,
    pub(crate) parquet_vwap: JitFuncId,
}

pub(crate) struct RtFuncRefs {
    pub(crate) print_i64: FuncRef,
    pub(crate) print_f64: FuncRef,
    pub(crate) print_str: FuncRef,
    pub(crate) assert: FuncRef,
    pub(crate) assert_eq: FuncRef,
    pub(crate) slice_eq_u8: FuncRef,
    pub(crate) clock_now: FuncRef,
    pub(crate) clock_sleep: FuncRef,
    pub(crate) rand_next: FuncRef,
    pub(crate) trace_begin: FuncRef,
    pub(crate) trace_end: FuncRef,
    pub(crate) parquet_vwap: FuncRef,
}

pub(crate) fn declare_rt_fn(
    module: &mut JitModule,
    name: &str,
    params: &[types::Type],
    returns: &[types::Type],
) -> Result<JitFuncId, CodegenError> {
    let mut sig = module.make_signature();
    for &p in params {
        sig.params.push(AbiParam::new(p));
    }
    for &r in returns {
        sig.returns.push(AbiParam::new(r));
    }
    module.declare_import(name, &sig)
}

pub(crate) fn mir_scalar_to_clif(ty: &MirType) -> types::Type {
    match ty {
        MirType::F64 | MirType::F32 => types::F64,
        MirType::F64x2 => types::F64X2,
        MirType::I64x2 => types::I64X2,
        _ => types::I64,
    }
}

fn uses_struct_sret(mir: &MirModule, f: &MirFunction, call_conv: CallConv) -> bool {
    if f.export.is_none() {
        return false;
    }
    let max_reg_fields = if call_conv == CallConv::WindowsFastcall {
        1
    } else {
        2
    };
    matches!(
        &f.ret_ty,
        MirType::Struct(sname) if mir.structs.get(sname).is_some_and(|s| s.fields.len() > max_reg_fields)
    )
}

pub(crate) fn build_signature(
    mir: &MirModule,
    f: &MirFunction,
    isa: &dyn cranelift_codegen::isa::TargetIsa,
) -> Signature {
    let call_conv = isa.default_call_conv();
    let is_aarch64 = matches!(
        isa.triple().architecture,
        target_lexicon::Architecture::Aarch64(_)
    );
    let mut sig = Signature::new(call_conv);
    let use_sret = uses_struct_sret(mir, f, call_conv);
    if use_sret {
        // C ABI returns large structs (> 8B on Win64, > 16B on SysV/AArch64) via a caller-allocated
        // hidden `sret` pointer parameter.
        sig.params
            .push(AbiParam::special(types::I64, ArgumentPurpose::StructReturn));
    }
    for p in &f.params {
        if p.mode == tektite_mir::ParamModeAlias::Inout {
            // `inout` parameter passed by pointer
            sig.params.push(AbiParam::new(types::I64));
            continue;
        }
        match &p.ty {
            MirType::Slice(_) => {
                sig.params.push(AbiParam::new(types::I64));
                sig.params.push(AbiParam::new(types::I64));
            }
            other => {
                sig.params.push(AbiParam::new(mir_scalar_to_clif(other)));
            }
        }
    }
    match &f.ret_ty {
        MirType::Void => {}
        MirType::Struct(_) if use_sret => {
            // Cranelift handles `StructReturn` return-register convention automatically and
            // requires `sig.returns` to be empty.
        }
        MirType::Struct(sname) if f.export.is_some() => {
            if let Some(sinfo) = mir.structs.get(sname) {
                // Under AAPCS64 (Linux & Apple Silicon AArch64), a <=16B composite struct is only
                // returned in floating-point registers (`d0`, `d1`) if it is a Homogeneous
                // Floating-Point Aggregate (all fields floating-point). Mixed structs like
                // `{ f64, u64 }` are returned in general-purpose registers `(x0, x1)` as `[I64, I64]`.
                let all_floats = sinfo.fields.iter().all(|(_, fty, _)| fty.is_float());
                let aarch64_gp_struct = is_aarch64 && !all_floats;
                for (_, fty, _) in &sinfo.fields {
                    let rty = if aarch64_gp_struct {
                        types::I64
                    } else {
                        mir_scalar_to_clif(&MirType::from_ty(fty))
                    };
                    sig.returns.push(AbiParam::new(rty));
                }
            } else {
                sig.returns.push(AbiParam::new(types::I64));
            }
        }
        other => {
            sig.returns.push(AbiParam::new(mir_scalar_to_clif(other)));
        }
    }
    sig
}

/// Where compile-time constant byte payloads (`.rodata` strings, embedded files, const arrays)
/// are materialized during Cranelift lowering.
pub(crate) enum RodataSink<'a> {
    /// JIT execution: allocate boxed buffers on the host heap and embed their runtime pointer.
    JitHeap(&'a mut Vec<Box<[u8]>>),
    /// Pure-Rust standalone ELF/PE: pre-laid-out fixed virtual addresses.
    FixedAddrs(&'a BTreeMap<String, u64>),
    /// Pure-Rust standalone PIE Mach-O: PC-relative `__tk_rodata_ptr(offset)` lookup.
    PicBase {
        base_fn: FuncRef,
        offsets: &'a BTreeMap<String, u64>,
    },
    /// AOT object files (`.o`): emit relocatable `.rodata` symbols (`UserExternalName::new(1, idx)`).
    AotSymbols {
        fn_tag: &'a str,
        blobs: &'a mut Vec<(String, Vec<u8>)>,
    },
}

fn emit_rodata_ptr(
    fb: &mut FunctionBuilder<'_>,
    sink: &mut RodataSink<'_>,
    bytes: &[u8],
    fixed_key: Option<&str>,
) -> Value {
    match sink {
        RodataSink::FixedAddrs(map) => {
            if let Some(addr) = fixed_key.and_then(|k| map.get(k)) {
                fb.ins().iconst(types::I64, *addr as i64)
            } else {
                fb.ins().iconst(types::I64, 0)
            }
        }
        RodataSink::PicBase { base_fn, offsets } => {
            if let Some(&off) = fixed_key.and_then(|k| offsets.get(k)) {
                let ov = fb.ins().iconst(types::I64, off as i64);
                let call = fb.ins().call(*base_fn, &[ov]);
                fb.inst_results(call)[0]
            } else {
                fb.ins().iconst(types::I64, 0)
            }
        }
        RodataSink::JitHeap(buffers) => {
            let boxed = bytes.to_vec().into_boxed_slice();
            let ptr = boxed.as_ptr() as i64;
            buffers.push(boxed);
            fb.ins().iconst(types::I64, ptr)
        }
        RodataSink::AotSymbols { fn_tag, blobs } => {
            let idx = blobs.len() as u32;
            let sym = format!(".Ltk_ro_{fn_tag}_{idx}");
            blobs.push((sym, bytes.to_vec()));
            let uref = fb
                .func
                .declare_imported_user_function(UserExternalName::new(1, idx));
            let gv = fb.func.create_global_value(GlobalValueData::Symbol {
                name: ExternalName::user(uref),
                offset: Imm64::new(0),
                colocated: true,
                tls: false,
            });
            fb.ins().global_value(types::I64, gv)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn lower_mir_fn_to_clif(
    mir: &MirModule,
    f: &MirFunction,
    clif_func: &mut cranelift_codegen::ir::Function,
    fb_ctx: &mut FunctionBuilderContext,
    callees: &BTreeMap<String, FuncRef>,
    rt: &RtFuncRefs,
    buffers: &mut Vec<Box<[u8]>>,
) {
    let mut sink = RodataSink::JitHeap(buffers);
    lower_mir_fn_to_clif_with_sink(mir, f, clif_func, fb_ctx, callees, rt, &mut sink);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn lower_mir_fn_to_clif_with_sink(
    mir: &MirModule,
    f: &MirFunction,
    clif_func: &mut cranelift_codegen::ir::Function,
    fb_ctx: &mut FunctionBuilderContext,
    callees: &BTreeMap<String, FuncRef>,
    rt: &RtFuncRefs,
    rodata_sink: &mut RodataSink<'_>,
) {
    // Identify locals whose address is taken via `AddrOfLocal` (for `inout` calls)
    let mut addr_taken: BTreeSet<LocalId> = BTreeSet::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::AddrOfLocal(_, lid) = inst {
                addr_taken.insert(*lid);
            }
        }
    }

    let mut fb = FunctionBuilder::new(clif_func, fb_ctx);

    let mut blocks: BTreeMap<BlockId, ClifBlock> = BTreeMap::new();
    for bb in &f.blocks {
        blocks.insert(bb.id, fb.create_block());
    }

    let entry = blocks[&BlockId(0)];
    fb.append_block_params_for_function_params(entry);
    fb.switch_to_block(entry);

    // Declare stack slots for address-taken locals and Cranelift Variables for everything else
    let mut stack_slots: BTreeMap<LocalId, StackSlot> = BTreeMap::new();
    let mut local_vars: BTreeMap<LocalId, Variable> = BTreeMap::new();
    let mut slice_len_vars: BTreeMap<LocalId, Variable> = BTreeMap::new();
    let mut var_idx = 0usize;

    for loc in &f.locals {
        if addr_taken.contains(&loc.id) {
            let slot =
                fb.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 8, 3));
            stack_slots.insert(loc.id, slot);
            continue;
        }
        if loc.is_inout_ptr {
            let v = Variable::from_u32(var_idx as u32);
            var_idx += 1;
            fb.declare_var(v, types::I64);
            local_vars.insert(loc.id, v);
            continue;
        }
        match &loc.ty {
            MirType::Slice(_) => {
                let ptr_v = Variable::from_u32(var_idx as u32);
                var_idx += 1;
                let len_v = Variable::from_u32(var_idx as u32);
                var_idx += 1;
                fb.declare_var(ptr_v, types::I64);
                fb.declare_var(len_v, types::I64);
                local_vars.insert(loc.id, ptr_v);
                slice_len_vars.insert(loc.id, len_v);
            }
            MirType::Void => {}
            other => {
                let v = Variable::from_u32(var_idx as u32);
                var_idx += 1;
                fb.declare_var(v, mir_scalar_to_clif(other));
                local_vars.insert(loc.id, v);
            }
        }
    }

    // Bind incoming function parameters
    let use_sret = uses_struct_sret(mir, f, fb.func.signature.call_conv);
    let entry_params: Vec<Value> = fb.block_params(entry).to_vec();
    let sret_ptr = use_sret.then(|| entry_params[0]);
    let mut pidx = usize::from(use_sret);
    for p in &f.params {
        if p.mode == tektite_mir::ParamModeAlias::Inout {
            if let Some(&v) = local_vars.get(&p.local) {
                fb.def_var(v, entry_params[pidx]);
            }
            pidx += 1;
            continue;
        }
        match &p.ty {
            MirType::Slice(_) => {
                fb.def_var(local_vars[&p.local], entry_params[pidx]);
                fb.def_var(slice_len_vars[&p.local], entry_params[pidx + 1]);
                pidx += 2;
            }
            _ => {
                if let Some(&slot) = stack_slots.get(&p.local) {
                    fb.ins().stack_store(entry_params[pidx], slot, 0);
                } else if let Some(&v) = local_vars.get(&p.local) {
                    fb.def_var(v, entry_params[pidx]);
                }
                pidx += 1;
            }
        }
    }

    let mut vregs: BTreeMap<VReg, Value> = BTreeMap::new();
    let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut slice_vregs: BTreeMap<VReg, (Value, Value)> = BTreeMap::new();
    let mut struct_vregs: BTreeMap<VReg, Vec<Value>> = BTreeMap::new();
    let mut struct_locals: BTreeMap<LocalId, Vec<Value>> = BTreeMap::new();
    let mut const_arr_ptrs: BTreeMap<String, (i64, usize)> = BTreeMap::new();
    let mut const_arr_aot_gvs: BTreeMap<String, (cranelift_codegen::ir::GlobalValue, usize)> =
        BTreeMap::new();

    for (bi, bb) in f.blocks.iter().enumerate() {
        let cb = blocks[&bb.id];
        if bi > 0 {
            fb.switch_to_block(cb);
        }

        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(dst, v) => {
                    let val = fb.ins().iconst(types::I64, *v);
                    vregs.insert(*dst, val);
                    const_ints.insert(*dst, *v);
                }
                MirInst::ConstFloat(dst, v) => {
                    let val = fb.ins().f64const(*v);
                    vregs.insert(*dst, val);
                }
                MirInst::ConstBool(dst, b) => {
                    let iv = i64::from(*b);
                    let val = fb.ins().iconst(types::I64, iv);
                    vregs.insert(*dst, val);
                    const_ints.insert(*dst, iv);
                }
                MirInst::ConstStr(dst, s) => {
                    let pv = emit_rodata_ptr(&mut fb, rodata_sink, s.as_bytes(), Some(s.as_str()));
                    let len = s.len() as i64;
                    if let Some(&intern_ref) = callees.get("__tk_rt_str_intern") {
                        let lv = fb.ins().iconst(types::I64, len);
                        let call = fb.ins().call(intern_ref, &[pv, lv]);
                        let handle = fb.inst_results(call)[0];
                        vregs.insert(*dst, handle);
                    } else {
                        vregs.insert(*dst, pv);
                    }
                }
                MirInst::ConstAsset {
                    dst,
                    mime,
                    etag,
                    raw,
                    gzip,
                    brotli,
                    ..
                } => {
                    if matches!(rodata_sink, RodataSink::AotSymbols { .. })
                        && let Some(&reg_ref) = callees.get("__tk_rt_web_asset_register")
                    {
                        let mp = emit_rodata_ptr(&mut fb, rodata_sink, mime.as_bytes(), None);
                        let ml = fb.ins().iconst(types::I64, mime.len() as i64);
                        let ep = emit_rodata_ptr(&mut fb, rodata_sink, etag.as_bytes(), None);
                        let el = fb.ins().iconst(types::I64, etag.len() as i64);
                        let rp = emit_rodata_ptr(&mut fb, rodata_sink, raw, None);
                        let rl = fb.ins().iconst(types::I64, raw.len() as i64);
                        let gp = emit_rodata_ptr(&mut fb, rodata_sink, gzip, None);
                        let gl = fb.ins().iconst(types::I64, gzip.len() as i64);
                        let bp = emit_rodata_ptr(&mut fb, rodata_sink, brotli, None);
                        let bl = fb.ins().iconst(types::I64, brotli.len() as i64);
                        let call = fb
                            .ins()
                            .call(reg_ref, &[mp, ml, ep, el, rp, rl, gp, gl, bp, bl]);
                        vregs.insert(*dst, fb.inst_results(call)[0]);
                    } else {
                        let handle = tektite_runtime::stdlib_abi::tk_rt_web_asset_register(
                            mime.as_ptr(),
                            mime.len() as i64,
                            etag.as_ptr(),
                            etag.len() as i64,
                            raw.as_ptr(),
                            raw.len() as i64,
                            gzip.as_ptr(),
                            gzip.len() as i64,
                            brotli.as_ptr(),
                            brotli.len() as i64,
                        );
                        let val = fb.ins().iconst(types::I64, handle);
                        vregs.insert(*dst, val);
                    }
                }
                MirInst::FnAddr(dst, name) => {
                    if let Some(&fref) = callees.get(name) {
                        let addr = fb.ins().func_addr(types::I64, fref);
                        // Also register callback in runtime CFI table for Cranelift AOT & JIT!
                        if let Some(&reg_fref) = callees.get("__register_callback")
                            && let Some(tf) = mir.find_fn(name)
                        {
                            let sig_tag: i64 = match (tf.params.len(), &tf.ret_ty) {
                                (0, MirType::I64) => 1,
                                (1, MirType::I64) if tf.params[0].ty == MirType::I64 => 2,
                                (2, MirType::I64)
                                    if tf.params[0].ty == MirType::I64
                                        && tf.params[1].ty == MirType::I64 =>
                                {
                                    3
                                }
                                _ => 0,
                            };
                            if sig_tag > 0 {
                                let tag_v = fb.ins().iconst(types::I64, sig_tag);
                                fb.ins().call(reg_fref, &[addr, tag_v]);
                            }
                        }
                        vregs.insert(*dst, addr);
                    } else {
                        let z = fb.ins().iconst(types::I64, 0);
                        vregs.insert(*dst, z);
                    }
                }
                MirInst::ConstArrayLoad { dst, name, idx } => {
                    if let Some(vals) = mir.const_arrays.get(name)
                        && !vals.is_empty()
                    {
                        let len = vals.len();
                        let iv = vregs
                            .get(idx)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let len_v = fb.ins().iconst(types::I64, len as i64);
                        let ok = fb.ins().icmp(IntCC::UnsignedLessThan, iv, len_v);
                        let load_bb = fb.create_block();
                        let oob_bb = fb.create_block();
                        let join_bb = fb.create_block();
                        fb.append_block_param(join_bb, types::I64);
                        fb.ins().brif(ok, load_bb, &[], oob_bb, &[]);

                        fb.switch_to_block(load_bb);
                        let base_v = match rodata_sink {
                            RodataSink::AotSymbols { fn_tag, blobs } => {
                                let (gv, _) =
                                    *const_arr_aot_gvs.entry(name.clone()).or_insert_with(|| {
                                        let mut raw = Vec::with_capacity(vals.len() * 8);
                                        for &v in vals {
                                            raw.extend_from_slice(&v.to_le_bytes());
                                        }
                                        let bidx = blobs.len() as u32;
                                        let sym = format!(".Ltk_ro_{fn_tag}_ca_{bidx}");
                                        blobs.push((sym, raw));
                                        let uref = fb.func.declare_imported_user_function(
                                            UserExternalName::new(1, bidx),
                                        );
                                        let gv =
                                            fb.func.create_global_value(GlobalValueData::Symbol {
                                                name: ExternalName::user(uref),
                                                offset: Imm64::new(0),
                                                colocated: true,
                                                tls: false,
                                            });
                                        (gv, vals.len())
                                    });
                                fb.ins().global_value(types::I64, gv)
                            }
                            RodataSink::JitHeap(buffers) => {
                                let (ptr, _) =
                                    *const_arr_ptrs.entry(name.clone()).or_insert_with(|| {
                                        let mut raw = Vec::with_capacity(vals.len() * 8);
                                        for &v in vals {
                                            raw.extend_from_slice(&v.to_ne_bytes());
                                        }
                                        let boxed = raw.into_boxed_slice();
                                        let p = boxed.as_ptr() as i64;
                                        buffers.push(boxed);
                                        (p, vals.len())
                                    });
                                fb.ins().iconst(types::I64, ptr)
                            }
                            RodataSink::FixedAddrs(map) => {
                                let key = format!("__const_arr:{name}");
                                let addr = map.get(&key).copied().unwrap_or(0) as i64;
                                fb.ins().iconst(types::I64, addr)
                            }
                            RodataSink::PicBase { base_fn, offsets } => {
                                let key = format!("__const_arr:{name}");
                                let off = offsets.get(&key).copied().unwrap_or(0) as i64;
                                let ov = fb.ins().iconst(types::I64, off);
                                let call = fb.ins().call(*base_fn, &[ov]);
                                fb.inst_results(call)[0]
                            }
                        };
                        let off = fb.ins().ishl_imm(iv, 3);
                        let addr = fb.ins().iadd(base_v, off);
                        let loaded = fb.ins().load(types::I64, MemFlags::trusted(), addr, 0);
                        fb.ins().jump(join_bb, &[loaded]);

                        fb.switch_to_block(oob_bb);
                        let z = fb.ins().iconst(types::I64, 0);
                        fb.ins().jump(join_bb, &[z]);

                        fb.switch_to_block(join_bb);
                        let res = fb.block_params(join_bb)[0];
                        vregs.insert(*dst, res);
                    } else {
                        let z = fb.ins().iconst(types::I64, 0);
                        vregs.insert(*dst, z);
                    }
                }
                MirInst::EmbedBytes { dst, bytes } => {
                    let val = emit_rodata_ptr(&mut fb, rodata_sink, bytes, None);
                    let lv = fb.ins().iconst(types::I64, bytes.len() as i64);
                    vregs.insert(*dst, val);
                    slice_vregs.insert(*dst, (val, lv));
                }
                MirInst::LoadLocal(dst, lid) => {
                    if let Some(svals) = struct_locals.get(lid) {
                        struct_vregs.insert(*dst, svals.clone());
                    } else if let Some(&slot) = stack_slots.get(lid) {
                        let ty = mir_scalar_to_clif(&f.locals[lid.0 as usize].ty);
                        let val = fb.ins().stack_load(ty, slot, 0);
                        vregs.insert(*dst, val);
                    } else if let Some(&var) = local_vars.get(lid) {
                        let val = fb.use_var(var);
                        vregs.insert(*dst, val);
                        if let Some(&len_var) = slice_len_vars.get(lid) {
                            let len_val = fb.use_var(len_var);
                            slice_vregs.insert(*dst, (val, len_val));
                        }
                    }
                }
                MirInst::StoreLocal(lid, src) => {
                    if let Some(&slot) = stack_slots.get(lid) {
                        if let Some(&val) = vregs.get(src) {
                            fb.ins().stack_store(val, slot, 0);
                        }
                    } else if let Some(&(pv, lv)) = slice_vregs.get(src)
                        && let (Some(&pvar), Some(&lvar)) =
                            (local_vars.get(lid), slice_len_vars.get(lid))
                    {
                        fb.def_var(pvar, pv);
                        fb.def_var(lvar, lv);
                    } else if let (Some(&var), Some(&val)) = (local_vars.get(lid), vregs.get(src)) {
                        fb.def_var(var, val);
                    } else if let Some(svals) = struct_vregs.get(src) {
                        struct_locals.insert(*lid, svals.clone());
                    }
                }
                MirInst::AddrOfLocal(dst, lid) => {
                    if let Some(&slot) = stack_slots.get(lid) {
                        let addr = fb.ins().stack_addr(types::I64, slot, 0);
                        vregs.insert(*dst, addr);
                    }
                }
                MirInst::LoadPtr(dst, ptr_reg, ty) => {
                    let ptr = vregs
                        .get(ptr_reg)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let loaded = fb
                        .ins()
                        .load(mir_scalar_to_clif(ty), MemFlags::trusted(), ptr, 0);
                    vregs.insert(*dst, loaded);
                }
                MirInst::StorePtr(ptr_reg, val_reg) => {
                    if let (Some(&ptr), Some(&val)) = (vregs.get(ptr_reg), vregs.get(val_reg)) {
                        fb.ins().store(MemFlags::trusted(), val, ptr, 0);
                    }
                }
                MirInst::BinOp(dst, op, lhs, rhs) => {
                    let l = vregs
                        .get(lhs)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let r = vregs
                        .get(rhs)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let res = match op {
                        MirBinOp::IAdd | MirBinOp::IAddNsw => fb.ins().iadd(l, r),
                        MirBinOp::ISub => fb.ins().isub(l, r),
                        MirBinOp::IMul => {
                            if let Some(&c) = const_ints.get(rhs)
                                && c > 0
                                && (c & (c - 1)) == 0
                            {
                                let k = i64::from(c.trailing_zeros());
                                if k == 0 { l } else { fb.ins().ishl_imm(l, k) }
                            } else {
                                fb.ins().imul(l, r)
                            }
                        }
                        MirBinOp::IDiv => {
                            if let Some(&d) = const_ints.get(rhs)
                                && d >= 1
                            {
                                emit_fast_sdiv_const(&mut fb, l, d)
                            } else {
                                emit_fast_div_var(&mut fb, l, r, false)
                            }
                        }
                        MirBinOp::IRem => {
                            if let Some(&d) = const_ints.get(rhs)
                                && d >= 1
                            {
                                emit_fast_srem_const(&mut fb, l, d)
                            } else {
                                emit_fast_div_var(&mut fb, l, r, true)
                            }
                        }
                        MirBinOp::UDiv => fb.ins().udiv(l, r),
                        MirBinOp::URem => fb.ins().urem(l, r),
                        MirBinOp::FAdd => fb.ins().fadd(l, r),
                        MirBinOp::FSub => fb.ins().fsub(l, r),
                        MirBinOp::FMul => fb.ins().fmul(l, r),
                        MirBinOp::FDiv => fb.ins().fdiv(l, r),
                        MirBinOp::Eq => {
                            let c = fb.ins().icmp(IntCC::Equal, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::Ne => {
                            let c = fb.ins().icmp(IntCC::NotEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::Lt => {
                            let c = fb.ins().icmp(IntCC::SignedLessThan, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::Le => {
                            let c = fb.ins().icmp(IntCC::SignedLessThanOrEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::Gt => {
                            let c = fb.ins().icmp(IntCC::SignedGreaterThan, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::Ge => {
                            let c = fb.ins().icmp(IntCC::SignedGreaterThanOrEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::ULt => {
                            let c = fb.ins().icmp(IntCC::UnsignedLessThan, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::ULe => {
                            let c = fb.ins().icmp(IntCC::UnsignedLessThanOrEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::UGt => {
                            let c = fb.ins().icmp(IntCC::UnsignedGreaterThan, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::UGe => {
                            let c = fb.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::FEq => {
                            let c = fb.ins().fcmp(FloatCC::Equal, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::FNe => {
                            let c = fb.ins().fcmp(FloatCC::NotEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::FLt => {
                            let c = fb.ins().fcmp(FloatCC::LessThan, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::FLe => {
                            let c = fb.ins().fcmp(FloatCC::LessThanOrEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::FGt => {
                            let c = fb.ins().fcmp(FloatCC::GreaterThan, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::FGe => {
                            let c = fb.ins().fcmp(FloatCC::GreaterThanOrEqual, l, r);
                            fb.ins().uextend(types::I64, c)
                        }
                        MirBinOp::And | MirBinOp::BitAnd => fb.ins().band(l, r),
                        MirBinOp::Or | MirBinOp::BitOr => fb.ins().bor(l, r),
                        MirBinOp::BitXor => fb.ins().bxor(l, r),
                        MirBinOp::Shl => fb.ins().ishl(l, r),
                        MirBinOp::Shr => fb.ins().sshr(l, r),
                        MirBinOp::UShr => fb.ins().ushr(l, r),
                    };
                    vregs.insert(*dst, res);
                }
                MirInst::UnaryOp(dst, op, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let res = match op {
                        MirUnaryOp::INeg => fb.ins().ineg(v),
                        MirUnaryOp::FNeg => fb.ins().fneg(v),
                        MirUnaryOp::Not => {
                            let z = fb.ins().iconst(types::I64, 0);
                            let c = fb.ins().icmp(IntCC::Equal, v, z);
                            fb.ins().uextend(types::I64, c)
                        }
                    };
                    vregs.insert(*dst, res);
                }
                MirInst::CastIntToFloat(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let res = fb.ins().fcvt_from_sint(types::F64, v);
                    vregs.insert(*dst, res);
                }
                MirInst::CastFloatToInt(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().f64const(0.0));
                    let res = fb.ins().fcvt_to_sint_sat(types::I64, v);
                    vregs.insert(*dst, res);
                }
                MirInst::F64ToBits(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().f64const(0.0));
                    let res = fb.ins().bitcast(types::I64, MemFlags::new(), v);
                    vregs.insert(*dst, res);
                }
                MirInst::I64ToF64Bits(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let res = fb.ins().bitcast(types::F64, MemFlags::new(), v);
                    vregs.insert(*dst, res);
                }
                MirInst::Sqrt(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().f64const(0.0));
                    let res = fb.ins().sqrt(v);
                    vregs.insert(*dst, res);
                }
                MirInst::Fabs(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().f64const(0.0));
                    let res = fb.ins().fabs(v);
                    vregs.insert(*dst, res);
                }
                MirInst::SimdSplatF64(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().f64const(0.0));
                    let res = fb.ins().splat(types::F64X2, v);
                    vregs.insert(*dst, res);
                }
                MirInst::SimdSplatI64(dst, src) => {
                    let v = vregs
                        .get(src)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let res = fb.ins().splat(types::I64X2, v);
                    vregs.insert(*dst, res);
                }
                MirInst::SimdLoadF64x2 { dst, slice, idx } => {
                    let res = if let Some(&ptr_var) = local_vars.get(slice) {
                        let base_ptr = fb.use_var(ptr_var);
                        let i = vregs
                            .get(idx)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let stride = fb.ins().iconst(types::I64, 8);
                        let byte_off = fb.ins().imul(i, stride);
                        let addr = fb.ins().iadd(base_ptr, byte_off);
                        fb.ins().load(types::F64X2, MemFlags::trusted(), addr, 0)
                    } else {
                        let z = fb.ins().f64const(0.0);
                        fb.ins().splat(types::F64X2, z)
                    };
                    vregs.insert(*dst, res);
                }
                MirInst::SimdLoadI64x2 { dst, slice, idx } => {
                    let res = if let Some(&ptr_var) = local_vars.get(slice) {
                        let base_ptr = fb.use_var(ptr_var);
                        let i = vregs
                            .get(idx)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let stride = fb.ins().iconst(types::I64, 8);
                        let byte_off = fb.ins().imul(i, stride);
                        let addr = fb.ins().iadd(base_ptr, byte_off);
                        fb.ins().load(types::I64X2, MemFlags::trusted(), addr, 0)
                    } else {
                        let z = fb.ins().iconst(types::I64, 0);
                        fb.ins().splat(types::I64X2, z)
                    };
                    vregs.insert(*dst, res);
                }
                MirInst::SimdBinOp(dst, op, a, b) => {
                    let va = vregs[a];
                    let vb = vregs[b];
                    let res = match op {
                        tektite_mir::MirSimdOp::F64x2Add => fb.ins().fadd(va, vb),
                        tektite_mir::MirSimdOp::F64x2Sub => fb.ins().fsub(va, vb),
                        tektite_mir::MirSimdOp::F64x2Mul => fb.ins().fmul(va, vb),
                        tektite_mir::MirSimdOp::I64x2Add => fb.ins().iadd(va, vb),
                        tektite_mir::MirSimdOp::I64x2Sub => fb.ins().isub(va, vb),
                        tektite_mir::MirSimdOp::I64x2Xor => fb.ins().bxor(va, vb),
                        tektite_mir::MirSimdOp::I64x2And => fb.ins().band(va, vb),
                        tektite_mir::MirSimdOp::I64x2Or => fb.ins().bor(va, vb),
                    };
                    vregs.insert(*dst, res);
                }
                MirInst::SimdReduceAddF64(dst, src) => {
                    let v = vregs[src];
                    let l0 = fb.ins().extractlane(v, 0);
                    let l1 = fb.ins().extractlane(v, 1);
                    let res = fb.ins().fadd(l0, l1);
                    vregs.insert(*dst, res);
                }
                MirInst::SimdReduceAddI64(dst, src) => {
                    let v = vregs[src];
                    let l0 = fb.ins().extractlane(v, 0);
                    let l1 = fb.ins().extractlane(v, 1);
                    let res = fb.ins().iadd(l0, l1);
                    vregs.insert(*dst, res);
                }
                MirInst::SliceLen(dst, lid) => {
                    if let Some(&len_var) = slice_len_vars.get(lid) {
                        let v = fb.use_var(len_var);
                        vregs.insert(*dst, v);
                    } else {
                        let z = fb.ins().iconst(types::I64, 0);
                        vregs.insert(*dst, z);
                    }
                }
                MirInst::SliceLoad {
                    dst,
                    slice,
                    idx,
                    elem_ty,
                    bounds_elided,
                } => {
                    if let Some(&ptr_var) = local_vars.get(slice) {
                        let base_ptr = fb.use_var(ptr_var);
                        let i = vregs
                            .get(idx)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let ty = mir_scalar_to_clif(elem_ty);
                        let emit_load = |fb: &mut FunctionBuilder<'_>| -> Value {
                            let stride_bytes: i64 = match elem_ty {
                                MirType::U8 | MirType::Bool => 1,
                                MirType::U16 => 2,
                                MirType::I32 | MirType::U32 | MirType::F32 => 4,
                                _ => 8,
                            };
                            let addr = if stride_bytes == 1 {
                                fb.ins().iadd(base_ptr, i)
                            } else {
                                let stride = fb.ins().iconst(types::I64, stride_bytes);
                                let byte_off = fb.ins().imul(i, stride);
                                fb.ins().iadd(base_ptr, byte_off)
                            };
                            match elem_ty {
                                MirType::U8 | MirType::Bool => {
                                    fb.ins().uload8(types::I64, MemFlags::trusted(), addr, 0)
                                }
                                MirType::U16 => {
                                    fb.ins().uload16(types::I64, MemFlags::trusted(), addr, 0)
                                }
                                MirType::I32 => fb.ins().sload32(MemFlags::trusted(), addr, 0),
                                MirType::U32 => fb.ins().uload32(MemFlags::trusted(), addr, 0),
                                MirType::F32 => {
                                    let v32 =
                                        fb.ins().load(types::F32, MemFlags::trusted(), addr, 0);
                                    fb.ins().fpromote(types::F64, v32)
                                }
                                _ => fb.ins().load(ty, MemFlags::trusted(), addr, 0),
                            }
                        };
                        if *bounds_elided {
                            let loaded = emit_load(&mut fb);
                            vregs.insert(*dst, loaded);
                        } else if let Some(&len_var) = slice_len_vars.get(slice) {
                            let len_v = fb.use_var(len_var);
                            let in_bounds = fb.ins().icmp(IntCC::UnsignedLessThan, i, len_v);
                            let load_bb = fb.create_block();
                            let oob_bb = fb.create_block();
                            let join_bb = fb.create_block();
                            fb.append_block_param(join_bb, ty);
                            fb.ins().brif(in_bounds, load_bb, &[], oob_bb, &[]);

                            fb.switch_to_block(load_bb);
                            let loaded = emit_load(&mut fb);
                            fb.ins().jump(join_bb, &[loaded]);

                            fb.switch_to_block(oob_bb);
                            let zero = if ty == types::F64 {
                                fb.ins().f64const(0.0)
                            } else {
                                fb.ins().iconst(types::I64, 0)
                            };
                            fb.ins().jump(join_bb, &[zero]);

                            fb.switch_to_block(join_bb);
                            let res = fb.block_params(join_bb)[0];
                            vregs.insert(*dst, res);
                        } else {
                            let loaded = emit_load(&mut fb);
                            vregs.insert(*dst, loaded);
                        }
                    }
                }
                MirInst::SliceStore {
                    slice,
                    idx,
                    val,
                    elem_ty,
                    bounds_elided,
                } => {
                    if let Some(&ptr_var) = local_vars.get(slice) {
                        let base_ptr = fb.use_var(ptr_var);
                        let i = vregs
                            .get(idx)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let v = vregs
                            .get(val)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let emit_store = |fb: &mut FunctionBuilder<'_>| {
                            let stride_bytes: i64 = match elem_ty {
                                MirType::U8 | MirType::Bool => 1,
                                MirType::U16 => 2,
                                MirType::I32 | MirType::U32 | MirType::F32 => 4,
                                _ => 8,
                            };
                            let addr = if stride_bytes == 1 {
                                fb.ins().iadd(base_ptr, i)
                            } else {
                                let stride = fb.ins().iconst(types::I64, stride_bytes);
                                let byte_off = fb.ins().imul(i, stride);
                                fb.ins().iadd(base_ptr, byte_off)
                            };
                            match elem_ty {
                                MirType::U8 | MirType::Bool => {
                                    fb.ins().istore8(MemFlags::trusted(), v, addr, 0);
                                }
                                MirType::U16 => {
                                    fb.ins().istore16(MemFlags::trusted(), v, addr, 0);
                                }
                                MirType::I32 | MirType::U32 => {
                                    fb.ins().istore32(MemFlags::trusted(), v, addr, 0);
                                }
                                MirType::F32 => {
                                    let v32 = fb.ins().fdemote(types::F32, v);
                                    fb.ins().store(MemFlags::trusted(), v32, addr, 0);
                                }
                                _ => {
                                    fb.ins().store(MemFlags::trusted(), v, addr, 0);
                                }
                            }
                        };
                        if *bounds_elided {
                            emit_store(&mut fb);
                        } else if let Some(&len_var) = slice_len_vars.get(slice) {
                            let len_v = fb.use_var(len_var);
                            let in_bounds = fb.ins().icmp(IntCC::UnsignedLessThan, i, len_v);
                            let store_bb = fb.create_block();
                            let join_bb = fb.create_block();
                            fb.ins().brif(in_bounds, store_bb, &[], join_bb, &[]);
                            fb.switch_to_block(store_bb);
                            emit_store(&mut fb);
                            fb.ins().jump(join_bb, &[]);
                            fb.switch_to_block(join_bb);
                        } else {
                            emit_store(&mut fb);
                        }
                    }
                }
                MirInst::SliceRangeEq {
                    dst,
                    haystack,
                    start,
                    end,
                    needle,
                } => {
                    if let (Some(&h_ptr_v), Some(&n_ptr_v), Some(&n_len_v)) = (
                        local_vars.get(haystack),
                        local_vars.get(needle),
                        slice_len_vars.get(needle),
                    ) {
                        let h_ptr = fb.use_var(h_ptr_v);
                        let s = vregs
                            .get(start)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let e = vregs
                            .get(end)
                            .copied()
                            .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                        let sub_ptr = fb.ins().iadd(h_ptr, s);
                        let sub_len = fb.ins().isub(e, s);
                        let n_ptr = fb.use_var(n_ptr_v);
                        let n_len = fb.use_var(n_len_v);
                        let call = fb
                            .ins()
                            .call(rt.slice_eq_u8, &[sub_ptr, sub_len, n_ptr, n_len]);
                        let res = fb.inst_results(call)[0];
                        vregs.insert(*dst, res);
                    }
                }
                MirInst::BitStructView { dst, slice, .. } => {
                    // Zero-copy view: just borrow the slice's raw data pointer!
                    if let Some(&ptr_var) = local_vars.get(slice) {
                        let ptr = fb.use_var(ptr_var);
                        vregs.insert(*dst, ptr);
                    }
                }
                MirInst::BitStructFieldLoad {
                    dst,
                    base_ptr,
                    byte_offset,
                    byte_size,
                    big_endian,
                } => {
                    let base = vregs
                        .get(base_ptr)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let off = *byte_offset as i32;
                    let val = match byte_size {
                        1 => {
                            let raw = fb.ins().load(types::I8, MemFlags::trusted(), base, off);
                            fb.ins().uextend(types::I64, raw)
                        }
                        2 => {
                            let mut raw = fb.ins().load(types::I16, MemFlags::trusted(), base, off);
                            if *big_endian {
                                raw = fb.ins().bswap(raw);
                            }
                            fb.ins().uextend(types::I64, raw)
                        }
                        4 => {
                            let mut raw = fb.ins().load(types::I32, MemFlags::trusted(), base, off);
                            if *big_endian {
                                raw = fb.ins().bswap(raw);
                            }
                            fb.ins().uextend(types::I64, raw)
                        }
                        _ => {
                            let mut raw = fb.ins().load(types::I64, MemFlags::trusted(), base, off);
                            if *big_endian {
                                raw = fb.ins().bswap(raw);
                            }
                            raw
                        }
                    };
                    vregs.insert(*dst, val);
                }
                MirInst::StructConstruct {
                    dst,
                    struct_name,
                    fields,
                } => {
                    let mut ordered = Vec::new();
                    if let Some(sinfo) = mir.structs.get(struct_name) {
                        for (fname, _, _) in &sinfo.fields {
                            if let Some((_, vr)) = fields.iter().find(|(k, _)| k == fname)
                                && let Some(&val) = vregs.get(vr)
                            {
                                ordered.push(val);
                            }
                        }
                    } else {
                        for (_, vr) in fields {
                            if let Some(&val) = vregs.get(vr) {
                                ordered.push(val);
                            }
                        }
                    }
                    struct_vregs.insert(*dst, ordered);
                }
                MirInst::StructField {
                    dst,
                    base,
                    field_index,
                    ..
                } => {
                    if let Some(fields) = struct_vregs.get(base)
                        && let Some(&val) = fields.get(*field_index)
                    {
                        vregs.insert(*dst, val);
                    }
                }
                MirInst::Call { dst, callee, args } => {
                    if callee == "buf_as_slice"
                        && args.len() == 1
                        && let Some(&h_val) = vregs.get(&args[0])
                        && let (Some(&ptr_ref), Some(&len_ref)) =
                            (callees.get("buf_ptr"), callees.get("buf_len"))
                    {
                        let p_call = fb.ins().call(ptr_ref, &[h_val]);
                        let pv = fb.inst_results(p_call)[0];
                        let l_call = fb.ins().call(len_ref, &[h_val]);
                        let lv = fb.inst_results(l_call)[0];
                        if let Some(d) = dst {
                            vregs.insert(*d, pv);
                            slice_vregs.insert(*d, (pv, lv));
                        }
                    } else if callee == "arr_as_slice"
                        && args.len() == 1
                        && let Some(&h_val) = vregs.get(&args[0])
                        && let (Some(&ptr_ref), Some(&len_ref)) =
                            (callees.get("arr_ptr"), callees.get("arr_len"))
                    {
                        let p_call = fb.ins().call(ptr_ref, &[h_val]);
                        let pv = fb.inst_results(p_call)[0];
                        let l_call = fb.ins().call(len_ref, &[h_val]);
                        let lv = fb.inst_results(l_call)[0];
                        if let Some(d) = dst {
                            vregs.insert(*d, pv);
                            slice_vregs.insert(*d, (pv, lv));
                        }
                    } else if callee == "str_as_bytes"
                        && args.len() == 1
                        && let Some(&h_val) = vregs.get(&args[0])
                        && let (Some(&ptr_ref), Some(&len_ref)) =
                            (callees.get("str_ptr"), callees.get("str_len"))
                    {
                        let p_call = fb.ins().call(ptr_ref, &[h_val]);
                        let pv = fb.inst_results(p_call)[0];
                        let l_call = fb.ins().call(len_ref, &[h_val]);
                        let lv = fb.inst_results(l_call)[0];
                        if let Some(d) = dst {
                            vregs.insert(*d, pv);
                            slice_vregs.insert(*d, (pv, lv));
                        }
                    } else if callee == "slice_len_val"
                        && args.len() == 1
                        && let Some(&(_, lv)) = slice_vregs.get(&args[0])
                    {
                        if let Some(d) = dst {
                            vregs.insert(*d, lv);
                        }
                    } else if callee == "slice_sub"
                        && args.len() == 3
                        && let Some(&(pv, lv)) = slice_vregs.get(&args[0])
                        && let (Some(&sv), Some(&ev)) = (vregs.get(&args[1]), vregs.get(&args[2]))
                    {
                        let z = fb.ins().iconst(types::I64, 0);
                        let s0 = fb.ins().smax(sv, z);
                        let s1 = fb.ins().smin(s0, lv);
                        let e0 = fb.ins().smax(ev, s1);
                        let e1 = fb.ins().smin(e0, lv);
                        let new_ptr = fb.ins().iadd(pv, s1);
                        let new_len = fb.ins().isub(e1, s1);
                        if let Some(d) = dst {
                            vregs.insert(*d, new_ptr);
                            slice_vregs.insert(*d, (new_ptr, new_len));
                        }
                    } else if callee == "ushr"
                        && args.len() == 2
                        && let (Some(&a), Some(&b)) = (vregs.get(&args[0]), vregs.get(&args[1]))
                    {
                        let res = fb.ins().ushr(a, b);
                        if let Some(d) = dst {
                            vregs.insert(*d, res);
                        }
                    } else if callee == "ctz64"
                        && args.len() == 1
                        && let Some(&a) = vregs.get(&args[0])
                    {
                        let res = fb.ins().ctz(a);
                        if let Some(d) = dst {
                            vregs.insert(*d, res);
                        }
                    } else if callee == "clz64"
                        && args.len() == 1
                        && let Some(&a) = vregs.get(&args[0])
                    {
                        let res = fb.ins().clz(a);
                        if let Some(d) = dst {
                            vregs.insert(*d, res);
                        }
                    } else if callee == "rotl32"
                        && args.len() == 2
                        && let (Some(&a), Some(&b)) = (vregs.get(&args[0]), vregs.get(&args[1]))
                    {
                        let a32 = fb.ins().ireduce(types::I32, a);
                        let b32 = fb.ins().ireduce(types::I32, b);
                        let r32 = fb.ins().rotl(a32, b32);
                        let res = fb.ins().uextend(types::I64, r32);
                        if let Some(d) = dst {
                            vregs.insert(*d, res);
                        }
                    } else if callee == "rotr32"
                        && args.len() == 2
                        && let (Some(&a), Some(&b)) = (vregs.get(&args[0]), vregs.get(&args[1]))
                    {
                        let a32 = fb.ins().ireduce(types::I32, a);
                        let b32 = fb.ins().ireduce(types::I32, b);
                        let r32 = fb.ins().rotr(a32, b32);
                        let res = fb.ins().uextend(types::I64, r32);
                        if let Some(d) = dst {
                            vregs.insert(*d, res);
                        }
                    } else if let Some(&fref) = callees.get(callee) {
                        let sig_ref = fb.func.dfg.ext_funcs[fref].signature;
                        let has_sret = fb.func.dfg.signatures[sig_ref]
                            .params
                            .first()
                            .is_some_and(|p| p.purpose == ArgumentPurpose::StructReturn);
                        let expected_params: Vec<types::Type> = fb.func.dfg.signatures[sig_ref]
                            .params
                            .iter()
                            .map(|p| p.value_type)
                            .collect();
                        let mut arg_vals: Vec<Value> = Vec::with_capacity(expected_params.len());
                        let sret_call_info = if has_sret {
                            let sinfo = mir.find_fn(callee).and_then(|cf| {
                                if let MirType::Struct(sname) = &cf.ret_ty {
                                    mir.structs.get(sname)
                                } else {
                                    None
                                }
                            });
                            let nfields = sinfo.map_or(1, |s| s.fields.len().max(1));
                            let slot = fb.create_sized_stack_slot(StackSlotData::new(
                                StackSlotKind::ExplicitSlot,
                                (nfields * 8) as u32,
                                3,
                            ));
                            let addr = fb.ins().stack_addr(types::I64, slot, 0);
                            arg_vals.push(addr);
                            Some((addr, sinfo))
                        } else {
                            None
                        };
                        for a in args {
                            if let Some(&(pv, lv)) = slice_vregs.get(a) {
                                arg_vals.push(pv);
                                arg_vals.push(lv);
                            } else if let Some(&v) = vregs.get(a) {
                                arg_vals.push(v);
                            }
                        }
                        while arg_vals.len() < expected_params.len() {
                            let ty = expected_params[arg_vals.len()];
                            let z = if ty == types::F64 {
                                fb.ins().f64const(0.0)
                            } else {
                                fb.ins().iconst(ty, 0)
                            };
                            arg_vals.push(z);
                        }
                        arg_vals.truncate(expected_params.len());
                        let call = fb.ins().call(fref, &arg_vals);
                        if let Some(d) = dst {
                            if let Some((addr, Some(sinfo))) = sret_call_info {
                                let mut vals = Vec::with_capacity(sinfo.fields.len());
                                for (idx, (_, fty, _)) in sinfo.fields.iter().enumerate() {
                                    let cty = mir_scalar_to_clif(&MirType::from_ty(fty));
                                    let v = fb.ins().load(
                                        cty,
                                        MemFlags::trusted(),
                                        addr,
                                        (idx * 8) as i32,
                                    );
                                    vals.push(v);
                                }
                                struct_vregs.insert(*d, vals);
                            } else {
                                let mut results = fb.inst_results(call).to_vec();
                                if results.len() > 1 {
                                    if let Some(sinfo) = mir.find_fn(callee).and_then(|cf| {
                                        if let MirType::Struct(sname) = &cf.ret_ty {
                                            mir.structs.get(sname)
                                        } else {
                                            None
                                        }
                                    }) {
                                        for (idx, rval) in results.iter_mut().enumerate() {
                                            if let Some((_, fty, _)) = sinfo.fields.get(idx) {
                                                let want =
                                                    mir_scalar_to_clif(&MirType::from_ty(fty));
                                                let got = fb.func.dfg.value_type(*rval);
                                                if got == types::I64 && want == types::F64 {
                                                    *rval = fb.ins().bitcast(
                                                        types::F64,
                                                        MemFlags::new(),
                                                        *rval,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    struct_vregs.insert(*d, results);
                                } else if let Some(&ret) = results.first() {
                                    vregs.insert(*d, ret);
                                }
                            }
                        }
                    }
                }
                MirInst::Assume(_) => {}
                MirInst::Assert { cond, line } => {
                    let cv = vregs
                        .get(cond)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let lv = fb.ins().iconst(types::I64, *line);
                    fb.ins().call(rt.assert, &[cv, lv]);
                }
                MirInst::AssertEq { lhs, rhs, line } => {
                    let lv = vregs
                        .get(lhs)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let rv = vregs
                        .get(rhs)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    let line_v = fb.ins().iconst(types::I64, *line);
                    fb.ins().call(rt.assert_eq, &[lv, rv, line_v]);
                }
                MirInst::ClockNow(dst) => {
                    let call = fb.ins().call(rt.clock_now, &[]);
                    vregs.insert(*dst, fb.inst_results(call)[0]);
                }
                MirInst::ClockSleep(delta) => {
                    let dv = vregs
                        .get(delta)
                        .copied()
                        .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                    fb.ins().call(rt.clock_sleep, &[dv]);
                }
                MirInst::RandNext(dst) => {
                    let call = fb.ins().call(rt.rand_next, &[]);
                    vregs.insert(*dst, fb.inst_results(call)[0]);
                }
                MirInst::TraceBegin(dst, name) => {
                    let pv = emit_rodata_ptr(&mut fb, rodata_sink, name.as_bytes(), None);
                    let lv = fb.ins().iconst(types::I64, name.len() as i64);
                    let call = fb.ins().call(rt.trace_begin, &[pv, lv]);
                    vregs.insert(*dst, fb.inst_results(call)[0]);
                }
                MirInst::TraceEnd(name) => {
                    let pv = emit_rodata_ptr(&mut fb, rodata_sink, name.as_bytes(), None);
                    let lv = fb.ins().iconst(types::I64, name.len() as i64);
                    fb.ins().call(rt.trace_end, &[pv, lv]);
                }
                MirInst::ParquetVwap {
                    dst,
                    in_path,
                    out_path,
                    min_px,
                } => {
                    if let (Some(&in_p), Some(&in_l), Some(&out_p), Some(&out_l)) = (
                        local_vars.get(in_path),
                        slice_len_vars.get(in_path),
                        local_vars.get(out_path),
                        slice_len_vars.get(out_path),
                    ) {
                        let ip = fb.use_var(in_p);
                        let il = fb.use_var(in_l);
                        let op = fb.use_var(out_p);
                        let ol = fb.use_var(out_l);
                        let mp = vregs
                            .get(min_px)
                            .copied()
                            .unwrap_or_else(|| fb.ins().f64const(0.0));
                        let call = fb.ins().call(rt.parquet_vwap, &[ip, il, op, ol, mp]);
                        vregs.insert(*dst, fb.inst_results(call)[0]);
                    }
                }
                MirInst::PrintStr(s) => {
                    let pv = emit_rodata_ptr(&mut fb, rodata_sink, s.as_bytes(), Some(s.as_str()));
                    let lv = fb.ins().iconst(types::I64, s.len() as i64);
                    fb.ins().call(rt.print_str, &[pv, lv]);
                }
                MirInst::PrintInt(src) => {
                    if let Some(&v) = vregs.get(src) {
                        fb.ins().call(rt.print_i64, &[v]);
                    }
                }
                MirInst::PrintFloat(src) => {
                    if let Some(&v) = vregs.get(src) {
                        fb.ins().call(rt.print_f64, &[v]);
                    }
                }
            }
        }

        match &bb.term {
            Terminator::Jump(target) => {
                fb.ins().jump(blocks[target], &[]);
            }
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                let cv = vregs
                    .get(cond)
                    .copied()
                    .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                fb.ins()
                    .brif(cv, blocks[then_bb], &[], blocks[else_bb], &[]);
            }
            Terminator::SwitchInt {
                scrutinee,
                targets,
                otherwise,
            } => {
                let sv = vregs
                    .get(scrutinee)
                    .copied()
                    .unwrap_or_else(|| fb.ins().iconst(types::I64, 0));
                let mut sw = cranelift_frontend::Switch::new();
                for &(val, tb) in targets {
                    sw.set_entry(val as u64 as u128, blocks[&tb]);
                }
                sw.emit(&mut fb, sv, blocks[otherwise]);
            }
            Terminator::Return(opt) => match (f.export.is_some(), &f.ret_ty, opt) {
                (_, MirType::Void, _) => {
                    fb.ins().return_(&[]);
                }
                (true, MirType::Struct(_), Some(vr)) => {
                    if let Some(sret) = sret_ptr {
                        if let Some(vals) = struct_vregs.get(vr) {
                            for (idx, val) in vals.iter().enumerate() {
                                fb.ins()
                                    .store(MemFlags::trusted(), *val, sret, (idx * 8) as i32);
                            }
                        }
                        fb.ins().return_(&[]);
                    } else if let Some(vals) = struct_vregs.get(vr) {
                        let sig_rets: Vec<types::Type> = fb
                            .func
                            .signature
                            .returns
                            .iter()
                            .map(|r| r.value_type)
                            .collect();
                        let mut adapted = Vec::with_capacity(vals.len());
                        for (idx, &val) in vals.iter().enumerate() {
                            let val_ty = fb.func.dfg.value_type(val);
                            let want_ty = sig_rets.get(idx).copied().unwrap_or(val_ty);
                            if val_ty == types::F64 && want_ty == types::I64 {
                                adapted.push(fb.ins().bitcast(types::I64, MemFlags::new(), val));
                            } else {
                                adapted.push(val);
                            }
                        }
                        fb.ins().return_(&adapted);
                    } else {
                        let zeros = zero_return_values(&mut fb);
                        fb.ins().return_(&zeros);
                    }
                }
                (_, _, Some(vr)) => {
                    if let Some(&val) = vregs.get(vr) {
                        fb.ins().return_(&[val]);
                    } else {
                        let zeros = zero_return_values(&mut fb);
                        fb.ins().return_(&zeros);
                    }
                }
                (_, _, None) => {
                    let zeros = zero_return_values(&mut fb);
                    fb.ins().return_(&zeros);
                }
            },
        }
    }

    fb.seal_all_blocks();
    fb.finalize();
}

/// Compute Granlund-Montgomery signed 64-bit magic multiplier `(m, shift, add_x)` for `d >= 3`
/// (*Hacker's Delight*, 2nd ed., Section 10-4). Exact for all `x: i64` including `i64::MIN` and `i64::MAX`.
pub(crate) fn magic_signed_i64(d: i64) -> (i64, i64, bool) {
    debug_assert!(d >= 3);
    let ad = d as u64;
    let two63: u64 = 1u64 << 63;
    let anc = two63 - 1 - (two63 % ad);
    let mut p: u32 = 63;
    let mut q1 = two63 / anc;
    let mut r1 = two63 - q1 * anc;
    let mut q2 = two63 / ad;
    let mut r2 = two63 - q2 * ad;
    loop {
        p += 1;
        q1 = q1.wrapping_mul(2);
        r1 = r1.wrapping_mul(2);
        if r1 >= anc {
            q1 = q1.wrapping_add(1);
            r1 = r1.wrapping_sub(anc);
        }
        q2 = q2.wrapping_mul(2);
        r2 = r2.wrapping_mul(2);
        if r2 >= ad {
            q2 = q2.wrapping_add(1);
            r2 = r2.wrapping_sub(ad);
        }
        let delta = ad - r2;
        if q1 < delta || (q1 == delta && r1 == 0) {
            continue;
        }
        break;
    }
    let m = q2.wrapping_add(1) as i64;
    let shift = i64::from(p - 64);
    let add_x = m < 0;
    (m, shift, add_x)
}

/// Emit branchless, division-free signed `x / d` for compile-time positive constant `d >= 1`.
fn emit_fast_sdiv_const(fb: &mut FunctionBuilder<'_>, x: Value, d: i64) -> Value {
    if d == 1 {
        return x;
    }
    if (d & (d - 1)) == 0 {
        let k = i64::from(d.trailing_zeros());
        let sign = fb.ins().sshr_imm(x, 63);
        let bias = fb.ins().ushr_imm(sign, 64 - k);
        let adj = fb.ins().iadd(x, bias);
        return fb.ins().sshr_imm(adj, k);
    }
    let (m, shift, add_x) = magic_signed_i64(d);
    let m_val = fb.ins().iconst(types::I64, m);
    let mut q = fb.ins().smulhi(x, m_val);
    if add_x {
        q = fb.ins().iadd(q, x);
    }
    if shift > 0 {
        q = fb.ins().sshr_imm(q, shift);
    }
    let sign = fb.ins().ushr_imm(x, 63);
    fb.ins().iadd(q, sign)
}

/// Emit branchless, division-free signed `x % d` for compile-time positive constant `d >= 1`.
fn emit_fast_srem_const(fb: &mut FunctionBuilder<'_>, x: Value, d: i64) -> Value {
    if d == 1 {
        return fb.ins().iconst(types::I64, 0);
    }
    let q = emit_fast_sdiv_const(fb, x, d);
    let prod = if (d & (d - 1)) == 0 {
        fb.ins().ishl_imm(q, i64::from(d.trailing_zeros()))
    } else {
        fb.ins().imul_imm(q, d)
    };
    fb.ins().isub(x, prod)
}

/// Runtime-variable `l / r` or `l % r` with zero-divisor and `i64::MIN / -1` guards
/// (matching C11 `tk_safe_div`/`tk_safe_rem` across x86_64 and aarch64) and a 32-bit
/// unsigned fast path (`div r32` is ~3× faster than 64-bit `idiv r64` on x86-64).
fn emit_fast_div_var(fb: &mut FunctionBuilder<'_>, l: Value, r: Value, is_rem: bool) -> Value {
    let check_bb = fb.create_block();
    let zero_bb = fb.create_block();
    let fast_bb = fb.create_block();
    let slow_bb = fb.create_block();
    let overflow_bb = fb.create_block();
    let do_sdiv_bb = fb.create_block();
    let merge_bb = fb.create_block();
    fb.append_block_param(merge_bb, types::I64);

    let r_is_zero = fb.ins().icmp_imm(IntCC::Equal, r, 0);
    fb.ins().brif(r_is_zero, zero_bb, &[], check_bb, &[]);

    fb.switch_to_block(zero_bb);
    let zero = fb.ins().iconst(types::I64, 0);
    fb.ins().jump(merge_bb, &[zero]);

    fb.switch_to_block(check_bb);
    let combined = fb.ins().bor(l, r);
    let hi = fb.ins().ushr_imm(combined, 32);
    // If `hi == 0`, both `l` and `r` are in `[0, u32::MAX]` and `r != 0`!
    fb.ins().brif(hi, slow_bb, &[], fast_bb, &[]);

    fb.switch_to_block(fast_bb);
    let l32 = fb.ins().ireduce(types::I32, l);
    let r32 = fb.ins().ireduce(types::I32, r);
    let res32 = if is_rem {
        fb.ins().urem(l32, r32)
    } else {
        fb.ins().udiv(l32, r32)
    };
    let res_fast = fb.ins().uextend(types::I64, res32);
    fb.ins().jump(merge_bb, &[res_fast]);

    fb.switch_to_block(slow_bb);
    let is_min = fb.ins().icmp_imm(IntCC::Equal, l, i64::MIN);
    let is_neg1 = fb.ins().icmp_imm(IntCC::Equal, r, -1);
    let is_ovf = fb.ins().band(is_min, is_neg1);
    fb.ins().brif(is_ovf, overflow_bb, &[], do_sdiv_bb, &[]);

    fb.switch_to_block(overflow_bb);
    let ovf_val = if is_rem {
        fb.ins().iconst(types::I64, 0)
    } else {
        fb.ins().iconst(types::I64, i64::MIN)
    };
    fb.ins().jump(merge_bb, &[ovf_val]);

    fb.switch_to_block(do_sdiv_bb);
    let res_slow = if is_rem {
        fb.ins().srem(l, r)
    } else {
        fb.ins().sdiv(l, r)
    };
    fb.ins().jump(merge_bb, &[res_slow]);

    fb.switch_to_block(merge_bb);
    fb.block_params(merge_bb)[0]
}

fn zero_return_values(fb: &mut FunctionBuilder<'_>) -> Vec<Value> {
    fb.func
        .signature
        .returns
        .iter()
        .map(|r| r.value_type)
        .collect::<Vec<_>>()
        .into_iter()
        .map(|ty| {
            if ty == types::F64 {
                fb.ins().f64const(0.0)
            } else {
                fb.ins().iconst(ty, 0)
            }
        })
        .collect()
}
