//! Opt-in embeddable Cranelift JIT runtime for Tektite (`std::jit`).
//!
//! Built as a standalone `staticlib` (`libtektite_jit_rt.a`) and linked into native
//! C11 `--release` binaries **only** when a program calls `jit_*` / `std::jit`
//! (zero byte overhead on non-JIT binaries).
//!
//! Design highlights:
//! - Records typed SSA/CFG instructions into a compact `Vec<JitOp>` during `jit_fn_begin`..
//!   `jit_fn_finalize`, then lowers and compiles in one pass via Cranelift `FunctionBuilder`
//!   with automatic Braun-et-al. SSA construction (`jit_var_*`) and `seal_all_blocks()`.
//! - Emits directly into W^X `memmap2` anonymous executable slabs with explicit AArch64/macOS
//!   `MAP_JIT` + I-cache invalidation + Windows `FlushInstructionCache` + static-musl math
//!   libcalls (zero `cranelift-jit` / `dlsym` pitfalls).
//! - Supports direct 64-bit indirect calls to arbitrary compiled Tektite/C helper functions
//!   (`jit_call_helper0..6`) with automatic argument type inference from recorded SSA values.

use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::{
    AbiParam, Block, InstBuilder, LibCall, MemFlags, Signature, Type, Value, types,
};
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context, FinalizedRelocTarget};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use memmap2::{Mmap, MmapMut};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JitTy {
    Void,
    I64,
    F64,
}

impl JitTy {
    fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Void),
            1 => Some(Self::I64),
            2 => Some(Self::F64),
            _ => None,
        }
    }

    fn clif_ty(self) -> Option<Type> {
        match self {
            Self::Void => None,
            Self::I64 => Some(types::I64),
            Self::F64 => Some(types::F64),
        }
    }
}

#[derive(Debug, Clone)]
enum JitOp {
    SwitchBlock(usize),
    SealBlock(usize),
    SealAll,
    VarDef {
        var: usize,
        val: usize,
    },
    VarUse {
        dst: usize,
        var: usize,
    },
    IConst {
        dst: usize,
        imm: i64,
    },
    FConst {
        dst: usize,
        imm: f64,
    },
    IBinOp {
        dst: usize,
        op: i64,
        lhs: usize,
        rhs: usize,
    },
    FBinOp {
        dst: usize,
        op: i64,
        lhs: usize,
        rhs: usize,
    },
    FUnary {
        dst: usize,
        op: i64,
        x: usize,
    },
    ICmp {
        dst: usize,
        cc: i64,
        lhs: usize,
        rhs: usize,
    },
    FCmp {
        dst: usize,
        fcc: i64,
        lhs: usize,
        rhs: usize,
    },
    Cast {
        dst: usize,
        op: i64,
        x: usize,
    },
    Select {
        dst: usize,
        cond: usize,
        tval: usize,
        fval: usize,
    },
    Load {
        dst: usize,
        mem_ty: i64,
        base: usize,
        offset: i32,
    },
    Store {
        mem_ty: i64,
        base: usize,
        offset: i32,
        val: usize,
    },
    Jump(usize),
    BrIf {
        cond: usize,
        then_bb: usize,
        else_bb: usize,
    },
    CallHelper {
        dst: Option<usize>,
        fn_addr: usize,
        ret_ty: JitTy,
        args: Vec<usize>,
    },
    Ret(Option<usize>),
}

struct ActiveFn {
    param_tys: Vec<JitTy>,
    ret_ty: JitTy,
    num_blocks: usize,
    var_tys: Vec<JitTy>,
    /// 1-indexed value handles (`val_id = idx + 1`) so `0` always denotes invalid/error.
    val_tys: Vec<JitTy>,
    /// Value IDs assigned to entry parameters `0..param_tys.len()`.
    param_vals: Vec<usize>,
    ops: Vec<JitOp>,
}

impl ActiveFn {
    fn new(param_tys: Vec<JitTy>, ret_ty: JitTy) -> Self {
        let mut val_tys = Vec::with_capacity(param_tys.len() + 32);
        let mut param_vals = Vec::with_capacity(param_tys.len());
        for &pt in &param_tys {
            val_tys.push(pt);
            param_vals.push(val_tys.len());
        }
        Self {
            param_tys,
            ret_ty,
            num_blocks: 1, // entry block 0
            var_tys: Vec::new(),
            val_tys,
            param_vals,
            ops: Vec::with_capacity(64),
        }
    }

    fn alloc_val(&mut self, ty: JitTy) -> usize {
        self.val_tys.push(ty);
        self.val_tys.len()
    }

    fn val_ty(&self, id: i64) -> Option<(usize, JitTy)> {
        if id <= 0 {
            return None;
        }
        let idx = (id - 1) as usize;
        self.val_tys.get(idx).copied().map(|t| (id as usize, t))
    }
}

enum ExecutableSlab {
    Mmap(Mmap),
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    MapJit {
        ptr: *mut u8,
        len: usize,
    },
}

// SAFETY: Compiled machine code pages are immutable once finalized as RX.
unsafe impl Send for ExecutableSlab {}
// SAFETY: Concurrent execution of immutable RX machine code is safe.
unsafe impl Sync for ExecutableSlab {}

impl ExecutableSlab {
    fn as_ptr(&self) -> *const u8 {
        match self {
            Self::Mmap(m) => m.as_ptr(),
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            Self::MapJit { ptr, .. } => *ptr as *const u8,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Mmap(m) => m.len(),
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            Self::MapJit { len, .. } => *len,
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
impl Drop for ExecutableSlab {
    fn drop(&mut self) {
        if let Self::MapJit { ptr, len } = self {
            unsafe extern "C" {
                fn munmap(addr: *mut std::ffi::c_void, len: usize) -> i32;
            }
            if !ptr.is_null() && *len > 0 {
                // SAFETY: `ptr` and `len` came from `mmap(..., MAP_JIT, ...)`.
                unsafe {
                    let _ = munmap(*ptr as *mut std::ffi::c_void, *len);
                }
            }
        }
    }
}

struct CompiledJitFn {
    slab: ExecutableSlab,
    param_tys: Vec<JitTy>,
    ret_ty: JitTy,
}

impl CompiledJitFn {
    fn code_ptr(&self) -> *const u8 {
        self.slab.as_ptr()
    }
}

struct JitCtx {
    isa: OwnedTargetIsa,
    active: Option<ActiveFn>,
    fns: Vec<CompiledJitFn>,
    last_error: String,
}

static JIT_CTXS: OnceLock<Mutex<HashMap<i64, JitCtx>>> = OnceLock::new();
static NEXT_CTX_ID: AtomicI64 = AtomicI64::new(1);

fn ctx_table() -> &'static Mutex<HashMap<i64, JitCtx>> {
    JIT_CTXS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn with_ctx<R>(ctx_id: i64, default: R, f: impl FnOnce(&mut JitCtx) -> R) -> R {
    if ctx_id <= 0 {
        return default;
    }
    let Ok(mut map) = ctx_table().lock() else {
        return default;
    };
    let Some(ctx) = map.get_mut(&ctx_id) else {
        return default;
    };
    f(ctx)
}

fn build_host_isa(opt_speed: bool) -> Result<OwnedTargetIsa, String> {
    let mut fb = settings::builder();
    let level = if opt_speed { "speed" } else { "none" };
    fb.set("opt_level", level).map_err(|e| e.to_string())?;
    fb.set("is_pic", "false").map_err(|e| e.to_string())?;
    fb.set("use_colocated_libcalls", "false")
        .map_err(|e| e.to_string())?;
    let flags = settings::Flags::new(fb);
    let isa_builder = cranelift_native::builder().map_err(|e| e.to_string())?;
    isa_builder.finish(flags).map_err(|e| e.to_string())
}

fn compile_active_fn(
    isa: &dyn cranelift_codegen::isa::TargetIsa,
    af: &ActiveFn,
) -> Result<CompiledJitFn, String> {
    let call_conv = isa.default_call_conv();
    let mut ctx = Context::new();
    ctx.func.signature = Signature::new(call_conv);
    for &pt in &af.param_tys {
        if let Some(ct) = pt.clif_ty() {
            ctx.func.signature.params.push(AbiParam::new(ct));
        }
    }
    if let Some(rt) = af.ret_ty.clif_ty() {
        ctx.func.signature.returns.push(AbiParam::new(rt));
    }

    let mut fb_ctx = FunctionBuilderContext::new();
    {
        let mut builder = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let mut blocks: Vec<Block> = Vec::with_capacity(af.num_blocks);
        for _ in 0..af.num_blocks {
            blocks.push(builder.create_block());
        }
        builder.append_block_params_for_function_params(blocks[0]);
        builder.switch_to_block(blocks[0]);

        let mut vars: Vec<Variable> = Vec::with_capacity(af.var_tys.len());
        for (i, &vt) in af.var_tys.iter().enumerate() {
            let v = Variable::from_u32(i as u32);
            let ct = vt.clif_ty().unwrap_or(types::I64);
            builder.declare_var(v, ct);
            vars.push(v);
        }

        let mut vals: Vec<Option<Value>> = vec![None; af.val_tys.len() + 1];
        for (i, &vid) in af.param_vals.iter().enumerate() {
            vals[vid] = Some(builder.block_params(blocks[0])[i]);
        }

        let get_val = |vals: &[Option<Value>], id: usize| -> Result<Value, String> {
            vals.get(id)
                .copied()
                .flatten()
                .ok_or_else(|| format!("undefined JIT SSA value id {id}"))
        };

        let mut block_terminated = vec![false; af.num_blocks];
        let mut cur_bb_idx = 0usize;

        for op in &af.ops {
            match op {
                JitOp::SwitchBlock(bi) => {
                    if *bi >= blocks.len() {
                        return Err(format!("invalid JIT block id {bi}"));
                    }
                    cur_bb_idx = *bi;
                    builder.switch_to_block(blocks[*bi]);
                }
                JitOp::SealBlock(bi) => {
                    if *bi < blocks.len() {
                        builder.seal_block(blocks[*bi]);
                    }
                }
                JitOp::SealAll => {
                    builder.seal_all_blocks();
                }
                JitOp::VarDef { var, val } => {
                    let v = get_val(&vals, *val)?;
                    builder.def_var(vars[*var], v);
                }
                JitOp::VarUse { dst, var } => {
                    let v = builder.use_var(vars[*var]);
                    vals[*dst] = Some(v);
                }
                JitOp::IConst { dst, imm } => {
                    vals[*dst] = Some(builder.ins().iconst(types::I64, *imm));
                }
                JitOp::FConst { dst, imm } => {
                    vals[*dst] = Some(builder.ins().f64const(*imm));
                }
                JitOp::IBinOp { dst, op, lhs, rhs } => {
                    let l = get_val(&vals, *lhs)?;
                    let r = get_val(&vals, *rhs)?;
                    let v = match *op {
                        0 => builder.ins().iadd(l, r),
                        1 => builder.ins().isub(l, r),
                        2 => builder.ins().imul(l, r),
                        3 => builder.ins().sdiv(l, r),
                        4 => builder.ins().srem(l, r),
                        5 => builder.ins().udiv(l, r),
                        6 => builder.ins().urem(l, r),
                        7 => builder.ins().band(l, r),
                        8 => builder.ins().bor(l, r),
                        9 => builder.ins().bxor(l, r),
                        10 => builder.ins().ishl(l, r),
                        11 => builder.ins().sshr(l, r),
                        12 => builder.ins().ushr(l, r),
                        other => return Err(format!("invalid jit_ibinop code {other}")),
                    };
                    vals[*dst] = Some(v);
                }
                JitOp::FBinOp { dst, op, lhs, rhs } => {
                    let l = get_val(&vals, *lhs)?;
                    let r = get_val(&vals, *rhs)?;
                    let v = match *op {
                        0 => builder.ins().fadd(l, r),
                        1 => builder.ins().fsub(l, r),
                        2 => builder.ins().fmul(l, r),
                        3 => builder.ins().fdiv(l, r),
                        4 => builder.ins().fmin(l, r),
                        5 => builder.ins().fmax(l, r),
                        other => return Err(format!("invalid jit_fbinop code {other}")),
                    };
                    vals[*dst] = Some(v);
                }
                JitOp::FUnary { dst, op, x } => {
                    let xv = get_val(&vals, *x)?;
                    let v = match *op {
                        0 => builder.ins().fneg(xv),
                        1 => builder.ins().fabs(xv),
                        2 => builder.ins().sqrt(xv),
                        3 => builder.ins().floor(xv),
                        4 => builder.ins().ceil(xv),
                        5 => builder.ins().trunc(xv),
                        other => return Err(format!("invalid jit_funary code {other}")),
                    };
                    vals[*dst] = Some(v);
                }
                JitOp::ICmp { dst, cc, lhs, rhs } => {
                    let l = get_val(&vals, *lhs)?;
                    let r = get_val(&vals, *rhs)?;
                    let icc = match *cc {
                        0 => IntCC::Equal,
                        1 => IntCC::NotEqual,
                        2 => IntCC::SignedLessThan,
                        3 => IntCC::SignedLessThanOrEqual,
                        4 => IntCC::SignedGreaterThan,
                        5 => IntCC::SignedGreaterThanOrEqual,
                        6 => IntCC::UnsignedLessThan,
                        7 => IntCC::UnsignedLessThanOrEqual,
                        8 => IntCC::UnsignedGreaterThan,
                        9 => IntCC::UnsignedGreaterThanOrEqual,
                        other => return Err(format!("invalid jit_icmp cc {other}")),
                    };
                    let b = builder.ins().icmp(icc, l, r);
                    vals[*dst] = Some(builder.ins().uextend(types::I64, b));
                }
                JitOp::FCmp { dst, fcc, lhs, rhs } => {
                    let l = get_val(&vals, *lhs)?;
                    let r = get_val(&vals, *rhs)?;
                    let c = match *fcc {
                        0 => FloatCC::Equal,
                        1 => FloatCC::NotEqual,
                        2 => FloatCC::LessThan,
                        3 => FloatCC::LessThanOrEqual,
                        4 => FloatCC::GreaterThan,
                        5 => FloatCC::GreaterThanOrEqual,
                        other => return Err(format!("invalid jit_fcmp fcc {other}")),
                    };
                    let b = builder.ins().fcmp(c, l, r);
                    vals[*dst] = Some(builder.ins().uextend(types::I64, b));
                }
                JitOp::Cast { dst, op, x } => {
                    let xv = get_val(&vals, *x)?;
                    let v = match *op {
                        0 => builder.ins().fcvt_from_sint(types::F64, xv),
                        1 => builder.ins().fcvt_to_sint_sat(types::I64, xv),
                        2 => builder.ins().bitcast(types::F64, MemFlags::new(), xv),
                        3 => builder.ins().bitcast(types::I64, MemFlags::new(), xv),
                        other => return Err(format!("invalid jit_cast op {other}")),
                    };
                    vals[*dst] = Some(v);
                }
                JitOp::Select {
                    dst,
                    cond,
                    tval,
                    fval,
                } => {
                    let c = get_val(&vals, *cond)?;
                    let tv = get_val(&vals, *tval)?;
                    let fv = get_val(&vals, *fval)?;
                    let zero = builder.ins().iconst(types::I64, 0);
                    let cb = builder.ins().icmp(IntCC::NotEqual, c, zero);
                    vals[*dst] = Some(builder.ins().select(cb, tv, fv));
                }
                JitOp::Load {
                    dst,
                    mem_ty,
                    base,
                    offset,
                } => {
                    let bp = get_val(&vals, *base)?;
                    let flags = MemFlags::trusted();
                    let v = match *mem_ty {
                        0 => builder.ins().load(types::I64, flags, bp, *offset),
                        1 => builder.ins().load(types::F64, flags, bp, *offset),
                        2 => builder.ins().sload32(flags, bp, *offset),
                        3 => builder.ins().uload32(flags, bp, *offset),
                        4 => builder.ins().uload8(types::I64, flags, bp, *offset),
                        5 => builder.ins().sload8(types::I64, flags, bp, *offset),
                        other => return Err(format!("invalid jit_load mem_ty {other}")),
                    };
                    vals[*dst] = Some(v);
                }
                JitOp::Store {
                    mem_ty,
                    base,
                    offset,
                    val,
                } => {
                    let bp = get_val(&vals, *base)?;
                    let vv = get_val(&vals, *val)?;
                    let flags = MemFlags::trusted();
                    match *mem_ty {
                        0 | 1 => {
                            builder.ins().store(flags, vv, bp, *offset);
                        }
                        2 | 3 => {
                            builder.ins().istore32(flags, vv, bp, *offset);
                        }
                        4 | 5 => {
                            builder.ins().istore8(flags, vv, bp, *offset);
                        }
                        other => return Err(format!("invalid jit_store mem_ty {other}")),
                    }
                }
                JitOp::Jump(target_bb) => {
                    if *target_bb >= blocks.len() {
                        return Err(format!("invalid jit_jump target block {target_bb}"));
                    }
                    builder.ins().jump(blocks[*target_bb], &[]);
                    block_terminated[cur_bb_idx] = true;
                }
                JitOp::BrIf {
                    cond,
                    then_bb,
                    else_bb,
                } => {
                    if *then_bb >= blocks.len() || *else_bb >= blocks.len() {
                        return Err(format!(
                            "invalid jit_brif target block ({then_bb}, {else_bb})"
                        ));
                    }
                    let cv = get_val(&vals, *cond)?;
                    builder
                        .ins()
                        .brif(cv, blocks[*then_bb], &[], blocks[*else_bb], &[]);
                    block_terminated[cur_bb_idx] = true;
                }
                JitOp::CallHelper {
                    dst,
                    fn_addr,
                    ret_ty,
                    args,
                } => {
                    let mut sig = Signature::new(call_conv);
                    let mut arg_vals = Vec::with_capacity(args.len());
                    for &aid in args {
                        let av = get_val(&vals, aid)?;
                        let aty = builder.func.dfg.value_type(av);
                        sig.params.push(AbiParam::new(aty));
                        arg_vals.push(av);
                    }
                    if let Some(rt) = ret_ty.clif_ty() {
                        sig.returns.push(AbiParam::new(rt));
                    }
                    let sig_ref = builder.import_signature(sig);
                    let callee = builder.ins().iconst(types::I64, *fn_addr as i64);
                    let call = builder.ins().call_indirect(sig_ref, callee, &arg_vals);
                    if let Some(d) = dst {
                        let res = builder.inst_results(call);
                        if let Some(&rv) = res.first() {
                            vals[*d] = Some(rv);
                        }
                    }
                }
                JitOp::Ret(vopt) => {
                    match vopt {
                        Some(vid) => {
                            let rv = get_val(&vals, *vid)?;
                            builder.ins().return_(&[rv]);
                        }
                        None => {
                            builder.ins().return_(&[]);
                        }
                    }
                    block_terminated[cur_bb_idx] = true;
                }
            }
        }

        // Guard against any open non-terminated block so Cranelift never panics on finalize.
        for (bi, &term) in block_terminated.iter().enumerate() {
            if !term {
                builder.switch_to_block(blocks[bi]);
                match af.ret_ty {
                    JitTy::Void => {
                        builder.ins().return_(&[]);
                    }
                    JitTy::I64 => {
                        let z = builder.ins().iconst(types::I64, 0);
                        builder.ins().return_(&[z]);
                    }
                    JitTy::F64 => {
                        let z = builder.ins().f64const(0.0);
                        builder.ins().return_(&[z]);
                    }
                }
            }
        }
        builder.seal_all_blocks();
        builder.finalize();
    }

    ctx.compile(isa, &mut ControlPlane::default())
        .map_err(|e| format!("cranelift compile error: {}", e.inner))?;
    let compiled = ctx
        .compiled_code()
        .ok_or_else(|| "missing compiled code buffer".to_string())?;
    let code = compiled.code_buffer();
    let relocs = compiled.buffer.relocs();

    let mut max_veneers = 0usize;
    for r in relocs {
        if matches!(r.kind, Reloc::Arm64Call | Reloc::X86CallPCRel4) {
            max_veneers += 1;
        }
    }
    let veneer_start = align_up(code.len(), 16);
    let total_size = (veneer_start + max_veneers * 16).max(16);

    let populate = |buf: &mut [u8], base_ptr: *const u8| -> Result<(), String> {
        let mut veneer_cursor = veneer_start;
        buf[..code.len()].copy_from_slice(code);
        for r in relocs {
            let target_addr = match &r.target {
                FinalizedRelocTarget::ExternalName(
                    cranelift_codegen::ir::ExternalName::LibCall(lc),
                ) => resolve_libcall_addr(*lc)?,
                FinalizedRelocTarget::Func(off) => (base_ptr as usize).wrapping_add(*off as usize),
                other => {
                    return Err(format!("unsupported JIT relocation target `{other:?}`"));
                }
            };
            apply_relocation(
                buf,
                base_ptr as usize,
                r.offset as usize,
                r.kind,
                target_addr,
                r.addend,
                &mut veneer_cursor,
            )?;
        }
        Ok(())
    };

    let mut rw = MmapMut::map_anon(total_size).map_err(|e| format!("mmap failed: {e}"))?;
    let rw_base = rw.as_ptr();
    populate(&mut rw[..], rw_base)?;
    let slab = match rw.make_exec() {
        Ok(exec) => ExecutableSlab::Mmap(exec),
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        Err(_) => finalize_map_jit_macos(total_size, populate)?,
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        Err(e) => return Err(format!("mprotect RX failed: {e}")),
    };
    flush_icache(slab.as_ptr(), slab.len());

    Ok(CompiledJitFn {
        slab,
        param_tys: af.param_tys.clone(),
        ret_ty: af.ret_ty,
    })
}

#[inline]
fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

const ARM64_BL_MIN_WORD_DIFF: isize = -(1isize << 25);
const ARM64_BL_MAX_WORD_DIFF: isize = (1isize << 25) - 1;

fn apply_relocation(
    buf: &mut [u8],
    base_addr: usize,
    patch_off: usize,
    kind: Reloc,
    target_addr: usize,
    addend: i64,
    veneer_cursor: &mut usize,
) -> Result<(), String> {
    let at_addr = base_addr.wrapping_add(patch_off);
    let what_addr = (target_addr as isize).wrapping_add(addend as isize) as usize;
    match kind {
        Reloc::Abs8 => {
            if patch_off + 8 > buf.len() {
                return Err("Abs8 reloc out of bounds".into());
            }
            buf[patch_off..patch_off + 8].copy_from_slice(&(what_addr as u64).to_ne_bytes());
        }
        Reloc::Abs4 => {
            if patch_off + 4 > buf.len() {
                return Err("Abs4 reloc out of bounds".into());
            }
            let v = u32::try_from(what_addr).map_err(|_| "Abs4 overflow".to_string())?;
            buf[patch_off..patch_off + 4].copy_from_slice(&v.to_ne_bytes());
        }
        Reloc::Arm64Call => {
            if patch_off + 4 > buf.len() {
                return Err("Arm64Call reloc out of bounds".into());
            }
            let mut dest = what_addr;
            let byte_diff = (dest as isize).wrapping_sub(at_addr as isize);
            let word_diff = byte_diff >> 2;
            let in_range = (byte_diff & 3) == 0
                && (ARM64_BL_MIN_WORD_DIFF..=ARM64_BL_MAX_WORD_DIFF).contains(&word_diff);
            if !in_range {
                let voff = *veneer_cursor;
                if voff + 16 > buf.len() {
                    return Err("AArch64 veneer pool exhausted".into());
                }
                buf[voff..voff + 4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
                buf[voff + 4..voff + 8].copy_from_slice(&0xD61F_0200u32.to_le_bytes());
                buf[voff + 8..voff + 16].copy_from_slice(&(dest as u64).to_le_bytes());
                *veneer_cursor = voff + 16;
                dest = base_addr.wrapping_add(voff);
            }
            let fdiff = (dest as isize).wrapping_sub(at_addr as isize) >> 2;
            let orig = u32::from_le_bytes(buf[patch_off..patch_off + 4].try_into().unwrap());
            let patched = (orig & 0xFC00_0000) | ((fdiff as u32) & 0x03FF_FFFF);
            buf[patch_off..patch_off + 4].copy_from_slice(&patched.to_le_bytes());
        }
        Reloc::X86PCRel4 | Reloc::X86CallPCRel4 => {
            if patch_off + 4 > buf.len() {
                return Err("X86PCRel4 reloc out of bounds".into());
            }
            let delta = (what_addr as isize).wrapping_sub(at_addr as isize);
            if let Ok(rel32) = i32::try_from(delta) {
                buf[patch_off..patch_off + 4].copy_from_slice(&rel32.to_le_bytes());
            } else if kind == Reloc::X86CallPCRel4 {
                let voff = *veneer_cursor;
                if voff + 16 > buf.len() {
                    return Err("x86_64 veneer pool exhausted".into());
                }
                buf[voff..voff + 6].copy_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
                buf[voff + 6..voff + 14].copy_from_slice(&(target_addr as u64).to_le_bytes());
                buf[voff + 14..voff + 16].copy_from_slice(&[0xCC, 0xCC]);
                *veneer_cursor = voff + 16;
                let vaddr = base_addr.wrapping_add(voff);
                let vwhat = (vaddr as isize).wrapping_add(addend as isize) as usize;
                let vdelta = (vwhat as isize).wrapping_sub(at_addr as isize);
                let rel32 = i32::try_from(vdelta).map_err(|_| "x86 veneer overflow".to_string())?;
                buf[patch_off..patch_off + 4].copy_from_slice(&rel32.to_le_bytes());
            } else {
                return Err("X86PCRel4 target exceeds 2 GiB".into());
            }
        }
        other => return Err(format!("unsupported JIT reloc {other:?}")),
    }
    Ok(())
}

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
fn finalize_map_jit_macos<F>(total_size: usize, populate: F) -> Result<ExecutableSlab, String>
where
    F: Fn(&mut [u8], *const u8) -> Result<(), String>,
{
    use std::ffi::c_void;
    const PROT_READ: i32 = 0x01;
    const PROT_WRITE: i32 = 0x02;
    const PROT_EXEC: i32 = 0x04;
    const MAP_PRIVATE: i32 = 0x0002;
    const MAP_ANON: i32 = 0x1000;
    const MAP_JIT: i32 = 0x0800;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn sysconf(name: i32) -> isize;
        fn pthread_jit_write_protect_supported_np() -> i32;
        fn pthread_jit_write_protect_np(enabled: i32);
    }

    let page_size = (unsafe { sysconf(29) } as usize).max(16384);
    let len = align_up(total_size, page_size);
    let raw = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANON | MAP_JIT,
            -1,
            0,
        )
    };
    if raw == MAP_FAILED || raw.is_null() {
        return Err(format!(
            "macOS MAP_JIT failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let ptr = raw as *mut u8;
    let supported = unsafe { pthread_jit_write_protect_supported_np() != 0 };
    if supported {
        unsafe { pthread_jit_write_protect_np(0) };
    }
    let res = {
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        populate(slice, ptr as *const u8)
    };
    if supported {
        unsafe { pthread_jit_write_protect_np(1) };
    }
    if let Err(e) = res {
        unsafe {
            let _ = munmap(raw, len);
        }
        return Err(e);
    }
    Ok(ExecutableSlab::MapJit { ptr, len })
}

fn flush_icache(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        unsafe extern "C" {
            fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
        }
        unsafe {
            sys_icache_invalidate(ptr as *mut std::ffi::c_void, len);
        }
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        unsafe {
            let ctr_el0: u64;
            core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr_el0, options(nomem, nostack, preserves_flags));
            let dline = 4usize << ((ctr_el0 >> 16) & 0xf);
            let iline = 4usize << (ctr_el0 & 0xf);
            let idc = (ctr_el0 >> 28) & 1 != 0;
            let dic = (ctr_el0 >> 29) & 1 != 0;
            let start = ptr as usize;
            let end = start.saturating_add(len);
            if !idc {
                let mut addr = start & !(dline - 1);
                while addr < end {
                    core::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags));
                    addr = addr.saturating_add(dline);
                }
            }
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));
            if !dic {
                let mut addr = start & !(iline - 1);
                while addr < end {
                    core::arch::asm!("ic ivau, {}", in(reg) addr, options(nostack, preserves_flags));
                    addr = addr.saturating_add(iline);
                }
                core::arch::asm!("dsb ish", options(nostack, preserves_flags));
            }
            core::arch::asm!("isb", options(nostack, preserves_flags));
        }
    }
    #[cfg(target_os = "windows")]
    {
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn FlushInstructionCache(
                hprocess: *mut std::ffi::c_void,
                lpbaseaddress: *const std::ffi::c_void,
                dwsize: usize,
            ) -> i32;
        }
        unsafe {
            let _ = FlushInstructionCache(GetCurrentProcess(), ptr as *const std::ffi::c_void, len);
        }
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "linux"),
        target_os = "windows"
    )))]
    {
        let _ = (ptr, len);
    }
}

extern "C" fn jit_ceil(x: f64) -> f64 {
    x.ceil()
}
extern "C" fn jit_floor(x: f64) -> f64 {
    x.floor()
}
extern "C" fn jit_trunc(x: f64) -> f64 {
    x.trunc()
}
extern "C" fn jit_nearbyint(x: f64) -> f64 {
    x.round_ties_even()
}
extern "C" fn jit_fma(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}
extern "C" fn jit_ceilf(x: f32) -> f32 {
    x.ceil()
}
extern "C" fn jit_floorf(x: f32) -> f32 {
    x.floor()
}
extern "C" fn jit_truncf(x: f32) -> f32 {
    x.trunc()
}
extern "C" fn jit_nearbyintf(x: f32) -> f32 {
    x.round_ties_even()
}
extern "C" fn jit_fmaf(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}

fn resolve_libcall_addr(lc: LibCall) -> Result<usize, String> {
    let addr = match lc {
        LibCall::CeilF64 => jit_ceil as *const () as usize,
        LibCall::FloorF64 => jit_floor as *const () as usize,
        LibCall::TruncF64 => jit_trunc as *const () as usize,
        LibCall::NearestF64 => jit_nearbyint as *const () as usize,
        LibCall::FmaF64 => jit_fma as *const () as usize,
        LibCall::CeilF32 => jit_ceilf as *const () as usize,
        LibCall::FloorF32 => jit_floorf as *const () as usize,
        LibCall::TruncF32 => jit_truncf as *const () as usize,
        LibCall::NearestF32 => jit_nearbyintf as *const () as usize,
        LibCall::FmaF32 => jit_fmaf as *const () as usize,
        other => return Err(format!("unsupported JIT libcall `{other:?}`")),
    };
    Ok(addr)
}

/// Rust-side helper used by `tektite-codegen-clif` JIT host wrapper.
pub fn jit_last_error_string(ctx_id: i64) -> String {
    with_ctx(ctx_id, String::new(), |c| c.last_error.clone())
}

// ============================================================================
// C-ABI Exports (`tk_rt_jit_*`)
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_available() -> i64 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_ctx_new(opt_speed: i64) -> i64 {
    let Ok(isa) = build_host_isa(opt_speed != 0) else {
        return 0;
    };
    let id = NEXT_CTX_ID.fetch_add(1, Ordering::Relaxed);
    let Ok(mut map) = ctx_table().lock() else {
        return 0;
    };
    map.insert(
        id,
        JitCtx {
            isa,
            active: None,
            fns: Vec::new(),
            last_error: String::new(),
        },
    );
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_ctx_free(ctx_id: i64) -> i64 {
    if ctx_id <= 0 {
        return 0;
    }
    let Ok(mut map) = ctx_table().lock() else {
        return 0;
    };
    i64::from(map.remove(&ctx_id).is_some())
}

/// # Safety
/// `dst` must be valid for `cap` writable bytes when non-null and `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_jit_last_error_raw(ctx_id: i64, dst: *mut u8, cap: i64) -> i64 {
    if cap < 0 {
        return 0;
    }
    let msg = jit_last_error_string(ctx_id);
    let bytes = msg.as_bytes();
    let n = bytes.len().min(cap as usize);
    if !dst.is_null() && n > 0 {
        // SAFETY: Caller verified `dst` has capacity `>= n`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n) };
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fn_begin(ctx_id: i64, nparams: i64, ret_ty: i64) -> i64 {
    if !(0..=8).contains(&nparams) {
        return 0;
    }
    let Some(rty) = JitTy::from_code(ret_ty) else {
        return 0;
    };
    with_ctx(ctx_id, 0, |c| {
        c.last_error.clear();
        c.active = Some(ActiveFn::new(vec![JitTy::I64; nparams as usize], rty));
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fn_begin_sig(
    ctx_id: i64,
    param_types_bits: i64,
    nparams: i64,
    ret_ty: i64,
) -> i64 {
    if !(0..=8).contains(&nparams) {
        return 0;
    }
    let Some(rty) = JitTy::from_code(ret_ty) else {
        return 0;
    };
    let mut ptys = Vec::with_capacity(nparams as usize);
    for i in 0..nparams {
        let code = (param_types_bits >> (i * 2)) & 3;
        match JitTy::from_code(code) {
            Some(JitTy::I64) => ptys.push(JitTy::I64),
            Some(JitTy::F64) => ptys.push(JitTy::F64),
            _ => return 0,
        }
    }
    with_ctx(ctx_id, 0, |c| {
        c.last_error.clear();
        c.active = Some(ActiveFn::new(ptys, rty));
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fn_finalize(ctx_id: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.take() else {
            c.last_error = "no active JIT function to finalize".to_string();
            return 0;
        };
        match compile_active_fn(c.isa.as_ref(), &af) {
            Ok(cf) => {
                c.fns.push(cf);
                c.fns.len() as i64
            }
            Err(e) => {
                c.last_error = e;
                0
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fn_addr(ctx_id: i64, fn_id: i64) -> i64 {
    if fn_id <= 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        c.fns
            .get((fn_id - 1) as usize)
            .map_or(0, |f| f.code_ptr() as usize as i64)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_block_new(ctx_id: i64) -> i64 {
    with_ctx(ctx_id, -1, |c| {
        let Some(af) = c.active.as_mut() else {
            return -1;
        };
        let id = af.num_blocks as i64;
        af.num_blocks += 1;
        id
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_block_switch(ctx_id: i64, bb: i64) -> i64 {
    if bb < 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        if (bb as usize) >= af.num_blocks {
            return 0;
        }
        af.ops.push(JitOp::SwitchBlock(bb as usize));
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_block_seal(ctx_id: i64, bb: i64) -> i64 {
    if bb < 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        if (bb as usize) >= af.num_blocks {
            return 0;
        }
        af.ops.push(JitOp::SealBlock(bb as usize));
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_seal_all(ctx_id: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        af.ops.push(JitOp::SealAll);
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_param(ctx_id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        c.active
            .as_ref()
            .and_then(|af| af.param_vals.get(idx as usize).copied())
            .unwrap_or(0) as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_var_new(ctx_id: i64, ty: i64) -> i64 {
    let Some(jt) = JitTy::from_code(ty) else {
        return -1;
    };
    if jt == JitTy::Void {
        return -1;
    }
    with_ctx(ctx_id, -1, |c| {
        let Some(af) = c.active.as_mut() else {
            return -1;
        };
        let id = af.var_tys.len() as i64;
        af.var_tys.push(jt);
        id
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_var_def(ctx_id: i64, var_id: i64, val: i64) -> i64 {
    if var_id < 0 || val <= 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        if (var_id as usize) >= af.var_tys.len() || af.val_ty(val).is_none() {
            return 0;
        }
        af.ops.push(JitOp::VarDef {
            var: var_id as usize,
            val: val as usize,
        });
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_var_use(ctx_id: i64, var_id: i64) -> i64 {
    if var_id < 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let Some(&vt) = af.var_tys.get(var_id as usize) else {
            return 0;
        };
        let dst = af.alloc_val(vt);
        af.ops.push(JitOp::VarUse {
            dst,
            var: var_id as usize,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_iconst(ctx_id: i64, imm: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::I64);
        af.ops.push(JitOp::IConst { dst, imm });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fconst(ctx_id: i64, imm: f64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::F64);
        af.ops.push(JitOp::FConst { dst, imm });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_ibinop(ctx_id: i64, op: i64, lhs: i64, rhs: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let (Some((l, _)), Some((r, _))) = (af.val_ty(lhs), af.val_ty(rhs)) else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::I64);
        af.ops.push(JitOp::IBinOp {
            dst,
            op,
            lhs: l,
            rhs: r,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fbinop(ctx_id: i64, op: i64, lhs: i64, rhs: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let (Some((l, _)), Some((r, _))) = (af.val_ty(lhs), af.val_ty(rhs)) else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::F64);
        af.ops.push(JitOp::FBinOp {
            dst,
            op,
            lhs: l,
            rhs: r,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_funary(ctx_id: i64, op: i64, x: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let Some((xv, _)) = af.val_ty(x) else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::F64);
        af.ops.push(JitOp::FUnary { dst, op, x: xv });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_icmp(ctx_id: i64, cc: i64, lhs: i64, rhs: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let (Some((l, _)), Some((r, _))) = (af.val_ty(lhs), af.val_ty(rhs)) else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::I64);
        af.ops.push(JitOp::ICmp {
            dst,
            cc,
            lhs: l,
            rhs: r,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_fcmp(ctx_id: i64, fcc: i64, lhs: i64, rhs: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let (Some((l, _)), Some((r, _))) = (af.val_ty(lhs), af.val_ty(rhs)) else {
            return 0;
        };
        let dst = af.alloc_val(JitTy::I64);
        af.ops.push(JitOp::FCmp {
            dst,
            fcc,
            lhs: l,
            rhs: r,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_cast(ctx_id: i64, op: i64, x: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let Some((xv, _)) = af.val_ty(x) else {
            return 0;
        };
        let out_ty = match op {
            0 | 2 => JitTy::F64,
            1 | 3 => JitTy::I64,
            _ => return 0,
        };
        let dst = af.alloc_val(out_ty);
        af.ops.push(JitOp::Cast { dst, op, x: xv });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_select(ctx_id: i64, cond: i64, tval: i64, fval: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let (Some((cv, _)), Some((tv, tty)), Some((fv, _))) =
            (af.val_ty(cond), af.val_ty(tval), af.val_ty(fval))
        else {
            return 0;
        };
        let dst = af.alloc_val(tty);
        af.ops.push(JitOp::Select {
            dst,
            cond: cv,
            tval: tv,
            fval: fv,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_load(ctx_id: i64, mem_ty: i64, base: i64, offset: i64) -> i64 {
    let Ok(off32) = i32::try_from(offset) else {
        return 0;
    };
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let Some((bp, _)) = af.val_ty(base) else {
            return 0;
        };
        let out_ty = if mem_ty == 1 { JitTy::F64 } else { JitTy::I64 };
        let dst = af.alloc_val(out_ty);
        af.ops.push(JitOp::Load {
            dst,
            mem_ty,
            base: bp,
            offset: off32,
        });
        dst as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_store(
    ctx_id: i64,
    mem_ty: i64,
    base: i64,
    offset: i64,
    val: i64,
) -> i64 {
    let Ok(off32) = i32::try_from(offset) else {
        return 0;
    };
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let (Some((bp, _)), Some((vv, _))) = (af.val_ty(base), af.val_ty(val)) else {
            return 0;
        };
        af.ops.push(JitOp::Store {
            mem_ty,
            base: bp,
            offset: off32,
            val: vv,
        });
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_jump(ctx_id: i64, target_bb: i64) -> i64 {
    if target_bb < 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        af.ops.push(JitOp::Jump(target_bb as usize));
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_brif(ctx_id: i64, cond: i64, then_bb: i64, else_bb: i64) -> i64 {
    if then_bb < 0 || else_bb < 0 {
        return 0;
    }
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let Some((cv, _)) = af.val_ty(cond) else {
            return 0;
        };
        af.ops.push(JitOp::BrIf {
            cond: cv,
            then_bb: then_bb as usize,
            else_bb: else_bb as usize,
        });
        1
    })
}

fn push_call_helper(ctx_id: i64, fn_addr: i64, ret_ty: i64, raw_args: &[i64]) -> i64 {
    if fn_addr == 0 {
        return 0;
    }
    let Some(rty) = JitTy::from_code(ret_ty) else {
        return 0;
    };
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let mut args = Vec::with_capacity(raw_args.len());
        for &a in raw_args {
            let Some((av, _)) = af.val_ty(a) else {
                return 0;
            };
            args.push(av);
        }
        let dst = if rty == JitTy::Void {
            None
        } else {
            Some(af.alloc_val(rty))
        };
        af.ops.push(JitOp::CallHelper {
            dst,
            fn_addr: fn_addr as usize,
            ret_ty: rty,
            args,
        });
        dst.unwrap_or(1) as i64
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_helper0(ctx_id: i64, fn_addr: i64, ret_ty: i64) -> i64 {
    push_call_helper(ctx_id, fn_addr, ret_ty, &[])
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_helper1(ctx_id: i64, fn_addr: i64, ret_ty: i64, a0: i64) -> i64 {
    push_call_helper(ctx_id, fn_addr, ret_ty, &[a0])
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_helper2(
    ctx_id: i64,
    fn_addr: i64,
    ret_ty: i64,
    a0: i64,
    a1: i64,
) -> i64 {
    push_call_helper(ctx_id, fn_addr, ret_ty, &[a0, a1])
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_helper3(
    ctx_id: i64,
    fn_addr: i64,
    ret_ty: i64,
    a0: i64,
    a1: i64,
    a2: i64,
) -> i64 {
    push_call_helper(ctx_id, fn_addr, ret_ty, &[a0, a1, a2])
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_helper4(
    ctx_id: i64,
    fn_addr: i64,
    ret_ty: i64,
    a0: i64,
    a1: i64,
    a2: i64,
    a3: i64,
) -> i64 {
    push_call_helper(ctx_id, fn_addr, ret_ty, &[a0, a1, a2, a3])
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_jit_call_helper6(
    ctx_id: i64,
    fn_addr: i64,
    ret_ty: i64,
    a0: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
) -> i64 {
    push_call_helper(ctx_id, fn_addr, ret_ty, &[a0, a1, a2, a3, a4, a5])
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_ret(ctx_id: i64, val: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        let Some((vv, _)) = af.val_ty(val) else {
            return 0;
        };
        af.ops.push(JitOp::Ret(Some(vv)));
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_ret_void(ctx_id: i64) -> i64 {
    with_ctx(ctx_id, 0, |c| {
        let Some(af) = c.active.as_mut() else {
            return 0;
        };
        af.ops.push(JitOp::Ret(None));
        1
    })
}

fn lookup_compiled_ptr(
    ctx_id: i64,
    fn_id: i64,
    expect_params: &[JitTy],
    expect_ret: JitTy,
) -> Option<*const u8> {
    if ctx_id <= 0 || fn_id <= 0 {
        return None;
    }
    let map = ctx_table().lock().ok()?;
    let ctx = map.get(&ctx_id)?;
    let f = ctx.fns.get((fn_id - 1) as usize)?;
    if f.param_tys.as_slice() != expect_params || f.ret_ty != expect_ret {
        return None;
    }
    Some(f.code_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call0(ctx_id: i64, fn_id: i64) -> i64 {
    let Some(ptr) = lookup_compiled_ptr(ctx_id, fn_id, &[], JitTy::I64) else {
        return 0;
    };
    // SAFETY: Verified compiled Cranelift function signature `() -> i64`.
    let f: extern "C" fn() -> i64 = unsafe { std::mem::transmute(ptr) };
    f()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call1(ctx_id: i64, fn_id: i64, a0: i64) -> i64 {
    let Some(ptr) = lookup_compiled_ptr(ctx_id, fn_id, &[JitTy::I64], JitTy::I64) else {
        return 0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(i64) -> i64`.
    let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(ptr) };
    f(a0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call2(ctx_id: i64, fn_id: i64, a0: i64, a1: i64) -> i64 {
    let Some(ptr) = lookup_compiled_ptr(ctx_id, fn_id, &[JitTy::I64, JitTy::I64], JitTy::I64)
    else {
        return 0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(i64, i64) -> i64`.
    let f: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(ptr) };
    f(a0, a1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call3(ctx_id: i64, fn_id: i64, a0: i64, a1: i64, a2: i64) -> i64 {
    let Some(ptr) = lookup_compiled_ptr(
        ctx_id,
        fn_id,
        &[JitTy::I64, JitTy::I64, JitTy::I64],
        JitTy::I64,
    ) else {
        return 0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(i64, i64, i64) -> i64`.
    let f: extern "C" fn(i64, i64, i64) -> i64 = unsafe { std::mem::transmute(ptr) };
    f(a0, a1, a2)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call4(
    ctx_id: i64,
    fn_id: i64,
    a0: i64,
    a1: i64,
    a2: i64,
    a3: i64,
) -> i64 {
    let Some(ptr) = lookup_compiled_ptr(
        ctx_id,
        fn_id,
        &[JitTy::I64, JitTy::I64, JitTy::I64, JitTy::I64],
        JitTy::I64,
    ) else {
        return 0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(i64 x 4) -> i64`.
    let f: extern "C" fn(i64, i64, i64, i64) -> i64 = unsafe { std::mem::transmute(ptr) };
    f(a0, a1, a2, a3)
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_jit_call6(
    ctx_id: i64,
    fn_id: i64,
    a0: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
) -> i64 {
    let Some(ptr) = lookup_compiled_ptr(
        ctx_id,
        fn_id,
        &[
            JitTy::I64,
            JitTy::I64,
            JitTy::I64,
            JitTy::I64,
            JitTy::I64,
            JitTy::I64,
        ],
        JitTy::I64,
    ) else {
        return 0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(i64 x 6) -> i64`.
    let f: extern "C" fn(i64, i64, i64, i64, i64, i64) -> i64 = unsafe { std::mem::transmute(ptr) };
    f(a0, a1, a2, a3, a4, a5)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_f64_1(ctx_id: i64, fn_id: i64, a0: f64) -> f64 {
    let Some(ptr) = lookup_compiled_ptr(ctx_id, fn_id, &[JitTy::F64], JitTy::F64) else {
        return 0.0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(f64) -> f64`.
    let f: extern "C" fn(f64) -> f64 = unsafe { std::mem::transmute(ptr) };
    f(a0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_f64_2(ctx_id: i64, fn_id: i64, a0: f64, a1: f64) -> f64 {
    let Some(ptr) = lookup_compiled_ptr(ctx_id, fn_id, &[JitTy::F64, JitTy::F64], JitTy::F64)
    else {
        return 0.0;
    };
    // SAFETY: Verified compiled Cranelift function signature `(f64, f64) -> f64`.
    let f: extern "C" fn(f64, f64) -> f64 = unsafe { std::mem::transmute(ptr) };
    f(a0, a1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_jit_call_ptr(ctx_id: i64, fn_id: i64, args_ptr: i64) -> i64 {
    tk_rt_jit_call1(ctx_id, fn_id, args_ptr)
}
