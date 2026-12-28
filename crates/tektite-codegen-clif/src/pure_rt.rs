//! Pure-Rust Cranelift-compiled standalone runtime helpers for zero-toolchain executables.
//!
//! Provides heap allocation (`__tk_alloc` bump-slab backed by OS `SYS_mmap` / `VirtualAlloc`),
//! `Str`, `Vec<i64>`, `IntArr`, `ByteBuf`, `Map<i64, i64>`, `Slice` equality, and assertion
//! helpers — compiled portably by Cranelift across Linux (`x86_64`/`aarch64`), macOS
//! (`arm64`/`x86_64`), and Windows (`x86_64`/`arm64`) with `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use crate::CodegenError;
use crate::pure_linker::{CompiledBlock, compile_clif_helper, import_ext};
use cranelift_codegen::Context;
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    AbiParam, InstBuilder, MemFlags, Signature, StackSlotData, StackSlotKind, types,
};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};

/// Standalone `.rodata` / `.bss` addresses (or PIE offsets when `pic_mode == true`)
/// shared with the Cranelift runtime helpers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StandaloneRtAddrs {
    pub(crate) nl_vaddr: u64,
    pub(crate) true_vaddr: u64,
    pub(crate) false_vaddr: u64,
    pub(crate) bss_vaddr: u64,
    pub(crate) pic_mode: bool,
}

pub(crate) fn emit_standalone_ro_ptr(
    fb: &mut FunctionBuilder<'_>,
    addrs: StandaloneRtAddrs,
    vaddr_or_off: u64,
    ro_fn: Option<cranelift_codegen::ir::FuncRef>,
) -> cranelift_codegen::ir::Value {
    let c = fb.ins().iconst(types::I64, vaddr_or_off as i64);
    if addrs.pic_mode
        && let Some(fref) = ro_fn
    {
        let call = fb.ins().call(fref, &[c]);
        fb.inst_results(call)[0]
    } else {
        c
    }
}

pub(crate) fn emit_standalone_bss_ptr(
    fb: &mut FunctionBuilder<'_>,
    addrs: StandaloneRtAddrs,
    bss_fn: Option<cranelift_codegen::ir::FuncRef>,
) -> cranelift_codegen::ir::Value {
    if addrs.pic_mode
        && let Some(fref) = bss_fn
    {
        let call = fb.ins().call(fref, &[]);
        fb.inst_results(call)[0]
    } else {
        fb.ins().iconst(types::I64, addrs.bss_vaddr as i64)
    }
}

/// Complete table of MIR intrinsic callee names supported directly by the pure-Rust
/// zero-toolchain standalone runtime: `(mir_callee_name, rt_symbol_name, param_types, ret_types)`.
pub(crate) const STANDALONE_INTRINSICS: &[(&str, &str, &[types::Type], &[types::Type])] = &[
    // String runtime
    (
        "__tk_rt_str_intern",
        "tk_rt_str_intern",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    ("str_len", "tk_rt_str_len", &[types::I64], &[types::I64]),
    (
        "str_persist",
        "tk_rt_str_persist",
        &[types::I64],
        &[types::I64],
    ),
    ("str_ptr", "tk_rt_buf_ptr", &[types::I64], &[types::I64]),
    (
        "str_eq",
        "tk_rt_str_eq",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    ("str_print", "tk_rt_str_print", &[types::I64], &[types::I64]),
    (
        "eprint_str",
        "tk_rt_eprint_str",
        &[types::I64],
        &[types::I64],
    ),
    (
        "str_concat",
        "tk_rt_str_concat",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "str_from_i64",
        "tk_rt_str_from_i64",
        &[types::I64],
        &[types::I64],
    ),
    (
        "str_from_bool",
        "tk_rt_str_from_bool",
        &[types::I64],
        &[types::I64],
    ),
    (
        "str_byte_at",
        "tk_rt_str_byte_at",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "str_slice",
        "tk_rt_str_slice",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    ("str_free", "tk_rt_str_free", &[types::I64], &[types::I64]),
    // Vec<i64> runtime
    ("vec_new", "tk_rt_vec_new", &[], &[types::I64]),
    (
        "vec_with_capacity",
        "tk_rt_vec_with_capacity",
        &[types::I64],
        &[types::I64],
    ),
    (
        "vec_push",
        "tk_rt_vec_push",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "vec_get",
        "tk_rt_vec_get",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "vec_set",
        "tk_rt_vec_set",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    ("vec_len", "tk_rt_vec_len", &[types::I64], &[types::I64]),
    ("vec_pop", "tk_rt_vec_pop", &[types::I64], &[types::I64]),
    ("vec_sum", "tk_rt_vec_sum", &[types::I64], &[types::I64]),
    ("vec_free", "tk_rt_vec_free", &[types::I64], &[types::I64]),
    // IntArr runtime (shares 24-byte Vec<i64> representation)
    (
        "arr_new",
        "tk_rt_vec_with_capacity",
        &[types::I64],
        &[types::I64],
    ),
    (
        "arr_push",
        "tk_rt_vec_push",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "arr_get",
        "tk_rt_vec_get",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "arr_set",
        "tk_rt_vec_set",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    ("arr_len", "tk_rt_vec_len", &[types::I64], &[types::I64]),
    ("arr_ptr", "tk_rt_buf_ptr", &[types::I64], &[types::I64]),
    ("arr_clear", "tk_rt_vec_clear", &[types::I64], &[types::I64]),
    (
        "arr_resize",
        "tk_rt_vec_resize",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    ("arr_free", "tk_rt_vec_free", &[types::I64], &[types::I64]),
    // ByteBuf runtime
    ("buf_new", "tk_rt_buf_new", &[types::I64], &[types::I64]),
    ("buf_len", "tk_rt_buf_len", &[types::I64], &[types::I64]),
    ("buf_ptr", "tk_rt_buf_ptr", &[types::I64], &[types::I64]),
    (
        "buf_push",
        "tk_rt_buf_push",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "buf_get",
        "tk_rt_buf_get",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "buf_set",
        "tk_rt_buf_set",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    ("buf_clear", "tk_rt_buf_clear", &[types::I64], &[types::I64]),
    (
        "buf_resize",
        "tk_rt_buf_resize",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "buf_push_str",
        "tk_rt_buf_push_str",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "buf_write_stdout",
        "tk_rt_buf_write_stdout",
        &[types::I64],
        &[types::I64],
    ),
    ("buf_free", "tk_rt_buf_free", &[types::I64], &[types::I64]),
    // Map<i64, i64> runtime
    ("map_new", "tk_rt_map_new", &[], &[types::I64]),
    (
        "map_with_capacity",
        "tk_rt_map_with_capacity",
        &[types::I64],
        &[types::I64],
    ),
    (
        "map_set",
        "tk_rt_map_set",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    (
        "map_get",
        "tk_rt_map_get",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    (
        "map_has",
        "tk_rt_map_has",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "map_del",
        "tk_rt_map_del",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    ("map_len", "tk_rt_map_len", &[types::I64], &[types::I64]),
    ("map_free", "tk_rt_map_free", &[types::I64], &[types::I64]),
    // String-builder (`f"..."` interpolation) runtime
    ("sbuf_begin", "tk_rt_sbuf_begin", &[], &[types::I64]),
    (
        "sbuf_push_str",
        "tk_rt_sbuf_push_str",
        &[types::I64],
        &[types::I64],
    ),
    (
        "sbuf_push_i64",
        "tk_rt_sbuf_push_i64",
        &[types::I64],
        &[types::I64],
    ),
    (
        "sbuf_push_bool",
        "tk_rt_sbuf_push_bool",
        &[types::I64],
        &[types::I64],
    ),
    ("sbuf_finish", "tk_rt_sbuf_finish", &[], &[types::I64]),
    (
        "sbuf_write_stdout",
        "tk_rt_sbuf_write_stdout",
        &[],
        &[types::I64],
    ),
    // RAII drop & extra assertions
    (
        "__drop_handle",
        "tk_rt_drop_handle",
        &[types::I64, types::I64],
        &[types::I64],
    ),
    (
        "__assert_ne",
        "tk_rt_assert_ne_i64",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    (
        "__assert_gt",
        "tk_rt_assert_gt_i64",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    (
        "__assert_lt",
        "tk_rt_assert_lt_i64",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
    (
        "__assert_str_eq",
        "tk_rt_assert_str_eq",
        &[types::I64, types::I64, types::I64],
        &[types::I64],
    ),
];

pub(crate) fn is_standalone_intrinsic(callee: &str) -> bool {
    matches!(
        callee,
        "ushr"
            | "rotl32"
            | "rotr32"
            | "ctz64"
            | "clz64"
            | "buf_as_slice"
            | "arr_as_slice"
            | "str_as_bytes"
            | "slice_len_val"
            | "slice_sub"
    ) || STANDALONE_INTRINSICS
        .iter()
        .any(|(mir_name, _, _, _)| *mir_name == callee)
}

fn new_ctx(
    cc: cranelift_codegen::isa::CallConv,
    params: &[types::Type],
    returns: &[types::Type],
) -> Context {
    let mut ctx = Context::new();
    ctx.func.signature = Signature::new(cc);
    for &p in params {
        ctx.func.signature.params.push(AbiParam::new(p));
    }
    for &r in returns {
        ctx.func.signature.returns.push(AbiParam::new(r));
    }
    ctx
}

fn build_noop_ret0(
    isa: &dyn cranelift_codegen::isa::TargetIsa,
    name: &str,
    n_params: usize,
) -> Result<CompiledBlock, CodegenError> {
    let cc = isa.default_call_conv();
    let params = vec![types::I64; n_params];
    let mut ctx = new_ctx(cc, &params, &[types::I64]);
    let mut fb_ctx = FunctionBuilderContext::new();
    let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
    let bb = fb.create_block();
    fb.append_block_params_for_function_params(bb);
    fb.switch_to_block(bb);
    let z = fb.ins().iconst(types::I64, 0);
    fb.ins().return_(&[z]);
    fb.seal_all_blocks();
    fb.finalize();
    compile_clif_helper(isa, name, &mut ctx, &[])
}

/// Emit all heap/container/string/slice Cranelift runtime helpers for standalone binaries.
/// Reachability pruning in `pure_linker` strips every unused helper before emission.
pub(crate) fn build_standalone_heap_helpers(
    isa: &dyn cranelift_codegen::isa::TargetIsa,
    addrs: StandaloneRtAddrs,
) -> Result<Vec<CompiledBlock>, CodegenError> {
    let cc = isa.default_call_conv();
    let mut out = Vec::new();

    // 1. __tk_alloc(size: i64) -> ptr
    // Bump-slab allocator using 16 bytes at `addrs.bss_vaddr` ([0]=cur, [8]=end),
    // refilling 256 KiB slabs via `__tk_sys_mmap`. Always returns 16-byte-aligned zeroed memory.
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let sys_mmap = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_sys_mmap",
            &[types::I64],
            &[types::I64],
        );
        let bss_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_bss_ptr",
                &[],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let check_fit = fb.create_block();
        let fast_bb = fb.create_block();
        let slow_bb = fb.create_block();
        let update_slab = fb.create_block();
        let ret_large = fb.create_block();

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let req = fb.block_params(entry)[0];
        let min_sz = fb.ins().iconst(types::I64, 16);
        let clamped = fb.ins().smax(req, min_sz);
        let plus15 = fb.ins().iadd_imm(clamped, 15);
        let mask = fb.ins().iconst(types::I64, !15i64);
        let aligned = fb.ins().band(plus15, mask);

        let bss = emit_standalone_bss_ptr(&mut fb, addrs, bss_fn);
        let cur = fb.ins().load(types::I64, MemFlags::trusted(), bss, 0);
        let end = fb.ins().load(types::I64, MemFlags::trusted(), bss, 8);
        let zero = fb.ins().iconst(types::I64, 0);
        let has_slab = fb.ins().icmp(IntCC::NotEqual, cur, zero);
        fb.ins().brif(has_slab, check_fit, &[], slow_bb, &[]);

        fb.switch_to_block(check_fit);
        let next = fb.ins().iadd(cur, aligned);
        let fits = fb.ins().icmp(IntCC::UnsignedLessThanOrEqual, next, end);
        fb.ins().brif(fits, fast_bb, &[], slow_bb, &[]);

        fb.switch_to_block(fast_bb);
        fb.ins().store(MemFlags::trusted(), next, bss, 0);
        fb.ins().return_(&[cur]);

        fb.switch_to_block(slow_bb);
        let slab_sz = fb.ins().iconst(types::I64, 262_144);
        let chunk = fb.ins().smax(aligned, slab_sz);
        let call = fb.ins().call(sys_mmap, &[chunk]);
        let base = fb.inst_results(call)[0];
        let big_thresh = fb.ins().iconst(types::I64, 131_072);
        let is_small = fb
            .ins()
            .icmp(IntCC::SignedLessThanOrEqual, aligned, big_thresh);
        fb.ins().brif(is_small, update_slab, &[], ret_large, &[]);

        fb.switch_to_block(update_slab);
        let new_cur = fb.ins().iadd(base, aligned);
        let new_end = fb.ins().iadd(base, chunk);
        fb.ins().store(MemFlags::trusted(), new_cur, bss, 0);
        fb.ins().store(MemFlags::trusted(), new_end, bss, 8);
        fb.ins().return_(&[base]);

        fb.switch_to_block(ret_large);
        fb.ins().return_(&[base]);

        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "__tk_alloc", &mut ctx, &ext)?);
    }

    // 2. __tk_memcpy(dst: i64, src: i64, len: i64)
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let loop_bb = fb.create_block();
        let body_bb = fb.create_block();
        let done_bb = fb.create_block();
        let v_i = Variable::from_u32(0);
        fb.declare_var(v_i, types::I64);

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let dst = fb.block_params(entry)[0];
        let src = fb.block_params(entry)[1];
        let len = fb.block_params(entry)[2];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.def_var(v_i, zero);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(loop_bb);
        let i = fb.use_var(v_i);
        let cond = fb.ins().icmp(IntCC::SignedLessThan, i, len);
        fb.ins().brif(cond, body_bb, &[], done_bb, &[]);

        fb.switch_to_block(body_bb);
        let sp = fb.ins().iadd(src, i);
        let dp = fb.ins().iadd(dst, i);
        let b = fb.ins().load(types::I8, MemFlags::trusted(), sp, 0);
        fb.ins().store(MemFlags::trusted(), b, dp, 0);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(done_bb);
        fb.ins().return_(&[]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "__tk_memcpy", &mut ctx, &[])?);
    }

    // 3. tk_rt_slice_eq_u8(a_ptr, a_len, b_ptr, b_len) -> i64
    {
        let mut ctx = new_ctx(
            cc,
            &[types::I64, types::I64, types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let loop_bb = fb.create_block();
        let body_bb = fb.create_block();
        let next_bb = fb.create_block();
        let ret_zero = fb.create_block();
        let ret_one = fb.create_block();
        let v_i = Variable::from_u32(0);
        fb.declare_var(v_i, types::I64);

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let ap = fb.block_params(entry)[0];
        let al = fb.block_params(entry)[1];
        let bp = fb.block_params(entry)[2];
        let bl = fb.block_params(entry)[3];
        let same_len = fb.ins().icmp(IntCC::Equal, al, bl);
        let zero = fb.ins().iconst(types::I64, 0);
        fb.def_var(v_i, zero);
        fb.ins().brif(same_len, loop_bb, &[], ret_zero, &[]);

        fb.switch_to_block(loop_bb);
        let i = fb.use_var(v_i);
        let more = fb.ins().icmp(IntCC::SignedLessThan, i, al);
        fb.ins().brif(more, body_bb, &[], ret_one, &[]);

        fb.switch_to_block(body_bb);
        let pa = fb.ins().iadd(ap, i);
        let pb = fb.ins().iadd(bp, i);
        let ba = fb.ins().uload8(types::I64, MemFlags::trusted(), pa, 0);
        let bb_v = fb.ins().uload8(types::I64, MemFlags::trusted(), pb, 0);
        let eq = fb.ins().icmp(IntCC::Equal, ba, bb_v);
        fb.ins().brif(eq, next_bb, &[], ret_zero, &[]);

        fb.switch_to_block(next_bb);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(ret_zero);
        let r0 = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[r0]);

        fb.switch_to_block(ret_one);
        let r1 = fb.ins().iconst(types::I64, 1);
        fb.ins().return_(&[r1]);

        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_slice_eq_u8",
            &mut ctx,
            &[],
        )?);
    }

    // 4. String runtime: Str header = 16 bytes [0: ptr, 8: len]
    // tk_rt_str_intern(ptr, len) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.append_block_params_for_function_params(bb);
        fb.switch_to_block(bb);
        let ptr = fb.block_params(bb)[0];
        let len = fb.block_params(bb)[1];
        let c16 = fb.ins().iconst(types::I64, 16);
        let call = fb.ins().call(alloc, &[c16]);
        let hdr = fb.inst_results(call)[0];
        fb.ins().store(MemFlags::trusted(), ptr, hdr, 0);
        fb.ins().store(MemFlags::trusted(), len, hdr, 8);
        fb.ins().return_(&[hdr]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_str_intern",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_str_len(h) -> i64
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok_bb = fb.create_block();
        let null_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().brif(h, ok_bb, &[], null_bb, &[]);
        fb.switch_to_block(ok_bb);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        fb.ins().return_(&[len]);
        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_str_len", &mut ctx, &[])?);
    }

    // tk_rt_str_persist(h) -> h (identity in standalone arena)
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().return_(&[h]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_str_persist",
            &mut ctx,
            &[],
        )?);
    }

    // tk_rt_str_print(h) -> 0  and  tk_rt_eprint_str(h) -> 0
    for (fname, fd) in [("tk_rt_str_print", 1i64), ("tk_rt_eprint_str", 2i64)] {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let write_all = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_write_all",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let ro_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_rodata_ptr",
                &[types::I64],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let non_null = fb.create_block();
        let nl_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let fd_v = fb.ins().iconst(types::I64, fd);
        fb.ins().brif(h, non_null, &[], nl_bb, &[]);
        fb.switch_to_block(non_null);
        let ptr = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        fb.ins().call(write_all, &[fd_v, ptr, len]);
        fb.ins().jump(nl_bb, &[]);
        fb.switch_to_block(nl_bb);
        let nl = emit_standalone_ro_ptr(&mut fb, addrs, addrs.nl_vaddr, ro_fn);
        let one = fb.ins().iconst(types::I64, 1);
        fb.ins().call(write_all, &[fd_v, nl, one]);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, fname, &mut ctx, &ext)?);
    }

    // tk_rt_str_eq(a, b) -> i64
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let slice_eq = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_slice_eq_u8",
            &[types::I64, types::I64, types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let same_bb = fb.create_block();
        let check_null = fb.create_block();
        let cmp_bb = fb.create_block();
        let diff_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let a = fb.block_params(entry)[0];
        let b = fb.block_params(entry)[1];
        let same = fb.ins().icmp(IntCC::Equal, a, b);
        fb.ins().brif(same, same_bb, &[], check_null, &[]);
        fb.switch_to_block(same_bb);
        let r1 = fb.ins().iconst(types::I64, 1);
        fb.ins().return_(&[r1]);
        fb.switch_to_block(check_null);
        let zero = fb.ins().iconst(types::I64, 0);
        let a_ok = fb.ins().icmp(IntCC::NotEqual, a, zero);
        let b_ok = fb.ins().icmp(IntCC::NotEqual, b, zero);
        let both = fb.ins().band(a_ok, b_ok);
        fb.ins().brif(both, cmp_bb, &[], diff_bb, &[]);
        fb.switch_to_block(cmp_bb);
        let ap = fb.ins().load(types::I64, MemFlags::trusted(), a, 0);
        let al = fb.ins().load(types::I64, MemFlags::trusted(), a, 8);
        let bp = fb.ins().load(types::I64, MemFlags::trusted(), b, 0);
        let bl = fb.ins().load(types::I64, MemFlags::trusted(), b, 8);
        let call = fb.ins().call(slice_eq, &[ap, al, bp, bl]);
        let res = fb.inst_results(call)[0];
        fb.ins().return_(&[res]);
        fb.switch_to_block(diff_bb);
        fb.ins().return_(&[zero]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_str_eq", &mut ctx, &ext)?);
    }

    // tk_rt_str_concat(a, b) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let memcpy = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_memcpy",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let intern = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_str_intern",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let load_a = fb.create_block();
        let after_a = fb.create_block();
        let load_b = fb.create_block();
        let after_b = fb.create_block();
        let v_ap = Variable::from_u32(0);
        let v_al = Variable::from_u32(1);
        let v_bp = Variable::from_u32(2);
        let v_bl = Variable::from_u32(3);
        for v in [v_ap, v_al, v_bp, v_bl] {
            fb.declare_var(v, types::I64);
        }
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let a = fb.block_params(entry)[0];
        let b = fb.block_params(entry)[1];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.def_var(v_ap, zero);
        fb.def_var(v_al, zero);
        fb.def_var(v_bp, zero);
        fb.def_var(v_bl, zero);
        fb.ins().brif(a, load_a, &[], after_a, &[]);
        fb.switch_to_block(load_a);
        let ap_v = fb.ins().load(types::I64, MemFlags::trusted(), a, 0);
        let al_v = fb.ins().load(types::I64, MemFlags::trusted(), a, 8);
        fb.def_var(v_ap, ap_v);
        fb.def_var(v_al, al_v);
        fb.ins().jump(after_a, &[]);
        fb.switch_to_block(after_a);
        fb.ins().brif(b, load_b, &[], after_b, &[]);
        fb.switch_to_block(load_b);
        let bp_v = fb.ins().load(types::I64, MemFlags::trusted(), b, 0);
        let bl_v = fb.ins().load(types::I64, MemFlags::trusted(), b, 8);
        fb.def_var(v_bp, bp_v);
        fb.def_var(v_bl, bl_v);
        fb.ins().jump(after_b, &[]);
        fb.switch_to_block(after_b);
        let ap = fb.use_var(v_ap);
        let al = fb.use_var(v_al);
        let bp = fb.use_var(v_bp);
        let bl = fb.use_var(v_bl);
        let total = fb.ins().iadd(al, bl);
        let ac = fb.ins().call(alloc, &[total]);
        let dst = fb.inst_results(ac)[0];
        fb.ins().call(memcpy, &[dst, ap, al]);
        let dst2 = fb.ins().iadd(dst, al);
        fb.ins().call(memcpy, &[dst2, bp, bl]);
        let ic = fb.ins().call(intern, &[dst, total]);
        let h = fb.inst_results(ic)[0];
        fb.ins().return_(&[h]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_str_concat",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_str_from_i64(val) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let memcpy = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_memcpy",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let intern = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_str_intern",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let slot =
            fb.create_sized_stack_slot(StackSlotData::new(StackSlotKind::ExplicitSlot, 32, 0));
        let entry = fb.create_block();
        let neg_bb = fb.create_block();
        let pos_bb = fb.create_block();
        let loop_bb = fb.create_block();
        let after_loop = fb.create_block();
        let write_minus = fb.create_block();
        let emit_bb = fb.create_block();
        let v_u = Variable::from_u32(0);
        let v_pos = Variable::from_u32(1);
        let v_neg = Variable::from_u32(2);
        for v in [v_u, v_pos, v_neg] {
            fb.declare_var(v, types::I64);
        }
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let val = fb.block_params(entry)[0];
        let base = fb.ins().stack_addr(types::I64, slot, 0);
        let p32 = fb.ins().iconst(types::I64, 32);
        fb.def_var(v_pos, p32);
        let zero = fb.ins().iconst(types::I64, 0);
        let is_lt0 = fb.ins().icmp(IntCC::SignedLessThan, val, zero);
        fb.ins().brif(is_lt0, neg_bb, &[], pos_bb, &[]);

        fb.switch_to_block(neg_bb);
        let one = fb.ins().iconst(types::I64, 1);
        fb.def_var(v_neg, one);
        let mag = fb.ins().isub(zero, val);
        fb.def_var(v_u, mag);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(pos_bb);
        fb.def_var(v_neg, zero);
        fb.def_var(v_u, val);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(loop_bb);
        let u = fb.use_var(v_u);
        let p = fb.use_var(v_pos);
        let np = fb.ins().iadd_imm(p, -1);
        let ten = fb.ins().iconst(types::I64, 10);
        let d = fb.ins().urem(u, ten);
        let q = fb.ins().udiv(u, ten);
        let ch64 = fb.ins().iadd_imm(d, 48);
        let ch8 = fb.ins().ireduce(types::I8, ch64);
        let dp = fb.ins().iadd(base, np);
        fb.ins().store(MemFlags::new(), ch8, dp, 0);
        fb.def_var(v_pos, np);
        fb.def_var(v_u, q);
        let more = fb.ins().icmp(IntCC::NotEqual, q, zero);
        fb.ins().brif(more, loop_bb, &[], after_loop, &[]);

        fb.switch_to_block(after_loop);
        let nf = fb.use_var(v_neg);
        fb.ins().brif(nf, write_minus, &[], emit_bb, &[]);

        fb.switch_to_block(write_minus);
        let mp = fb.use_var(v_pos);
        let mp2 = fb.ins().iadd_imm(mp, -1);
        let minus = fb.ins().iconst(types::I8, 45);
        let mdp = fb.ins().iadd(base, mp2);
        fb.ins().store(MemFlags::new(), minus, mdp, 0);
        fb.def_var(v_pos, mp2);
        fb.ins().jump(emit_bb, &[]);

        fb.switch_to_block(emit_bb);
        let fp = fb.use_var(v_pos);
        let src_ptr = fb.ins().iadd(base, fp);
        let len = fb.ins().isub(p32, fp);
        let ac = fb.ins().call(alloc, &[len]);
        let dst = fb.inst_results(ac)[0];
        fb.ins().call(memcpy, &[dst, src_ptr, len]);
        let ic = fb.ins().call(intern, &[dst, len]);
        let h = fb.inst_results(ic)[0];
        fb.ins().return_(&[h]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_str_from_i64",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_str_from_bool(b) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let intern = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_str_intern",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let ro_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_rodata_ptr",
                &[types::I64],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let t_bb = fb.create_block();
        let f_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let b = fb.block_params(entry)[0];
        fb.ins().brif(b, t_bb, &[], f_bb, &[]);
        fb.switch_to_block(t_bb);
        let tp = emit_standalone_ro_ptr(&mut fb, addrs, addrs.true_vaddr, ro_fn);
        let tl = fb.ins().iconst(types::I64, 4);
        let tc = fb.ins().call(intern, &[tp, tl]);
        let tr = fb.inst_results(tc)[0];
        fb.ins().return_(&[tr]);
        fb.switch_to_block(f_bb);
        let fp = emit_standalone_ro_ptr(&mut fb, addrs, addrs.false_vaddr, ro_fn);
        let fl = fb.ins().iconst(types::I64, 5);
        let fc = fb.ins().call(intern, &[fp, fl]);
        let fr = fb.inst_results(fc)[0];
        fb.ins().return_(&[fr]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_str_from_bool",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_str_byte_at(h, idx) -> i64 (-1 if OOB)
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let check_idx = fb.create_block();
        let load_bb = fb.create_block();
        let oob_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let idx = fb.block_params(entry)[1];
        fb.ins().brif(h, check_idx, &[], oob_bb, &[]);
        fb.switch_to_block(check_idx);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let ok = fb.ins().icmp(IntCC::UnsignedLessThan, idx, len);
        fb.ins().brif(ok, load_bb, &[], oob_bb, &[]);
        fb.switch_to_block(load_bb);
        let ptr = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let p = fb.ins().iadd(ptr, idx);
        let b = fb.ins().uload8(types::I64, MemFlags::trusted(), p, 0);
        fb.ins().return_(&[b]);
        fb.switch_to_block(oob_bb);
        let m1 = fb.ins().iconst(types::I64, -1);
        fb.ins().return_(&[m1]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_str_byte_at",
            &mut ctx,
            &[],
        )?);
    }

    // tk_rt_str_slice(h, start, end) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let intern = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_str_intern",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok_bb = fb.create_block();
        let null_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let start = fb.block_params(entry)[1];
        let end = fb.block_params(entry)[2];
        fb.ins().brif(h, ok_bb, &[], null_bb, &[]);
        fb.switch_to_block(ok_bb);
        let ptr = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let z = fb.ins().iconst(types::I64, 0);
        let s0 = fb.ins().smax(start, z);
        let s1 = fb.ins().smin(s0, len);
        let e0 = fb.ins().smax(end, s1);
        let e1 = fb.ins().smin(e0, len);
        let np = fb.ins().iadd(ptr, s1);
        let nl = fb.ins().isub(e1, s1);
        let ic = fb.ins().call(intern, &[np, nl]);
        let ir = fb.inst_results(ic)[0];
        fb.ins().return_(&[ir]);
        fb.switch_to_block(null_bb);
        let z2 = fb.ins().iconst(types::I64, 0);
        let ic2 = fb.ins().call(intern, &[z2, z2]);
        let ir2 = fb.inst_results(ic2)[0];
        fb.ins().return_(&[ir2]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_str_slice", &mut ctx, &ext)?);
    }

    out.push(build_noop_ret0(isa, "tk_rt_str_free", 1)?);

    // 5. Vec<i64> & IntArr runtime: header = 24 bytes [0: data_ptr, 8: len, 16: cap]
    // tk_rt_vec_with_capacity(cap) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.append_block_params_for_function_params(bb);
        fb.switch_to_block(bb);
        let cap_in = fb.block_params(bb)[0];
        let c8 = fb.ins().iconst(types::I64, 8);
        let cap = fb.ins().smax(cap_in, c8);
        let c24 = fb.ins().iconst(types::I64, 24);
        let hc = fb.ins().call(alloc, &[c24]);
        let hdr = fb.inst_results(hc)[0];
        let bytes = fb.ins().ishl_imm(cap, 3);
        let dc = fb.ins().call(alloc, &[bytes]);
        let data = fb.inst_results(dc)[0];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.ins().store(MemFlags::trusted(), data, hdr, 0);
        fb.ins().store(MemFlags::trusted(), zero, hdr, 8);
        fb.ins().store(MemFlags::trusted(), cap, hdr, 16);
        fb.ins().return_(&[hdr]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_vec_with_capacity",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_vec_new() -> handle
    {
        let mut ctx = new_ctx(cc, &[], &[types::I64]);
        let mut ext = Vec::new();
        let with_cap = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_vec_with_capacity",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.switch_to_block(bb);
        let c8 = fb.ins().iconst(types::I64, 8);
        let c = fb.ins().call(with_cap, &[c8]);
        let r = fb.inst_results(c)[0];
        fb.ins().return_(&[r]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_new", &mut ctx, &ext)?);
    }

    // tk_rt_vec_push(h, val) -> new_len
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let memcpy = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_memcpy",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok_bb = fb.create_block();
        let grow_bb = fb.create_block();
        let store_bb = fb.create_block();
        let null_bb = fb.create_block();
        let v_data = Variable::from_u32(0);
        fb.declare_var(v_data, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let val = fb.block_params(entry)[1];
        fb.ins().brif(h, ok_bb, &[], null_bb, &[]);

        fb.switch_to_block(ok_bb);
        let data0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let cap = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        fb.def_var(v_data, data0);
        let need_grow = fb.ins().icmp(IntCC::SignedGreaterThanOrEqual, len, cap);
        fb.ins().brif(need_grow, grow_bb, &[], store_bb, &[]);

        fb.switch_to_block(grow_bb);
        let dbl = fb.ins().ishl_imm(cap, 1);
        let c8 = fb.ins().iconst(types::I64, 8);
        let new_cap = fb.ins().smax(dbl, c8);
        let new_bytes = fb.ins().ishl_imm(new_cap, 3);
        let ac = fb.ins().call(alloc, &[new_bytes]);
        let new_data = fb.inst_results(ac)[0];
        let old_bytes = fb.ins().ishl_imm(len, 3);
        fb.ins().call(memcpy, &[new_data, data0, old_bytes]);
        fb.ins().store(MemFlags::trusted(), new_data, h, 0);
        fb.ins().store(MemFlags::trusted(), new_cap, h, 16);
        fb.def_var(v_data, new_data);
        fb.ins().jump(store_bb, &[]);

        fb.switch_to_block(store_bb);
        let data = fb.use_var(v_data);
        let off = fb.ins().ishl_imm(len, 3);
        let elem_p = fb.ins().iadd(data, off);
        fb.ins().store(MemFlags::trusted(), val, elem_p, 0);
        let len1 = fb.ins().iadd_imm(len, 1);
        fb.ins().store(MemFlags::trusted(), len1, h, 8);
        fb.ins().return_(&[len1]);

        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_push", &mut ctx, &ext)?);
    }

    // tk_rt_vec_get(h, idx) -> i64
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let chk = fb.create_block();
        let load_bb = fb.create_block();
        let oob = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let idx = fb.block_params(entry)[1];
        fb.ins().brif(h, chk, &[], oob, &[]);
        fb.switch_to_block(chk);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let ok = fb.ins().icmp(IntCC::UnsignedLessThan, idx, len);
        fb.ins().brif(ok, load_bb, &[], oob, &[]);
        fb.switch_to_block(load_bb);
        let data = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let off = fb.ins().ishl_imm(idx, 3);
        let p = fb.ins().iadd(data, off);
        let v = fb.ins().load(types::I64, MemFlags::trusted(), p, 0);
        fb.ins().return_(&[v]);
        fb.switch_to_block(oob);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_get", &mut ctx, &[])?);
    }

    // tk_rt_vec_set(h, idx, val) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let chk = fb.create_block();
        let st_bb = fb.create_block();
        let done = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let idx = fb.block_params(entry)[1];
        let val = fb.block_params(entry)[2];
        fb.ins().brif(h, chk, &[], done, &[]);
        fb.switch_to_block(chk);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let ok = fb.ins().icmp(IntCC::UnsignedLessThan, idx, len);
        fb.ins().brif(ok, st_bb, &[], done, &[]);
        fb.switch_to_block(st_bb);
        let data = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let off = fb.ins().ishl_imm(idx, 3);
        let p = fb.ins().iadd(data, off);
        fb.ins().store(MemFlags::trusted(), val, p, 0);
        fb.ins().jump(done, &[]);
        fb.switch_to_block(done);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_set", &mut ctx, &[])?);
    }

    // tk_rt_vec_len(h) -> len
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let null_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().brif(h, ok, &[], null_bb, &[]);
        fb.switch_to_block(ok);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        fb.ins().return_(&[len]);
        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_len", &mut ctx, &[])?);
    }

    // tk_rt_vec_pop(h) -> val (or 0 if empty)
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let chk = fb.create_block();
        let pop_bb = fb.create_block();
        let empty = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().brif(h, chk, &[], empty, &[]);
        fb.switch_to_block(chk);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let z = fb.ins().iconst(types::I64, 0);
        let has = fb.ins().icmp(IntCC::SignedGreaterThan, len, z);
        fb.ins().brif(has, pop_bb, &[], empty, &[]);
        fb.switch_to_block(pop_bb);
        let nl = fb.ins().iadd_imm(len, -1);
        fb.ins().store(MemFlags::trusted(), nl, h, 8);
        let data = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let off = fb.ins().ishl_imm(nl, 3);
        let p = fb.ins().iadd(data, off);
        let v = fb.ins().load(types::I64, MemFlags::trusted(), p, 0);
        fb.ins().return_(&[v]);
        fb.switch_to_block(empty);
        let z2 = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z2]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_pop", &mut ctx, &[])?);
    }

    // tk_rt_vec_sum(h) -> sum
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let start = fb.create_block();
        let loop_bb = fb.create_block();
        let body = fb.create_block();
        let done = fb.create_block();
        let v_i = Variable::from_u32(0);
        let v_acc = Variable::from_u32(1);
        fb.declare_var(v_i, types::I64);
        fb.declare_var(v_acc, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.def_var(v_i, zero);
        fb.def_var(v_acc, zero);
        fb.ins().brif(h, start, &[], done, &[]);
        fb.switch_to_block(start);
        let data = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        fb.ins().jump(loop_bb, &[]);
        fb.switch_to_block(loop_bb);
        let i = fb.use_var(v_i);
        let cond = fb.ins().icmp(IntCC::SignedLessThan, i, len);
        fb.ins().brif(cond, body, &[], done, &[]);
        fb.switch_to_block(body);
        let off = fb.ins().ishl_imm(i, 3);
        let p = fb.ins().iadd(data, off);
        let v = fb.ins().load(types::I64, MemFlags::trusted(), p, 0);
        let acc = fb.use_var(v_acc);
        let acc1 = fb.ins().iadd(acc, v);
        fb.def_var(v_acc, acc1);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(loop_bb, &[]);
        fb.switch_to_block(done);
        let res = fb.use_var(v_acc);
        fb.ins().return_(&[res]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_sum", &mut ctx, &[])?);
    }

    // tk_rt_vec_clear(h) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let done = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().brif(h, ok, &[], done, &[]);
        fb.switch_to_block(ok);
        fb.ins().store(MemFlags::trusted(), z, h, 8);
        fb.ins().jump(done, &[]);
        fb.switch_to_block(done);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_vec_clear", &mut ctx, &[])?);
    }

    // tk_rt_vec_resize(h, new_len) -> new_len
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let memcpy = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_memcpy",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let grow = fb.create_block();
        let zero_loop = fb.create_block();
        let zero_body = fb.create_block();
        let finish = fb.create_block();
        let null_bb = fb.create_block();
        let v_data = Variable::from_u32(0);
        let v_i = Variable::from_u32(1);
        fb.declare_var(v_data, types::I64);
        fb.declare_var(v_i, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let req = fb.block_params(entry)[1];
        let zero = fb.ins().iconst(types::I64, 0);
        let nl = fb.ins().smax(req, zero);
        fb.ins().brif(h, ok, &[], null_bb, &[]);

        fb.switch_to_block(ok);
        let data0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let old_len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let cap = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        fb.def_var(v_data, data0);
        fb.def_var(v_i, old_len);
        let need_grow = fb.ins().icmp(IntCC::SignedGreaterThan, nl, cap);
        fb.ins().brif(need_grow, grow, &[], zero_loop, &[]);

        fb.switch_to_block(grow);
        let dbl = fb.ins().ishl_imm(cap, 1);
        let ncap = fb.ins().smax(dbl, nl);
        let nbytes = fb.ins().ishl_imm(ncap, 3);
        let ac = fb.ins().call(alloc, &[nbytes]);
        let ndata = fb.inst_results(ac)[0];
        let obytes = fb.ins().ishl_imm(old_len, 3);
        fb.ins().call(memcpy, &[ndata, data0, obytes]);
        fb.ins().store(MemFlags::trusted(), ndata, h, 0);
        fb.ins().store(MemFlags::trusted(), ncap, h, 16);
        fb.def_var(v_data, ndata);
        fb.ins().jump(zero_loop, &[]);

        fb.switch_to_block(zero_loop);
        let i = fb.use_var(v_i);
        let more = fb.ins().icmp(IntCC::SignedLessThan, i, nl);
        fb.ins().brif(more, zero_body, &[], finish, &[]);

        fb.switch_to_block(zero_body);
        let d = fb.use_var(v_data);
        let off = fb.ins().ishl_imm(i, 3);
        let p = fb.ins().iadd(d, off);
        fb.ins().store(MemFlags::trusted(), zero, p, 0);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(zero_loop, &[]);

        fb.switch_to_block(finish);
        fb.ins().store(MemFlags::trusted(), nl, h, 8);
        fb.ins().return_(&[nl]);

        fb.switch_to_block(null_bb);
        fb.ins().return_(&[zero]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_vec_resize",
            &mut ctx,
            &ext,
        )?);
    }

    out.push(build_noop_ret0(isa, "tk_rt_vec_free", 1)?);

    // 6. ByteBuf runtime: header = 24 bytes [0: data_ptr, 8: len, 16: cap] (1-byte elements)
    // tk_rt_buf_new(cap) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.append_block_params_for_function_params(bb);
        fb.switch_to_block(bb);
        let cap_in = fb.block_params(bb)[0];
        let c16 = fb.ins().iconst(types::I64, 16);
        let cap = fb.ins().smax(cap_in, c16);
        let c24 = fb.ins().iconst(types::I64, 24);
        let hc = fb.ins().call(alloc, &[c24]);
        let hdr = fb.inst_results(hc)[0];
        let dc = fb.ins().call(alloc, &[cap]);
        let data = fb.inst_results(dc)[0];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.ins().store(MemFlags::trusted(), data, hdr, 0);
        fb.ins().store(MemFlags::trusted(), zero, hdr, 8);
        fb.ins().store(MemFlags::trusted(), cap, hdr, 16);
        fb.ins().return_(&[hdr]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_buf_new", &mut ctx, &ext)?);
    }

    // tk_rt_buf_len(h) and tk_rt_buf_ptr(h)
    for (fname, field_off) in [("tk_rt_buf_len", 8i32), ("tk_rt_buf_ptr", 0i32)] {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let null_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().brif(h, ok, &[], null_bb, &[]);
        fb.switch_to_block(ok);
        let v = fb.ins().load(types::I64, MemFlags::trusted(), h, field_off);
        fb.ins().return_(&[v]);
        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, fname, &mut ctx, &[])?);
    }

    // tk_rt_buf_push(h, byte) -> new_len
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let memcpy = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_memcpy",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let grow = fb.create_block();
        let st = fb.create_block();
        let null_bb = fb.create_block();
        let v_data = Variable::from_u32(0);
        fb.declare_var(v_data, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let val = fb.block_params(entry)[1];
        fb.ins().brif(h, ok, &[], null_bb, &[]);
        fb.switch_to_block(ok);
        let data0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let cap = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        fb.def_var(v_data, data0);
        let need_grow = fb.ins().icmp(IntCC::SignedGreaterThanOrEqual, len, cap);
        fb.ins().brif(need_grow, grow, &[], st, &[]);
        fb.switch_to_block(grow);
        let dbl = fb.ins().ishl_imm(cap, 1);
        let c16 = fb.ins().iconst(types::I64, 16);
        let ncap = fb.ins().smax(dbl, c16);
        let ac = fb.ins().call(alloc, &[ncap]);
        let ndata = fb.inst_results(ac)[0];
        fb.ins().call(memcpy, &[ndata, data0, len]);
        fb.ins().store(MemFlags::trusted(), ndata, h, 0);
        fb.ins().store(MemFlags::trusted(), ncap, h, 16);
        fb.def_var(v_data, ndata);
        fb.ins().jump(st, &[]);
        fb.switch_to_block(st);
        let data = fb.use_var(v_data);
        let p = fb.ins().iadd(data, len);
        let b8 = fb.ins().ireduce(types::I8, val);
        fb.ins().store(MemFlags::trusted(), b8, p, 0);
        let len1 = fb.ins().iadd_imm(len, 1);
        fb.ins().store(MemFlags::trusted(), len1, h, 8);
        fb.ins().return_(&[len1]);
        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_buf_push", &mut ctx, &ext)?);
    }

    // tk_rt_buf_get(h, idx) -> byte
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let chk = fb.create_block();
        let ld = fb.create_block();
        let oob = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let idx = fb.block_params(entry)[1];
        fb.ins().brif(h, chk, &[], oob, &[]);
        fb.switch_to_block(chk);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let ok = fb.ins().icmp(IntCC::UnsignedLessThan, idx, len);
        fb.ins().brif(ok, ld, &[], oob, &[]);
        fb.switch_to_block(ld);
        let data = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let p = fb.ins().iadd(data, idx);
        let b = fb.ins().uload8(types::I64, MemFlags::trusted(), p, 0);
        fb.ins().return_(&[b]);
        fb.switch_to_block(oob);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_buf_get", &mut ctx, &[])?);
    }

    // tk_rt_buf_set(h, idx, byte) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let chk = fb.create_block();
        let st = fb.create_block();
        let done = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let idx = fb.block_params(entry)[1];
        let val = fb.block_params(entry)[2];
        fb.ins().brif(h, chk, &[], done, &[]);
        fb.switch_to_block(chk);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let ok = fb.ins().icmp(IntCC::UnsignedLessThan, idx, len);
        fb.ins().brif(ok, st, &[], done, &[]);
        fb.switch_to_block(st);
        let data = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let p = fb.ins().iadd(data, idx);
        let b8 = fb.ins().ireduce(types::I8, val);
        fb.ins().store(MemFlags::trusted(), b8, p, 0);
        fb.ins().jump(done, &[]);
        fb.switch_to_block(done);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_buf_set", &mut ctx, &[])?);
    }

    // tk_rt_buf_clear(h) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let done = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().brif(h, ok, &[], done, &[]);
        fb.switch_to_block(ok);
        fb.ins().store(MemFlags::trusted(), z, h, 8);
        fb.ins().jump(done, &[]);
        fb.switch_to_block(done);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_buf_clear", &mut ctx, &[])?);
    }

    // tk_rt_buf_resize(h, new_len) -> new_len
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let memcpy = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_memcpy",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let grow = fb.create_block();
        let zero_loop = fb.create_block();
        let zero_body = fb.create_block();
        let finish = fb.create_block();
        let null_bb = fb.create_block();
        let v_data = Variable::from_u32(0);
        let v_i = Variable::from_u32(1);
        fb.declare_var(v_data, types::I64);
        fb.declare_var(v_i, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let req = fb.block_params(entry)[1];
        let zero = fb.ins().iconst(types::I64, 0);
        let nl = fb.ins().smax(req, zero);
        fb.ins().brif(h, ok, &[], null_bb, &[]);
        fb.switch_to_block(ok);
        let data0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let old_len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let cap = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        fb.def_var(v_data, data0);
        fb.def_var(v_i, old_len);
        let need_grow = fb.ins().icmp(IntCC::SignedGreaterThan, nl, cap);
        fb.ins().brif(need_grow, grow, &[], zero_loop, &[]);
        fb.switch_to_block(grow);
        let dbl = fb.ins().ishl_imm(cap, 1);
        let ncap = fb.ins().smax(dbl, nl);
        let ac = fb.ins().call(alloc, &[ncap]);
        let ndata = fb.inst_results(ac)[0];
        fb.ins().call(memcpy, &[ndata, data0, old_len]);
        fb.ins().store(MemFlags::trusted(), ndata, h, 0);
        fb.ins().store(MemFlags::trusted(), ncap, h, 16);
        fb.def_var(v_data, ndata);
        fb.ins().jump(zero_loop, &[]);
        fb.switch_to_block(zero_loop);
        let i = fb.use_var(v_i);
        let more = fb.ins().icmp(IntCC::SignedLessThan, i, nl);
        fb.ins().brif(more, zero_body, &[], finish, &[]);
        fb.switch_to_block(zero_body);
        let d = fb.use_var(v_data);
        let p = fb.ins().iadd(d, i);
        let z8 = fb.ins().iconst(types::I8, 0);
        fb.ins().store(MemFlags::trusted(), z8, p, 0);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(zero_loop, &[]);
        fb.switch_to_block(finish);
        fb.ins().store(MemFlags::trusted(), nl, h, 8);
        fb.ins().return_(&[nl]);
        fb.switch_to_block(null_bb);
        fb.ins().return_(&[zero]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_buf_resize",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_buf_push_str(buf_h, str_h) -> new_len
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let buf_push = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_buf_push",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let setup = fb.create_block();
        let loop_bb = fb.create_block();
        let body = fb.create_block();
        let done = fb.create_block();
        let v_i = Variable::from_u32(0);
        fb.declare_var(v_i, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let bh = fb.block_params(entry)[0];
        let sh = fb.block_params(entry)[1];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.def_var(v_i, zero);
        let b_ok = fb.ins().icmp(IntCC::NotEqual, bh, zero);
        let s_ok = fb.ins().icmp(IntCC::NotEqual, sh, zero);
        let both = fb.ins().band(b_ok, s_ok);
        fb.ins().brif(both, setup, &[], done, &[]);
        fb.switch_to_block(setup);
        let sp = fb.ins().load(types::I64, MemFlags::trusted(), sh, 0);
        let sl = fb.ins().load(types::I64, MemFlags::trusted(), sh, 8);
        fb.ins().jump(loop_bb, &[]);
        fb.switch_to_block(loop_bb);
        let i = fb.use_var(v_i);
        let more = fb.ins().icmp(IntCC::SignedLessThan, i, sl);
        fb.ins().brif(more, body, &[], done, &[]);
        fb.switch_to_block(body);
        let p = fb.ins().iadd(sp, i);
        let b = fb.ins().uload8(types::I64, MemFlags::trusted(), p, 0);
        fb.ins().call(buf_push, &[bh, b]);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(loop_bb, &[]);
        fb.switch_to_block(done);
        let ret = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[ret]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_buf_push_str",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_buf_write_stdout(h) -> bytes_written
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let write_all = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_write_all",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let null_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().brif(h, ok, &[], null_bb, &[]);
        fb.switch_to_block(ok);
        let ptr = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let fd1 = fb.ins().iconst(types::I64, 1);
        fb.ins().call(write_all, &[fd1, ptr, len]);
        fb.ins().return_(&[len]);
        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_buf_write_stdout",
            &mut ctx,
            &ext,
        )?);
    }

    out.push(build_noop_ret0(isa, "tk_rt_buf_free", 1)?);

    // 7. Map<i64, i64> runtime: open-addressing linear-probing table
    // Header = 32 bytes [0: entries, 8: len, 16: cap, 24: used]
    // Slot   = 24 bytes [0: state (0=empty, 1=occupied, 2=tombstone), 8: key, 16: val]
    // Helper: __tk_map_insert_raw(entries, cap, key, val) -> 0 (updated), 1 (reused tomb), 2 (new empty)
    {
        let mut ctx = new_ctx(
            cc,
            &[types::I64, types::I64, types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let probe = fb.create_block();
        let empty_bb = fb.create_block();
        let use_tomb = fb.create_block();
        let use_empty = fb.create_block();
        let not_empty = fb.create_block();
        let check_key = fb.create_block();
        let update_bb = fb.create_block();
        let tomb_bb = fb.create_block();
        let record_tomb = fb.create_block();
        let next_bb = fb.create_block();

        let v_idx = Variable::from_u32(0);
        let v_tomb = Variable::from_u32(1);
        fb.declare_var(v_idx, types::I64);
        fb.declare_var(v_tomb, types::I64);

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let entries = fb.block_params(entry)[0];
        let cap = fb.block_params(entry)[1];
        let key = fb.block_params(entry)[2];
        let val = fb.block_params(entry)[3];
        let mask = fb.ins().iadd_imm(cap, -1);
        let knuth = fb.ins().iconst(types::I64, 0x9E37_79B9_7F4A_7C15u64 as i64);
        let prod = fb.ins().imul(key, knuth);
        let h = fb.ins().ushr_imm(prod, 32);
        let idx0 = fb.ins().band(h, mask);
        let m1 = fb.ins().iconst(types::I64, -1);
        fb.def_var(v_idx, idx0);
        fb.def_var(v_tomb, m1);
        fb.ins().jump(probe, &[]);

        fb.switch_to_block(probe);
        let idx = fb.use_var(v_idx);
        let c24 = fb.ins().iconst(types::I64, 24);
        let off = fb.ins().imul(idx, c24);
        let slot = fb.ins().iadd(entries, off);
        let st = fb.ins().load(types::I64, MemFlags::trusted(), slot, 0);
        let is_empty = fb.ins().icmp_imm(IntCC::Equal, st, 0);
        fb.ins().brif(is_empty, empty_bb, &[], not_empty, &[]);

        fb.switch_to_block(empty_bb);
        let ft = fb.use_var(v_tomb);
        let has_tomb = fb.ins().icmp_imm(IntCC::SignedGreaterThanOrEqual, ft, 0);
        fb.ins().brif(has_tomb, use_tomb, &[], use_empty, &[]);

        fb.switch_to_block(use_tomb);
        let toff = fb.ins().imul(ft, c24);
        let tslot = fb.ins().iadd(entries, toff);
        let one = fb.ins().iconst(types::I64, 1);
        fb.ins().store(MemFlags::trusted(), one, tslot, 0);
        fb.ins().store(MemFlags::trusted(), key, tslot, 8);
        fb.ins().store(MemFlags::trusted(), val, tslot, 16);
        fb.ins().return_(&[one]);

        fb.switch_to_block(use_empty);
        let one2 = fb.ins().iconst(types::I64, 1);
        fb.ins().store(MemFlags::trusted(), one2, slot, 0);
        fb.ins().store(MemFlags::trusted(), key, slot, 8);
        fb.ins().store(MemFlags::trusted(), val, slot, 16);
        let two = fb.ins().iconst(types::I64, 2);
        fb.ins().return_(&[two]);

        fb.switch_to_block(not_empty);
        let is_occ = fb.ins().icmp_imm(IntCC::Equal, st, 1);
        fb.ins().brif(is_occ, check_key, &[], tomb_bb, &[]);

        fb.switch_to_block(check_key);
        let sk = fb.ins().load(types::I64, MemFlags::trusted(), slot, 8);
        let keq = fb.ins().icmp(IntCC::Equal, sk, key);
        fb.ins().brif(keq, update_bb, &[], next_bb, &[]);

        fb.switch_to_block(update_bb);
        fb.ins().store(MemFlags::trusted(), val, slot, 16);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);

        fb.switch_to_block(tomb_bb);
        let ft2 = fb.use_var(v_tomb);
        let no_tomb = fb.ins().icmp_imm(IntCC::SignedLessThan, ft2, 0);
        fb.ins().brif(no_tomb, record_tomb, &[], next_bb, &[]);

        fb.switch_to_block(record_tomb);
        fb.def_var(v_tomb, idx);
        fb.ins().jump(next_bb, &[]);

        fb.switch_to_block(next_bb);
        let nidx = fb.ins().iadd_imm(idx, 1);
        let wrapped = fb.ins().band(nidx, mask);
        fb.def_var(v_idx, wrapped);
        fb.ins().jump(probe, &[]);

        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "__tk_map_insert_raw",
            &mut ctx,
            &[],
        )?);
    }

    // tk_rt_map_with_capacity(cap_req) -> handle
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let pow_loop = fb.create_block();
        let pow_step = fb.create_block();
        let alloc_bb = fb.create_block();
        let v_cap = Variable::from_u32(0);
        fb.declare_var(v_cap, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let req = fb.block_params(entry)[0];
        let want = fb.ins().ishl_imm(req, 1); // 50% load factor
        let c16 = fb.ins().iconst(types::I64, 16);
        fb.def_var(v_cap, c16);
        fb.ins().jump(pow_loop, &[]);
        fb.switch_to_block(pow_loop);
        let c = fb.use_var(v_cap);
        let small = fb.ins().icmp(IntCC::SignedLessThan, c, want);
        fb.ins().brif(small, pow_step, &[], alloc_bb, &[]);
        fb.switch_to_block(pow_step);
        let c2 = fb.ins().ishl_imm(c, 1);
        fb.def_var(v_cap, c2);
        fb.ins().jump(pow_loop, &[]);
        fb.switch_to_block(alloc_bb);
        let cap = fb.use_var(v_cap);
        let c32 = fb.ins().iconst(types::I64, 32);
        let hc = fb.ins().call(alloc, &[c32]);
        let hdr = fb.inst_results(hc)[0];
        let c24 = fb.ins().iconst(types::I64, 24);
        let bytes = fb.ins().imul(cap, c24);
        let ec = fb.ins().call(alloc, &[bytes]);
        let entries = fb.inst_results(ec)[0];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.ins().store(MemFlags::trusted(), entries, hdr, 0);
        fb.ins().store(MemFlags::trusted(), zero, hdr, 8);
        fb.ins().store(MemFlags::trusted(), cap, hdr, 16);
        fb.ins().store(MemFlags::trusted(), zero, hdr, 24);
        fb.ins().return_(&[hdr]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_map_with_capacity",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_map_new() -> handle
    {
        let mut ctx = new_ctx(cc, &[], &[types::I64]);
        let mut ext = Vec::new();
        let with_cap = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_map_with_capacity",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.switch_to_block(bb);
        let c8 = fb.ins().iconst(types::I64, 8);
        let c = fb.ins().call(with_cap, &[c8]);
        let r = fb.inst_results(c)[0];
        fb.ins().return_(&[r]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_map_new", &mut ctx, &ext)?);
    }

    // tk_rt_map_set(h, k, v) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let alloc = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_alloc",
            &[types::I64],
            &[types::I64],
        );
        let ins_raw = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_map_insert_raw",
            &[types::I64, types::I64, types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let rehash = fb.create_block();
        let rh_loop = fb.create_block();
        let rh_body = fb.create_block();
        let rh_copy = fb.create_block();
        let rh_next = fb.create_block();
        let rh_done = fb.create_block();
        let do_ins = fb.create_block();
        let inc_len = fb.create_block();
        let inc_used = fb.create_block();
        let done = fb.create_block();

        let v_entries = Variable::from_u32(0);
        let v_cap = Variable::from_u32(1);
        let v_used = Variable::from_u32(2);
        let v_i = Variable::from_u32(3);
        for v in [v_entries, v_cap, v_used, v_i] {
            fb.declare_var(v, types::I64);
        }

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let k = fb.block_params(entry)[1];
        let v = fb.block_params(entry)[2];
        let zero = fb.ins().iconst(types::I64, 0);
        fb.ins().brif(h, ok, &[], done, &[]);

        fb.switch_to_block(ok);
        let entries0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let len0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        let cap0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        let used0 = fb.ins().load(types::I64, MemFlags::trusted(), h, 24);
        fb.def_var(v_entries, entries0);
        fb.def_var(v_cap, cap0);
        fb.def_var(v_used, used0);
        let u1 = fb.ins().iadd_imm(used0, 1);
        let u2 = fb.ins().ishl_imm(u1, 1);
        let need_rh = fb.ins().icmp(IntCC::SignedGreaterThanOrEqual, u2, cap0);
        fb.ins().brif(need_rh, rehash, &[], do_ins, &[]);

        fb.switch_to_block(rehash);
        let ncap = fb.ins().ishl_imm(cap0, 1);
        let c24 = fb.ins().iconst(types::I64, 24);
        let nbytes = fb.ins().imul(ncap, c24);
        let ac = fb.ins().call(alloc, &[nbytes]);
        let nentries = fb.inst_results(ac)[0];
        fb.def_var(v_i, zero);
        fb.ins().jump(rh_loop, &[]);

        fb.switch_to_block(rh_loop);
        let i = fb.use_var(v_i);
        let more = fb.ins().icmp(IntCC::SignedLessThan, i, cap0);
        fb.ins().brif(more, rh_body, &[], rh_done, &[]);

        fb.switch_to_block(rh_body);
        let off = fb.ins().imul(i, c24);
        let oslot = fb.ins().iadd(entries0, off);
        let ost = fb.ins().load(types::I64, MemFlags::trusted(), oslot, 0);
        let is_occ = fb.ins().icmp_imm(IntCC::Equal, ost, 1);
        fb.ins().brif(is_occ, rh_copy, &[], rh_next, &[]);

        fb.switch_to_block(rh_copy);
        let ok_v = fb.ins().load(types::I64, MemFlags::trusted(), oslot, 8);
        let ov_v = fb.ins().load(types::I64, MemFlags::trusted(), oslot, 16);
        fb.ins().call(ins_raw, &[nentries, ncap, ok_v, ov_v]);
        fb.ins().jump(rh_next, &[]);

        fb.switch_to_block(rh_next);
        let i1 = fb.ins().iadd_imm(i, 1);
        fb.def_var(v_i, i1);
        fb.ins().jump(rh_loop, &[]);

        fb.switch_to_block(rh_done);
        fb.ins().store(MemFlags::trusted(), nentries, h, 0);
        fb.ins().store(MemFlags::trusted(), ncap, h, 16);
        fb.ins().store(MemFlags::trusted(), len0, h, 24);
        fb.def_var(v_entries, nentries);
        fb.def_var(v_cap, ncap);
        fb.def_var(v_used, len0);
        fb.ins().jump(do_ins, &[]);

        fb.switch_to_block(do_ins);
        let entries = fb.use_var(v_entries);
        let cap = fb.use_var(v_cap);
        let used = fb.use_var(v_used);
        let rc = fb.ins().call(ins_raw, &[entries, cap, k, v]);
        let kind = fb.inst_results(rc)[0];
        let is_new = fb.ins().icmp_imm(IntCC::SignedGreaterThanOrEqual, kind, 1);
        fb.ins().brif(is_new, inc_len, &[], done, &[]);

        fb.switch_to_block(inc_len);
        let len1 = fb.ins().iadd_imm(len0, 1);
        fb.ins().store(MemFlags::trusted(), len1, h, 8);
        let is_empty_slot = fb.ins().icmp_imm(IntCC::Equal, kind, 2);
        fb.ins().brif(is_empty_slot, inc_used, &[], done, &[]);

        fb.switch_to_block(inc_used);
        let used1 = fb.ins().iadd_imm(used, 1);
        fb.ins().store(MemFlags::trusted(), used1, h, 24);
        fb.ins().jump(done, &[]);

        fb.switch_to_block(done);
        fb.ins().return_(&[zero]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_map_set", &mut ctx, &ext)?);
    }

    // tk_rt_map_get(h, k, default_val) -> val
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let start = fb.create_block();
        let probe = fb.create_block();
        let check_occ = fb.create_block();
        let check_k = fb.create_block();
        let found = fb.create_block();
        let next = fb.create_block();
        let ret_def = fb.create_block();
        let v_idx = Variable::from_u32(0);
        fb.declare_var(v_idx, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let k = fb.block_params(entry)[1];
        let def = fb.block_params(entry)[2];
        fb.ins().brif(h, start, &[], ret_def, &[]);
        fb.switch_to_block(start);
        let entries = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let cap = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        let mask = fb.ins().iadd_imm(cap, -1);
        let knuth = fb.ins().iconst(types::I64, 0x9E37_79B9_7F4A_7C15u64 as i64);
        let prod = fb.ins().imul(k, knuth);
        let hv = fb.ins().ushr_imm(prod, 32);
        let idx0 = fb.ins().band(hv, mask);
        fb.def_var(v_idx, idx0);
        fb.ins().jump(probe, &[]);
        fb.switch_to_block(probe);
        let idx = fb.use_var(v_idx);
        let c24 = fb.ins().iconst(types::I64, 24);
        let off = fb.ins().imul(idx, c24);
        let slot = fb.ins().iadd(entries, off);
        let st = fb.ins().load(types::I64, MemFlags::trusted(), slot, 0);
        let is_empty = fb.ins().icmp_imm(IntCC::Equal, st, 0);
        fb.ins().brif(is_empty, ret_def, &[], check_occ, &[]);
        fb.switch_to_block(check_occ);
        let is_occ = fb.ins().icmp_imm(IntCC::Equal, st, 1);
        fb.ins().brif(is_occ, check_k, &[], next, &[]);
        fb.switch_to_block(check_k);
        let sk = fb.ins().load(types::I64, MemFlags::trusted(), slot, 8);
        let keq = fb.ins().icmp(IntCC::Equal, sk, k);
        fb.ins().brif(keq, found, &[], next, &[]);
        fb.switch_to_block(found);
        let v = fb.ins().load(types::I64, MemFlags::trusted(), slot, 16);
        fb.ins().return_(&[v]);
        fb.switch_to_block(next);
        let nidx = fb.ins().iadd_imm(idx, 1);
        let wrapped = fb.ins().band(nidx, mask);
        fb.def_var(v_idx, wrapped);
        fb.ins().jump(probe, &[]);
        fb.switch_to_block(ret_def);
        fb.ins().return_(&[def]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_map_get", &mut ctx, &[])?);
    }

    // tk_rt_map_has(h, k) -> 0/1  and  tk_rt_map_del(h, k) -> 0/1
    for (fname, is_del) in [("tk_rt_map_has", false), ("tk_rt_map_del", true)] {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let start = fb.create_block();
        let probe = fb.create_block();
        let check_occ = fb.create_block();
        let check_k = fb.create_block();
        let found = fb.create_block();
        let next = fb.create_block();
        let not_found = fb.create_block();
        let v_idx = Variable::from_u32(0);
        fb.declare_var(v_idx, types::I64);
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        let k = fb.block_params(entry)[1];
        fb.ins().brif(h, start, &[], not_found, &[]);
        fb.switch_to_block(start);
        let entries = fb.ins().load(types::I64, MemFlags::trusted(), h, 0);
        let cap = fb.ins().load(types::I64, MemFlags::trusted(), h, 16);
        let mask = fb.ins().iadd_imm(cap, -1);
        let knuth = fb.ins().iconst(types::I64, 0x9E37_79B9_7F4A_7C15u64 as i64);
        let prod = fb.ins().imul(k, knuth);
        let hv = fb.ins().ushr_imm(prod, 32);
        let idx0 = fb.ins().band(hv, mask);
        fb.def_var(v_idx, idx0);
        fb.ins().jump(probe, &[]);
        fb.switch_to_block(probe);
        let idx = fb.use_var(v_idx);
        let c24 = fb.ins().iconst(types::I64, 24);
        let off = fb.ins().imul(idx, c24);
        let slot = fb.ins().iadd(entries, off);
        let st = fb.ins().load(types::I64, MemFlags::trusted(), slot, 0);
        let is_empty = fb.ins().icmp_imm(IntCC::Equal, st, 0);
        fb.ins().brif(is_empty, not_found, &[], check_occ, &[]);
        fb.switch_to_block(check_occ);
        let is_occ = fb.ins().icmp_imm(IntCC::Equal, st, 1);
        fb.ins().brif(is_occ, check_k, &[], next, &[]);
        fb.switch_to_block(check_k);
        let sk = fb.ins().load(types::I64, MemFlags::trusted(), slot, 8);
        let keq = fb.ins().icmp(IntCC::Equal, sk, k);
        fb.ins().brif(keq, found, &[], next, &[]);
        fb.switch_to_block(found);
        if is_del {
            let tomb = fb.ins().iconst(types::I64, 2);
            fb.ins().store(MemFlags::trusted(), tomb, slot, 0);
            let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
            let len1 = fb.ins().iadd_imm(len, -1);
            fb.ins().store(MemFlags::trusted(), len1, h, 8);
        }
        let one = fb.ins().iconst(types::I64, 1);
        fb.ins().return_(&[one]);
        fb.switch_to_block(next);
        let nidx = fb.ins().iadd_imm(idx, 1);
        let wrapped = fb.ins().band(nidx, mask);
        fb.def_var(v_idx, wrapped);
        fb.ins().jump(probe, &[]);
        fb.switch_to_block(not_found);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, fname, &mut ctx, &[])?);
    }

    // tk_rt_map_len(h) -> len
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let null_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let h = fb.block_params(entry)[0];
        fb.ins().brif(h, ok, &[], null_bb, &[]);
        fb.switch_to_block(ok);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), h, 8);
        fb.ins().return_(&[len]);
        fb.switch_to_block(null_bb);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, "tk_rt_map_len", &mut ctx, &[])?);
    }

    out.push(build_noop_ret0(isa, "tk_rt_map_free", 1)?);
    out.push(build_noop_ret0(isa, "tk_rt_drop_handle", 2)?);

    // 7b. String-builder stack (`sbuf_*` for `f"..."` interpolation) using `.bss` slots:
    //     [bss + 16] = depth, [bss + 24 + d*8] = ByteBuf handle
    // tk_rt_sbuf_begin() -> 0
    {
        let mut ctx = new_ctx(cc, &[], &[types::I64]);
        let mut ext = Vec::new();
        let buf_new = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_buf_new",
            &[types::I64],
            &[types::I64],
        );
        let bss_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_bss_ptr",
                &[],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.switch_to_block(bb);
        let c64 = fb.ins().iconst(types::I64, 64);
        let bc = fb.ins().call(buf_new, &[c64]);
        let bh = fb.inst_results(bc)[0];
        let bss = emit_standalone_bss_ptr(&mut fb, addrs, bss_fn);
        let d = fb.ins().load(types::I64, MemFlags::trusted(), bss, 16);
        let off = fb.ins().ishl_imm(d, 3);
        let slot = fb.ins().iadd(bss, off);
        fb.ins().store(MemFlags::trusted(), bh, slot, 24);
        let d1 = fb.ins().iadd_imm(d, 1);
        fb.ins().store(MemFlags::trusted(), d1, bss, 16);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_sbuf_begin",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_sbuf_push_str(sh) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let buf_push_str = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_buf_push_str",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let bss_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_bss_ptr",
                &[],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let done = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let sh = fb.block_params(entry)[0];
        let bss = emit_standalone_bss_ptr(&mut fb, addrs, bss_fn);
        let d = fb.ins().load(types::I64, MemFlags::trusted(), bss, 16);
        let has = fb.ins().icmp_imm(IntCC::SignedGreaterThan, d, 0);
        fb.ins().brif(has, ok, &[], done, &[]);
        fb.switch_to_block(ok);
        let dm1 = fb.ins().iadd_imm(d, -1);
        let off = fb.ins().ishl_imm(dm1, 3);
        let slot = fb.ins().iadd(bss, off);
        let bh = fb.ins().load(types::I64, MemFlags::trusted(), slot, 24);
        fb.ins().call(buf_push_str, &[bh, sh]);
        fb.ins().jump(done, &[]);
        fb.switch_to_block(done);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_sbuf_push_str",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_sbuf_push_i64(n) -> 0  and  tk_rt_sbuf_push_bool(b) -> 0
    for (fname, conv_sym) in [
        ("tk_rt_sbuf_push_i64", "tk_rt_str_from_i64"),
        ("tk_rt_sbuf_push_bool", "tk_rt_str_from_bool"),
    ] {
        let mut ctx = new_ctx(cc, &[types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let conv = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            conv_sym,
            &[types::I64],
            &[types::I64],
        );
        let push_str = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_sbuf_push_str",
            &[types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.append_block_params_for_function_params(bb);
        fb.switch_to_block(bb);
        let v = fb.block_params(bb)[0];
        let c1 = fb.ins().call(conv, &[v]);
        let sh = fb.inst_results(c1)[0];
        fb.ins().call(push_str, &[sh]);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, fname, &mut ctx, &ext)?);
    }

    // tk_rt_sbuf_finish() -> str_handle
    {
        let mut ctx = new_ctx(cc, &[], &[types::I64]);
        let mut ext = Vec::new();
        let intern = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_str_intern",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let bss_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_bss_ptr",
                &[],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let empty = fb.create_block();
        fb.switch_to_block(entry);
        let bss = emit_standalone_bss_ptr(&mut fb, addrs, bss_fn);
        let d = fb.ins().load(types::I64, MemFlags::trusted(), bss, 16);
        let has = fb.ins().icmp_imm(IntCC::SignedGreaterThan, d, 0);
        fb.ins().brif(has, ok, &[], empty, &[]);
        fb.switch_to_block(ok);
        let dm1 = fb.ins().iadd_imm(d, -1);
        fb.ins().store(MemFlags::trusted(), dm1, bss, 16);
        let off = fb.ins().ishl_imm(dm1, 3);
        let slot = fb.ins().iadd(bss, off);
        let bh = fb.ins().load(types::I64, MemFlags::trusted(), slot, 24);
        let ptr = fb.ins().load(types::I64, MemFlags::trusted(), bh, 0);
        let len = fb.ins().load(types::I64, MemFlags::trusted(), bh, 8);
        let ic = fb.ins().call(intern, &[ptr, len]);
        let sh = fb.inst_results(ic)[0];
        fb.ins().return_(&[sh]);
        fb.switch_to_block(empty);
        let z = fb.ins().iconst(types::I64, 0);
        let ic2 = fb.ins().call(intern, &[z, z]);
        let sh2 = fb.inst_results(ic2)[0];
        fb.ins().return_(&[sh2]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_sbuf_finish",
            &mut ctx,
            &ext,
        )?);
    }

    // tk_rt_sbuf_write_stdout() -> bytes_written
    {
        let mut ctx = new_ctx(cc, &[], &[types::I64]);
        let mut ext = Vec::new();
        let buf_write = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_buf_write_stdout",
            &[types::I64],
            &[types::I64],
        );
        let bss_fn = addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext,
                cc,
                "__tk_bss_ptr",
                &[],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let empty = fb.create_block();
        fb.switch_to_block(entry);
        let bss = emit_standalone_bss_ptr(&mut fb, addrs, bss_fn);
        let d = fb.ins().load(types::I64, MemFlags::trusted(), bss, 16);
        let has = fb.ins().icmp_imm(IntCC::SignedGreaterThan, d, 0);
        fb.ins().brif(has, ok, &[], empty, &[]);
        fb.switch_to_block(ok);
        let dm1 = fb.ins().iadd_imm(d, -1);
        fb.ins().store(MemFlags::trusted(), dm1, bss, 16);
        let off = fb.ins().ishl_imm(dm1, 3);
        let slot = fb.ins().iadd(bss, off);
        let bh = fb.ins().load(types::I64, MemFlags::trusted(), slot, 24);
        let wc = fb.ins().call(buf_write, &[bh]);
        let wr = fb.inst_results(wc)[0];
        fb.ins().return_(&[wr]);
        fb.switch_to_block(empty);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_sbuf_write_stdout",
            &mut ctx,
            &ext,
        )?);
    }

    // 8. Extra assertions (`assert_ne`, `assert_gt`, `assert_lt`, `assert_str_eq`)
    for (fname, cond_cc) in [
        ("tk_rt_assert_ne_i64", IntCC::NotEqual),
        ("tk_rt_assert_gt_i64", IntCC::SignedGreaterThan),
        ("tk_rt_assert_lt_i64", IntCC::SignedLessThan),
    ] {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let sys_exit = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_sys_exit",
            &[types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let fail = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let a = fb.block_params(entry)[0];
        let b = fb.block_params(entry)[1];
        let c = fb.ins().icmp(cond_cc, a, b);
        fb.ins().brif(c, ok, &[], fail, &[]);
        fb.switch_to_block(ok);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.switch_to_block(fail);
        let code = fb.ins().iconst(types::I64, 101);
        fb.ins().call(sys_exit, &[code]);
        let z2 = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z2]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(isa, fname, &mut ctx, &ext)?);
    }

    // tk_rt_assert_str_eq(a, b, line) -> 0
    {
        let mut ctx = new_ctx(cc, &[types::I64, types::I64, types::I64], &[types::I64]);
        let mut ext = Vec::new();
        let str_eq = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "tk_rt_str_eq",
            &[types::I64, types::I64],
            &[types::I64],
        );
        let sys_exit = import_ext(
            &mut ctx.func,
            &mut ext,
            cc,
            "__tk_sys_exit",
            &[types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok = fb.create_block();
        let fail = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let a = fb.block_params(entry)[0];
        let b = fb.block_params(entry)[1];
        let eq_c = fb.ins().call(str_eq, &[a, b]);
        let eq = fb.inst_results(eq_c)[0];
        fb.ins().brif(eq, ok, &[], fail, &[]);
        fb.switch_to_block(ok);
        let z = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z]);
        fb.switch_to_block(fail);
        let code = fb.ins().iconst(types::I64, 101);
        fb.ins().call(sys_exit, &[code]);
        let z2 = fb.ins().iconst(types::I64, 0);
        fb.ins().return_(&[z2]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_assert_str_eq",
            &mut ctx,
            &ext,
        )?);
    }

    Ok(out)
}
