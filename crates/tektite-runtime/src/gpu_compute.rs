//! Zero-dependency Generic GPU Compute Adapter (`std::gpu`).
//!
//! Architecture:
//! - **Native Hardware GPU (Vulkan 1.1+):** Dynamically loads `libvulkan.so.1` / `libvulkan.1.dylib` /
//!   `vulkan-1.dll` at runtime (`dlopen`/`LoadLibraryA`) with ZERO Cargo crate dependencies and ZERO
//!   binary bloat for programs that do not use `std::gpu`.
//! - **Built-in SPIR-V 1.3 Compute Codegen + WGSL Compute Compiler:** Emits valid SPIR-V compute
//!   shaders on the fly for `matmul_f32`, `dot_batch_f32`, `axpy_f32`, `elementwise_f32`, and custom
//!   WGSL `@compute` kernels (`gpu_kernel_wgsl`).
//! - **Automatic Multi-Threaded Rayon + AVX-512/AVX2/NEON CPU SIMD Backend:** Activates automatically
//!   when no hardware GPU is present (or when `TEKTITE_GPU_BACKEND=cpu`), delivering cache-blocked
//!   parallel SGEMM, 16-wide FMA batch dot products, and deterministic WGSL execution in CI/headless
//!   environments. Set `TEKTITE_GPU_BACKEND=vulkan` to force Vulkan (including software Lavapipe).

use rayon::prelude::*;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

// ============================================================================
// 1. Minimal Pure-Rust SPIR-V 1.3 Compute Shader Emitter (Zero External Deps)
// ============================================================================

mod spirv {
    use std::collections::HashMap;
    const MAGIC: u32 = 0x0723_0203;
    const VERSION_1_3: u32 = 0x0001_0300;
    const GENERATOR: u32 = 0x0054_4B00; // 'TK'

    // Opcodes
    const OP_CAPABILITY: u16 = 17;
    const OP_MEMORY_MODEL: u16 = 14;
    const OP_ENTRY_POINT: u16 = 15;
    const OP_EXECUTION_MODE: u16 = 16;
    const OP_DECORATE: u16 = 71;
    const OP_MEMBER_DECORATE: u16 = 72;
    const OP_TYPE_VOID: u16 = 19;
    const OP_TYPE_BOOL: u16 = 20;
    const OP_TYPE_INT: u16 = 21;
    const OP_TYPE_FLOAT: u16 = 22;
    const OP_TYPE_VECTOR: u16 = 23;
    const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
    const OP_TYPE_STRUCT: u16 = 30;
    const OP_TYPE_POINTER: u16 = 32;
    const OP_TYPE_FUNCTION: u16 = 33;
    const OP_CONSTANT: u16 = 43;
    const OP_VARIABLE: u16 = 59;
    const OP_LOAD: u16 = 61;
    const OP_STORE: u16 = 62;
    const OP_ACCESS_CHAIN: u16 = 65;
    const OP_FUNCTION: u16 = 54;
    const OP_FUNCTION_END: u16 = 56;
    const OP_LABEL: u16 = 248;
    const OP_BRANCH: u16 = 249;
    const OP_BRANCH_CONDITIONAL: u16 = 250;
    const OP_RETURN: u16 = 253;
    const OP_LOOP_MERGE: u16 = 246;
    const OP_SELECTION_MERGE: u16 = 247;
    const OP_IADD: u16 = 128;
    const OP_IMUL: u16 = 132;
    const OP_FADD: u16 = 129;
    const OP_FSUB: u16 = 131;
    const OP_FMUL: u16 = 133;
    const OP_FDIV: u16 = 136;
    const OP_FNEGATE: u16 = 127;
    const OP_FREM: u16 = 140;
    const OP_FMAX_SELECT: u16 = 169; // OpSelect
    const OP_CONVERT_FTOU: u16 = 109;
    const OP_CONVERT_UTOF: u16 = 112;
    const OP_ULESS_THAN: u16 = 176;
    const OP_UGREATER_THAN_EQUAL: u16 = 174;
    const OP_FORD_EQUAL: u16 = 180;
    const OP_FORD_NOT_EQUAL: u16 = 182;
    const OP_FORD_GREATER_THAN: u16 = 186;
    const OP_FORD_LESS_THAN: u16 = 184;
    const OP_FORD_LESS_THAN_EQUAL: u16 = 188;
    const OP_FORD_GREATER_THAN_EQUAL: u16 = 190;
    const OP_BITCAST: u16 = 124;
    const OP_COMPOSITE_EXTRACT: u16 = 81;
    const OP_IEQUAL: u16 = 170;
    const OP_LOGICAL_OR: u16 = 166;
    const OP_LOGICAL_AND: u16 = 167;
    const OP_LOGICAL_NOT: u16 = 168;
    const OP_EXT_INST_IMPORT: u16 = 11;
    const OP_EXT_INST: u16 = 12;

    // Storage classes
    const SC_INPUT: u32 = 1;
    const SC_FUNCTION: u32 = 7;
    const SC_PUSH_CONSTANT: u32 = 9;
    const SC_STORAGE_BUFFER: u32 = 12;

    // Decorations
    const DEC_BLOCK: u32 = 2;
    const DEC_ARRAY_STRIDE: u32 = 6;
    const DEC_BUILTIN: u32 = 11;
    const DEC_BINDING: u32 = 33;
    const DEC_DESCRIPTOR_SET: u32 = 34;
    const DEC_OFFSET: u32 = 35;

    const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;
    const EXEC_MODEL_GLCOMPUTE: u32 = 5;
    const EXEC_MODE_LOCAL_SIZE: u32 = 17;

    pub(super) struct SpvBuilder {
        next_id: u32,
        header_ext: Vec<u32>,
        entry: Vec<u32>,
        decor: Vec<u32>,
        types: Vec<u32>,
        body: Vec<u32>,
    }

    impl SpvBuilder {
        pub(super) fn new() -> Self {
            Self {
                next_id: 1,
                header_ext: Vec::new(),
                entry: Vec::new(),
                decor: Vec::new(),
                types: Vec::new(),
                body: Vec::new(),
            }
        }

        pub(super) fn id(&mut self) -> u32 {
            let v = self.next_id;
            self.next_id += 1;
            v
        }

        fn push_inst(buf: &mut Vec<u32>, op: u16, words: &[u32]) {
            let count = (words.len() + 1) as u32;
            buf.push((count << 16) | u32::from(op));
            buf.extend_from_slice(words);
        }

        fn encode_str(s: &str) -> Vec<u32> {
            let mut b = s.as_bytes().to_vec();
            b.push(0);
            while !b.len().is_multiple_of(4) {
                b.push(0);
            }
            b.as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect()
        }

        pub(super) fn finish(self) -> Vec<u32> {
            let mut out = Vec::with_capacity(
                32 + self.header_ext.len()
                    + self.entry.len()
                    + self.decor.len()
                    + self.types.len()
                    + self.body.len(),
            );
            out.push(MAGIC);
            out.push(VERSION_1_3);
            out.push(GENERATOR);
            out.push(self.next_id);
            out.push(0);
            // OpCapability Shader
            Self::push_inst(&mut out, OP_CAPABILITY, &[1]);
            out.extend_from_slice(&self.header_ext);
            // OpMemoryModel Logical GLSL450
            Self::push_inst(&mut out, OP_MEMORY_MODEL, &[0, 1]);
            out.extend_from_slice(&self.entry);
            out.extend_from_slice(&self.decor);
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.body);
            out
        }

        pub(super) fn import_glsl_std(&mut self) -> u32 {
            let id = self.id();
            let mut w = vec![id];
            w.extend(Self::encode_str("GLSL.std.450"));
            Self::push_inst(&mut self.header_ext, OP_EXT_INST_IMPORT, &w);
            id
        }

        pub(super) fn entry_point(
            &mut self,
            fn_id: u32,
            name: &str,
            iface: &[u32],
            lx: u32,
            ly: u32,
            lz: u32,
        ) {
            let mut w = vec![EXEC_MODEL_GLCOMPUTE, fn_id];
            w.extend(Self::encode_str(name));
            w.extend_from_slice(iface);
            Self::push_inst(&mut self.entry, OP_ENTRY_POINT, &w);
            Self::push_inst(
                &mut self.entry,
                OP_EXECUTION_MODE,
                &[fn_id, EXEC_MODE_LOCAL_SIZE, lx, ly, lz],
            );
        }

        pub(super) fn decorate(&mut self, target: u32, dec: u32, args: &[u32]) {
            let mut w = vec![target, dec];
            w.extend_from_slice(args);
            Self::push_inst(&mut self.decor, OP_DECORATE, &w);
        }

        pub(super) fn member_decorate(&mut self, target: u32, member: u32, dec: u32, args: &[u32]) {
            let mut w = vec![target, member, dec];
            w.extend_from_slice(args);
            Self::push_inst(&mut self.decor, OP_MEMBER_DECORATE, &w);
        }

        pub(super) fn ty_void(&mut self) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_VOID, &[id]);
            id
        }
        pub(super) fn ty_bool(&mut self) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_BOOL, &[id]);
            id
        }
        pub(super) fn ty_u32(&mut self) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_INT, &[id, 32, 0]);
            id
        }
        pub(super) fn ty_f32(&mut self) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_FLOAT, &[id, 32]);
            id
        }
        pub(super) fn ty_vec(&mut self, elem: u32, count: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_VECTOR, &[id, elem, count]);
            id
        }
        pub(super) fn ty_runtime_array(&mut self, elem: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_RUNTIME_ARRAY, &[id, elem]);
            id
        }
        pub(super) fn ty_struct(&mut self, members: &[u32]) -> u32 {
            let id = self.id();
            let mut w = vec![id];
            w.extend_from_slice(members);
            Self::push_inst(&mut self.types, OP_TYPE_STRUCT, &w);
            id
        }
        pub(super) fn ty_ptr(&mut self, sc: u32, inner: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_POINTER, &[id, sc, inner]);
            id
        }
        pub(super) fn ty_fn(&mut self, ret: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_TYPE_FUNCTION, &[id, ret]);
            id
        }
        pub(super) fn const_u32(&mut self, ty: u32, val: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_CONSTANT, &[ty, id, val]);
            id
        }
        pub(super) fn const_f32(&mut self, ty: u32, val: f32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_CONSTANT, &[ty, id, val.to_bits()]);
            id
        }
        pub(super) fn global_var(&mut self, ptr_ty: u32, sc: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.types, OP_VARIABLE, &[ptr_ty, id, sc]);
            id
        }
        pub(super) fn local_var(&mut self, ptr_ty: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.body, OP_VARIABLE, &[ptr_ty, id, SC_FUNCTION]);
            id
        }
        pub(super) fn begin_fn(&mut self, ret_ty: u32, fn_id: u32, fn_ty: u32) {
            Self::push_inst(&mut self.body, OP_FUNCTION, &[ret_ty, fn_id, 0, fn_ty]);
        }
        pub(super) fn end_fn(&mut self) {
            Self::push_inst(&mut self.body, OP_FUNCTION_END, &[]);
        }
        pub(super) fn label(&mut self, id: u32) {
            Self::push_inst(&mut self.body, OP_LABEL, &[id]);
        }
        pub(super) fn branch(&mut self, target: u32) {
            Self::push_inst(&mut self.body, OP_BRANCH, &[target]);
        }
        pub(super) fn branch_cond(&mut self, cond: u32, t_lbl: u32, f_lbl: u32) {
            Self::push_inst(&mut self.body, OP_BRANCH_CONDITIONAL, &[cond, t_lbl, f_lbl]);
        }
        pub(super) fn ret(&mut self) {
            Self::push_inst(&mut self.body, OP_RETURN, &[]);
        }
        pub(super) fn selection_merge(&mut self, merge: u32) {
            Self::push_inst(&mut self.body, OP_SELECTION_MERGE, &[merge, 0]);
        }
        pub(super) fn loop_merge(&mut self, merge: u32, cont: u32) {
            Self::push_inst(&mut self.body, OP_LOOP_MERGE, &[merge, cont, 0]);
        }
        pub(super) fn load(&mut self, ty: u32, ptr: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.body, OP_LOAD, &[ty, id, ptr]);
            id
        }
        pub(super) fn store(&mut self, ptr: u32, val: u32) {
            Self::push_inst(&mut self.body, OP_STORE, &[ptr, val]);
        }
        pub(super) fn access_chain(&mut self, ptr_ty: u32, base: u32, indices: &[u32]) -> u32 {
            let id = self.id();
            let mut w = vec![ptr_ty, id, base];
            w.extend_from_slice(indices);
            Self::push_inst(&mut self.body, OP_ACCESS_CHAIN, &w);
            id
        }
        pub(super) fn binop(&mut self, op: u16, ty: u32, a: u32, b: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.body, op, &[ty, id, a, b]);
            id
        }
        pub(super) fn unary(&mut self, op: u16, ty: u32, a: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.body, op, &[ty, id, a]);
            id
        }
        pub(super) fn extract(&mut self, ty: u32, vec_id: u32, idx: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.body, OP_COMPOSITE_EXTRACT, &[ty, id, vec_id, idx]);
            id
        }
        pub(super) fn select(&mut self, ty: u32, cond: u32, t: u32, f: u32) -> u32 {
            let id = self.id();
            Self::push_inst(&mut self.body, OP_FMAX_SELECT, &[ty, id, cond, t, f]);
            id
        }
        pub(super) fn glsl_ext(&mut self, ext: u32, ty: u32, instr: u32, args: &[u32]) -> u32 {
            let id = self.id();
            let mut w = vec![ty, id, ext, instr];
            w.extend_from_slice(args);
            Self::push_inst(&mut self.body, OP_EXT_INST, &w);
            id
        }
    }

    struct CommonCtx {
        t_void: u32,
        t_bool: u32,
        t_u32: u32,
        t_f32: u32,
        t_vec3u: u32,
        p_sb_f32: u32,
        p_pc_u32: u32,
        p_fn_u32: u32,
        p_fn_f32: u32,
        c0_u32: u32,
        c1_u32: u32,
        c2_u32: u32,
        c3_u32: u32,
        c0_f32: u32,
        gid_var: u32,
        pc_var: u32,
        buf_vars: Vec<u32>,
        fn_id: u32,
        fn_ty: u32,
    }

    fn setup_common(
        b: &mut SpvBuilder,
        num_bufs: u32,
        num_pc_u32: u32,
        lx: u32,
        ly: u32,
        lz: u32,
    ) -> CommonCtx {
        let t_void = b.ty_void();
        let t_bool = b.ty_bool();
        let t_u32 = b.ty_u32();
        let t_f32 = b.ty_f32();
        let t_vec3u = b.ty_vec(t_u32, 3);
        let p_in_vec3u = b.ty_ptr(SC_INPUT, t_vec3u);
        let gid_var = b.global_var(p_in_vec3u, SC_INPUT);
        b.decorate(gid_var, DEC_BUILTIN, &[BUILTIN_GLOBAL_INVOCATION_ID]);

        let t_rta_f32 = b.ty_runtime_array(t_f32);
        b.decorate(t_rta_f32, DEC_ARRAY_STRIDE, &[4]);
        let t_sb_struct = b.ty_struct(&[t_rta_f32]);
        b.decorate(t_sb_struct, DEC_BLOCK, &[]);
        b.member_decorate(t_sb_struct, 0, DEC_OFFSET, &[0]);
        let p_sb_struct = b.ty_ptr(SC_STORAGE_BUFFER, t_sb_struct);
        let p_sb_f32 = b.ty_ptr(SC_STORAGE_BUFFER, t_f32);

        let mut buf_vars = Vec::new();
        for bind in 0..num_bufs {
            let v = b.global_var(p_sb_struct, SC_STORAGE_BUFFER);
            b.decorate(v, DEC_DESCRIPTOR_SET, &[0]);
            b.decorate(v, DEC_BINDING, &[bind]);
            buf_vars.push(v);
        }

        let pc_members: Vec<u32> = (0..num_pc_u32).map(|_| t_u32).collect();
        let t_pc_struct = b.ty_struct(&pc_members);
        b.decorate(t_pc_struct, DEC_BLOCK, &[]);
        for m in 0..num_pc_u32 {
            b.member_decorate(t_pc_struct, m, DEC_OFFSET, &[m * 4]);
        }
        let p_pc_struct = b.ty_ptr(SC_PUSH_CONSTANT, t_pc_struct);
        let p_pc_u32 = b.ty_ptr(SC_PUSH_CONSTANT, t_u32);
        let pc_var = b.global_var(p_pc_struct, SC_PUSH_CONSTANT);

        let p_fn_u32 = b.ty_ptr(SC_FUNCTION, t_u32);
        let p_fn_f32 = b.ty_ptr(SC_FUNCTION, t_f32);
        let c0_u32 = b.const_u32(t_u32, 0);
        let c1_u32 = b.const_u32(t_u32, 1);
        let c2_u32 = b.const_u32(t_u32, 2);
        let c3_u32 = b.const_u32(t_u32, 3);
        let c0_f32 = b.const_f32(t_f32, 0.0);

        let fn_ty = b.ty_fn(t_void);
        let fn_id = b.id();
        let mut iface = vec![gid_var];
        iface.extend_from_slice(&buf_vars);
        iface.push(pc_var);
        b.entry_point(fn_id, "main", &iface, lx, ly, lz);

        CommonCtx {
            t_void,
            t_bool,
            t_u32,
            t_f32,
            t_vec3u,
            p_sb_f32,
            p_pc_u32,
            p_fn_u32,
            p_fn_f32,
            c0_u32,
            c1_u32,
            c2_u32,
            c3_u32,
            c0_f32,
            gid_var,
            pc_var,
            buf_vars,
            fn_id,
            fn_ty,
        }
    }

    fn load_pc(b: &mut SpvBuilder, ctx: &CommonCtx, field_const: u32) -> u32 {
        let ptr = b.access_chain(ctx.p_pc_u32, ctx.pc_var, &[field_const]);
        b.load(ctx.t_u32, ptr)
    }

    fn load_buf(b: &mut SpvBuilder, ctx: &CommonCtx, buf_idx: usize, elem_idx: u32) -> u32 {
        let ptr = b.access_chain(ctx.p_sb_f32, ctx.buf_vars[buf_idx], &[ctx.c0_u32, elem_idx]);
        b.load(ctx.t_f32, ptr)
    }

    fn store_buf(b: &mut SpvBuilder, ctx: &CommonCtx, buf_idx: usize, elem_idx: u32, val: u32) {
        let ptr = b.access_chain(ctx.p_sb_f32, ctx.buf_vars[buf_idx], &[ctx.c0_u32, elem_idx]);
        b.store(ptr, val);
    }

    /// Built-in SPIR-V 1.3 compute shader: `C[m*n] = A[m*k] * B[k*n]` (16x16 workgroups).
    /// Bindings: 0 = C (out), 1 = A, 2 = B. Push constants: `[m, k, n, 0]`.
    pub(super) fn emit_matmul_f32() -> Vec<u32> {
        let mut b = SpvBuilder::new();
        let ctx = setup_common(&mut b, 3, 4, 16, 16, 1);
        b.begin_fn(ctx.t_void, ctx.fn_id, ctx.fn_ty);
        let l_entry = b.id();
        let l_body = b.id();
        let l_loop_hdr = b.id();
        let l_loop_body = b.id();
        let l_loop_cont = b.id();
        let l_loop_merge = b.id();
        let l_exit = b.id();

        b.label(l_entry);
        let acc_v = b.local_var(ctx.p_fn_f32);
        let p_v = b.local_var(ctx.p_fn_u32);
        let gid = b.load(ctx.t_vec3u, ctx.gid_var);
        let col = b.extract(ctx.t_u32, gid, 0);
        let row = b.extract(ctx.t_u32, gid, 1);
        let m = load_pc(&mut b, &ctx, ctx.c0_u32);
        let k = load_pc(&mut b, &ctx, ctx.c1_u32);
        let n = load_pc(&mut b, &ctx, ctx.c2_u32);
        let oob_r = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, row, m);
        let oob_c = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, col, n);
        let oob = b.binop(OP_LOGICAL_OR, ctx.t_bool, oob_r, oob_c);
        b.selection_merge(l_exit);
        b.branch_cond(oob, l_exit, l_body);

        b.label(l_body);
        b.store(acc_v, ctx.c0_f32);
        b.store(p_v, ctx.c0_u32);
        let row_k = b.binop(OP_IMUL, ctx.t_u32, row, k);
        b.branch(l_loop_hdr);

        b.label(l_loop_hdr);
        let cur_p = b.load(ctx.t_u32, p_v);
        let cmp = b.binop(OP_ULESS_THAN, ctx.t_bool, cur_p, k);
        b.loop_merge(l_loop_merge, l_loop_cont);
        b.branch_cond(cmp, l_loop_body, l_loop_merge);

        b.label(l_loop_body);
        let a_idx = b.binop(OP_IADD, ctx.t_u32, row_k, cur_p);
        let p_n = b.binop(OP_IMUL, ctx.t_u32, cur_p, n);
        let b_idx = b.binop(OP_IADD, ctx.t_u32, p_n, col);
        let va = load_buf(&mut b, &ctx, 1, a_idx);
        let vb = load_buf(&mut b, &ctx, 2, b_idx);
        let prod = b.binop(OP_FMUL, ctx.t_f32, va, vb);
        let prev = b.load(ctx.t_f32, acc_v);
        let next = b.binop(OP_FADD, ctx.t_f32, prev, prod);
        b.store(acc_v, next);
        b.branch(l_loop_cont);

        b.label(l_loop_cont);
        let np = b.binop(OP_IADD, ctx.t_u32, cur_p, ctx.c1_u32);
        b.store(p_v, np);
        b.branch(l_loop_hdr);

        b.label(l_loop_merge);
        let row_n = b.binop(OP_IMUL, ctx.t_u32, row, n);
        let c_idx = b.binop(OP_IADD, ctx.t_u32, row_n, col);
        let final_acc = b.load(ctx.t_f32, acc_v);
        store_buf(&mut b, &ctx, 0, c_idx, final_acc);
        b.branch(l_exit);

        b.label(l_exit);
        b.ret();
        b.end_fn();
        b.finish()
    }

    /// Built-in SPIR-V 1.3 compute shader: `out[q*n_v + v] = dot(Q[q], DB[v])` (16x16 workgroups).
    /// Bindings: 0 = out, 1 = Q, 2 = DB. Push constants: `[n_q, n_v, dim, 0]`.
    pub(super) fn emit_dot_batch_f32() -> Vec<u32> {
        let mut b = SpvBuilder::new();
        let ctx = setup_common(&mut b, 3, 4, 16, 16, 1);
        b.begin_fn(ctx.t_void, ctx.fn_id, ctx.fn_ty);
        let l_entry = b.id();
        let l_body = b.id();
        let l_loop_hdr = b.id();
        let l_loop_body = b.id();
        let l_loop_cont = b.id();
        let l_loop_merge = b.id();
        let l_exit = b.id();

        b.label(l_entry);
        let acc_v = b.local_var(ctx.p_fn_f32);
        let d_v = b.local_var(ctx.p_fn_u32);
        let gid = b.load(ctx.t_vec3u, ctx.gid_var);
        let v = b.extract(ctx.t_u32, gid, 0);
        let q = b.extract(ctx.t_u32, gid, 1);
        let n_q = load_pc(&mut b, &ctx, ctx.c0_u32);
        let n_v = load_pc(&mut b, &ctx, ctx.c1_u32);
        let dim = load_pc(&mut b, &ctx, ctx.c2_u32);
        let oob_q = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, q, n_q);
        let oob_v = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, v, n_v);
        let oob = b.binop(OP_LOGICAL_OR, ctx.t_bool, oob_q, oob_v);
        b.selection_merge(l_exit);
        b.branch_cond(oob, l_exit, l_body);

        b.label(l_body);
        b.store(acc_v, ctx.c0_f32);
        b.store(d_v, ctx.c0_u32);
        let q_base = b.binop(OP_IMUL, ctx.t_u32, q, dim);
        let v_base = b.binop(OP_IMUL, ctx.t_u32, v, dim);
        b.branch(l_loop_hdr);

        b.label(l_loop_hdr);
        let cur_d = b.load(ctx.t_u32, d_v);
        let cmp = b.binop(OP_ULESS_THAN, ctx.t_bool, cur_d, dim);
        b.loop_merge(l_loop_merge, l_loop_cont);
        b.branch_cond(cmp, l_loop_body, l_loop_merge);

        b.label(l_loop_body);
        let qi = b.binop(OP_IADD, ctx.t_u32, q_base, cur_d);
        let vi = b.binop(OP_IADD, ctx.t_u32, v_base, cur_d);
        let vq = load_buf(&mut b, &ctx, 1, qi);
        let vv = load_buf(&mut b, &ctx, 2, vi);
        let prod = b.binop(OP_FMUL, ctx.t_f32, vq, vv);
        let prev = b.load(ctx.t_f32, acc_v);
        let next = b.binop(OP_FADD, ctx.t_f32, prev, prod);
        b.store(acc_v, next);
        b.branch(l_loop_cont);

        b.label(l_loop_cont);
        let nd = b.binop(OP_IADD, ctx.t_u32, cur_d, ctx.c1_u32);
        b.store(d_v, nd);
        b.branch(l_loop_hdr);

        b.label(l_loop_merge);
        let q_nv = b.binop(OP_IMUL, ctx.t_u32, q, n_v);
        let out_i = b.binop(OP_IADD, ctx.t_u32, q_nv, v);
        let res = b.load(ctx.t_f32, acc_v);
        store_buf(&mut b, &ctx, 0, out_i, res);
        b.branch(l_exit);

        b.label(l_exit);
        b.ret();
        b.end_fn();
        b.finish()
    }

    /// Built-in SPIR-V 1.3 compute shader: `y[i] += alpha * x[i]` (64-wide 1D workgroups).
    /// Bindings: 0 = y (in/out), 1 = x, 2 = unused/dummy. Push constants: `[n, alpha_bits, 0, 0]`.
    pub(super) fn emit_axpy_f32() -> Vec<u32> {
        let mut b = SpvBuilder::new();
        let ctx = setup_common(&mut b, 3, 4, 64, 1, 1);
        b.begin_fn(ctx.t_void, ctx.fn_id, ctx.fn_ty);
        let l_entry = b.id();
        let l_body = b.id();
        let l_exit = b.id();

        b.label(l_entry);
        let gid = b.load(ctx.t_vec3u, ctx.gid_var);
        let idx = b.extract(ctx.t_u32, gid, 0);
        let n = load_pc(&mut b, &ctx, ctx.c0_u32);
        let alpha_bits = load_pc(&mut b, &ctx, ctx.c1_u32);
        let oob = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, idx, n);
        b.selection_merge(l_exit);
        b.branch_cond(oob, l_exit, l_body);

        b.label(l_body);
        let alpha = b.unary(OP_BITCAST, ctx.t_f32, alpha_bits);
        let vy = load_buf(&mut b, &ctx, 0, idx);
        let vx = load_buf(&mut b, &ctx, 1, idx);
        let prod = b.binop(OP_FMUL, ctx.t_f32, alpha, vx);
        let res = b.binop(OP_FADD, ctx.t_f32, vy, prod);
        store_buf(&mut b, &ctx, 0, idx, res);
        b.branch(l_exit);

        b.label(l_exit);
        b.ret();
        b.end_fn();
        b.finish()
    }

    /// Built-in SPIR-V 1.3 compute shader: `out[i] = op(a[i], b[i])` (64-wide 1D workgroups).
    /// `op`: `0=add, 1=sub, 2=mul, 3=relu(a), 4=fma(a,b,out)`.
    pub(super) fn emit_elementwise_f32() -> Vec<u32> {
        let mut b = SpvBuilder::new();
        let ctx = setup_common(&mut b, 3, 4, 64, 1, 1);
        let c4_u32 = b.const_u32(ctx.t_u32, 4);
        b.begin_fn(ctx.t_void, ctx.fn_id, ctx.fn_ty);
        let l_entry = b.id();
        let l_body = b.id();
        let l_exit = b.id();

        b.label(l_entry);
        let gid = b.load(ctx.t_vec3u, ctx.gid_var);
        let idx = b.extract(ctx.t_u32, gid, 0);
        let n = load_pc(&mut b, &ctx, ctx.c0_u32);
        let op = load_pc(&mut b, &ctx, ctx.c1_u32);
        let oob = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, idx, n);
        b.selection_merge(l_exit);
        b.branch_cond(oob, l_exit, l_body);

        b.label(l_body);
        let va = load_buf(&mut b, &ctx, 1, idx);
        let vb = load_buf(&mut b, &ctx, 2, idx);
        let glsl = b.import_glsl_std();
        let vout = load_buf(&mut b, &ctx, 0, idx);
        let r_add = b.binop(OP_FADD, ctx.t_f32, va, vb);
        let r_sub = b.binop(OP_FSUB, ctx.t_f32, va, vb);
        let r_mul = b.binop(OP_FMUL, ctx.t_f32, va, vb);
        let gt0 = b.binop(OP_FORD_GREATER_THAN, ctx.t_bool, va, ctx.c0_f32);
        let r_relu = b.select(ctx.t_f32, gt0, va, ctx.c0_f32);
        let r_fma = b.binop(OP_FADD, ctx.t_f32, r_mul, vout);
        let r_div = b.binop(OP_FDIV, ctx.t_f32, va, vb);
        let r_exp = b.glsl_ext(glsl, ctx.t_f32, 27, &[va]);
        let r_log = b.glsl_ext(glsl, ctx.t_f32, 28, &[va]);
        let r_sin = b.glsl_ext(glsl, ctx.t_f32, 13, &[va]);
        let r_cos = b.glsl_ext(glsl, ctx.t_f32, 14, &[va]);
        let r_sqrt = b.glsl_ext(glsl, ctx.t_f32, 31, &[va]);

        let c5_u32 = b.const_u32(ctx.t_u32, 5);
        let c6_u32 = b.const_u32(ctx.t_u32, 6);
        let c7_u32 = b.const_u32(ctx.t_u32, 7);
        let c8_u32 = b.const_u32(ctx.t_u32, 8);
        let c9_u32 = b.const_u32(ctx.t_u32, 9);
        let c10_u32 = b.const_u32(ctx.t_u32, 10);

        let is1 = b.binop(OP_IEQUAL, ctx.t_bool, op, ctx.c1_u32);
        let is2 = b.binop(OP_IEQUAL, ctx.t_bool, op, ctx.c2_u32);
        let is3 = b.binop(OP_IEQUAL, ctx.t_bool, op, ctx.c3_u32);
        let is4 = b.binop(OP_IEQUAL, ctx.t_bool, op, c4_u32);
        let is5 = b.binop(OP_IEQUAL, ctx.t_bool, op, c5_u32);
        let is6 = b.binop(OP_IEQUAL, ctx.t_bool, op, c6_u32);
        let is7 = b.binop(OP_IEQUAL, ctx.t_bool, op, c7_u32);
        let is8 = b.binop(OP_IEQUAL, ctx.t_bool, op, c8_u32);
        let is9 = b.binop(OP_IEQUAL, ctx.t_bool, op, c9_u32);
        let is10 = b.binop(OP_IEQUAL, ctx.t_bool, op, c10_u32);
        let s1 = b.select(ctx.t_f32, is1, r_sub, r_add);
        let s2 = b.select(ctx.t_f32, is2, r_mul, s1);
        let s3 = b.select(ctx.t_f32, is3, r_relu, s2);
        let s4 = b.select(ctx.t_f32, is4, r_fma, s3);
        let s5 = b.select(ctx.t_f32, is5, r_div, s4);
        let s6 = b.select(ctx.t_f32, is6, r_exp, s5);
        let s7 = b.select(ctx.t_f32, is7, r_log, s6);
        let s8 = b.select(ctx.t_f32, is8, r_sin, s7);
        let s9 = b.select(ctx.t_f32, is9, r_cos, s8);
        let s10 = b.select(ctx.t_f32, is10, r_sqrt, s9);
        store_buf(&mut b, &ctx, 0, idx, s10);
        b.branch(l_exit);

        b.label(l_exit);
        b.ret();
        b.end_fn();
        b.finish()
    }

    // ========================================================================
    // Custom WGSL Compute Kernel Compiler (Full Structured AST -> SPIR-V 1.3 + CPU)
    // ========================================================================

    #[derive(Debug, Clone)]
    pub(super) enum WgslExpr {
        Const(f32),
        Gid(u8),                       // 0=x, 1=y, 2=z
        UniformF32(u32),               // u[k] bitcast as f32
        UniformU32(u32),               // ui[k] converted u32 -> f32
        BufLoad(usize, Box<WgslExpr>), // binding[idx_expr]
        Var(String),
        Neg(Box<WgslExpr>),
        Not(Box<WgslExpr>),
        Bin(WgslBinOp, Box<WgslExpr>, Box<WgslExpr>),
        Call1(WgslFn1, Box<WgslExpr>),
        Call2(WgslFn2, Box<WgslExpr>, Box<WgslExpr>),
        Select(Box<WgslExpr>, Box<WgslExpr>, Box<WgslExpr>), // select(f, t, cond)
    }

    #[derive(Debug, Clone, Copy)]
    pub(super) enum WgslBinOp {
        Add,
        Sub,
        Mul,
        Div,
        Rem,
        Eq,
        Ne,
        Lt,
        Le,
        Gt,
        Ge,
        And,
        Or,
    }

    #[derive(Debug, Clone, Copy)]
    pub(super) enum WgslFn1 {
        Abs,
        Sqrt,
        Relu,
        Exp,
        Log,
        Sin,
        Cos,
        Floor,
    }

    #[derive(Debug, Clone, Copy)]
    pub(super) enum WgslFn2 {
        Max,
        Min,
    }

    #[derive(Debug, Clone)]
    pub(super) enum WgslStmt {
        AssignVar(String, WgslExpr),
        StoreBuf(usize, WgslExpr, WgslExpr),
        If {
            cond: WgslExpr,
            then_body: Vec<WgslStmt>,
            else_body: Vec<WgslStmt>,
        },
        Loop {
            init: Option<Box<WgslStmt>>,
            cond: WgslExpr,
            step: Option<Box<WgslStmt>>,
            body: Vec<WgslStmt>,
        },
        Break,
        Continue,
        Return,
    }

    #[derive(Debug, Clone)]
    pub(super) struct ParsedWgslKernel {
        pub(super) wg_size: [u32; 3],
        pub(super) num_bindings: usize,
        pub(super) uses_uniforms: bool,
        pub(super) stmts: Vec<WgslStmt>,
        pub(super) var_names: Vec<String>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CpuFlow {
        Next,
        Break,
        Continue,
        Return,
    }

    impl ParsedWgslKernel {
        pub(super) fn eval_cpu_invocation(
            &self,
            gid: [u32; 3],
            uniforms: &[u32; 32],
            bufs_read: &[&[f32]],
            bufs_write: &mut [&mut [f32]],
        ) {
            let mut env: Vec<f32> = vec![0.0; self.var_names.len()];
            let _ = eval_stmts(
                &self.stmts,
                gid,
                uniforms,
                &self.var_names,
                &mut env,
                bufs_read,
                bufs_write,
            );
        }

        pub(super) fn compile_spirv(&self) -> Vec<u32> {
            let mut b = SpvBuilder::new();
            let glsl = b.import_glsl_std();
            let num_bufs = (self.num_bindings.clamp(3, 8)) as u32;
            let ctx = setup_common(
                &mut b,
                num_bufs,
                32,
                self.wg_size[0].max(1),
                self.wg_size[1].max(1),
                self.wg_size[2].max(1),
            );

            // Pre-collect all float and u32 constants in types section
            let mut fconsts: HashMap<u32, u32> = HashMap::new();
            fconsts.insert(0.0f32.to_bits(), ctx.c0_f32);
            fconsts.insert(1.0f32.to_bits(), b.const_f32(ctx.t_f32, 1.0));
            let mut uconsts: HashMap<u32, u32> = HashMap::new();
            uconsts.insert(0, ctx.c0_u32);
            uconsts.insert(1, ctx.c1_u32);
            uconsts.insert(2, ctx.c2_u32);
            uconsts.insert(3, ctx.c3_u32);
            for k in 4..32u32 {
                uconsts.insert(k, b.const_u32(ctx.t_u32, k));
            }
            fn collect_expr_consts(
                e: &WgslExpr,
                b: &mut SpvBuilder,
                t_f32: u32,
                map: &mut HashMap<u32, u32>,
            ) {
                match e {
                    WgslExpr::Const(v) => {
                        map.entry(v.to_bits())
                            .or_insert_with(|| b.const_f32(t_f32, *v));
                    }
                    WgslExpr::BufLoad(_, idx)
                    | WgslExpr::Neg(idx)
                    | WgslExpr::Not(idx)
                    | WgslExpr::Call1(_, idx) => collect_expr_consts(idx, b, t_f32, map),
                    WgslExpr::Bin(_, l, r) | WgslExpr::Call2(_, l, r) => {
                        collect_expr_consts(l, b, t_f32, map);
                        collect_expr_consts(r, b, t_f32, map);
                    }
                    WgslExpr::Select(f, t, c) => {
                        collect_expr_consts(f, b, t_f32, map);
                        collect_expr_consts(t, b, t_f32, map);
                        collect_expr_consts(c, b, t_f32, map);
                    }
                    WgslExpr::Gid(_)
                    | WgslExpr::UniformF32(_)
                    | WgslExpr::UniformU32(_)
                    | WgslExpr::Var(_) => {}
                }
            }
            fn collect_stmt_consts(
                stmts: &[WgslStmt],
                b: &mut SpvBuilder,
                t_f32: u32,
                map: &mut HashMap<u32, u32>,
            ) {
                for s in stmts {
                    match s {
                        WgslStmt::AssignVar(_, e) => collect_expr_consts(e, b, t_f32, map),
                        WgslStmt::StoreBuf(_, i, v) => {
                            collect_expr_consts(i, b, t_f32, map);
                            collect_expr_consts(v, b, t_f32, map);
                        }
                        WgslStmt::If {
                            cond,
                            then_body,
                            else_body,
                        } => {
                            collect_expr_consts(cond, b, t_f32, map);
                            collect_stmt_consts(then_body, b, t_f32, map);
                            collect_stmt_consts(else_body, b, t_f32, map);
                        }
                        WgslStmt::Loop {
                            init,
                            cond,
                            step,
                            body,
                        } => {
                            if let Some(i) = init {
                                collect_stmt_consts(std::slice::from_ref(i), b, t_f32, map);
                            }
                            collect_expr_consts(cond, b, t_f32, map);
                            if let Some(st) = step {
                                collect_stmt_consts(std::slice::from_ref(st), b, t_f32, map);
                            }
                            collect_stmt_consts(body, b, t_f32, map);
                        }
                        WgslStmt::Break | WgslStmt::Continue | WgslStmt::Return => {}
                    }
                }
            }
            collect_stmt_consts(&self.stmts, &mut b, ctx.t_f32, &mut fconsts);

            b.begin_fn(ctx.t_void, ctx.fn_id, ctx.fn_ty);
            let l_entry = b.id();
            b.label(l_entry);

            // SPIR-V 1.3 requires ALL OpVariable Function declarations at the start of entry block
            let mut var_ptrs: HashMap<String, u32> = HashMap::new();
            for vn in &self.var_names {
                let vp = b.local_var(ctx.p_fn_f32);
                var_ptrs.insert(vn.clone(), vp);
            }
            for vn in &self.var_names {
                b.store(var_ptrs[vn], ctx.c0_f32);
            }

            let gid_vec = b.load(ctx.t_vec3u, ctx.gid_var);
            let gid_x_u = b.extract(ctx.t_u32, gid_vec, 0);
            let gid_y_u = b.extract(ctx.t_u32, gid_vec, 1);
            let gid_z_u = b.extract(ctx.t_u32, gid_vec, 2);
            let gid_f = [
                b.unary(OP_CONVERT_UTOF, ctx.t_f32, gid_x_u),
                b.unary(OP_CONVERT_UTOF, ctx.t_f32, gid_y_u),
                b.unary(OP_CONVERT_UTOF, ctx.t_f32, gid_z_u),
            ];

            // Auto 1D bounds guard for dispatch3 shaders that don't manage their own uniforms
            let l_exit = b.id();
            if !self.uses_uniforms {
                let l_body = b.id();
                let n = load_pc(&mut b, &ctx, ctx.c0_u32);
                let oob = b.binop(OP_UGREATER_THAN_EQUAL, ctx.t_bool, gid_x_u, n);
                b.selection_merge(l_exit);
                b.branch_cond(oob, l_exit, l_body);
                b.label(l_body);
            }

            let terminated = emit_wgsl_stmts(
                &self.stmts,
                &mut b,
                &ctx,
                glsl,
                gid_f,
                &fconsts,
                &uconsts,
                &var_ptrs,
                None,
            );
            if !terminated {
                b.branch(l_exit);
            }

            b.label(l_exit);
            b.ret();
            b.end_fn();
            b.finish()
        }
    }

    fn var_slot(names: &[String], target: &str) -> Option<usize> {
        names.iter().position(|n| n == target)
    }

    fn eval_wgsl_expr(
        e: &WgslExpr,
        gid: [u32; 3],
        uniforms: &[u32; 32],
        names: &[String],
        env: &[f32],
        bufs: &[&[f32]],
    ) -> f32 {
        match e {
            WgslExpr::Const(v) => *v,
            WgslExpr::Gid(axis) => gid[(*axis as usize).min(2)] as f32,
            WgslExpr::UniformF32(k) => f32::from_bits(uniforms[(*k as usize).min(31)]),
            WgslExpr::UniformU32(k) => uniforms[(*k as usize).min(31)] as f32,
            WgslExpr::BufLoad(bi, idx_e) => {
                let idx = eval_wgsl_expr(idx_e, gid, uniforms, names, env, bufs).max(0.0) as usize;
                bufs.get(*bi)
                    .and_then(|s| s.get(idx))
                    .copied()
                    .unwrap_or(0.0)
            }
            WgslExpr::Var(n) => var_slot(names, n).map_or(0.0, |i| env[i]),
            WgslExpr::Neg(x) => -eval_wgsl_expr(x, gid, uniforms, names, env, bufs),
            WgslExpr::Not(x) => {
                if eval_wgsl_expr(x, gid, uniforms, names, env, bufs) == 0.0 {
                    1.0
                } else {
                    0.0
                }
            }
            WgslExpr::Bin(op, l, r) => {
                let lv = eval_wgsl_expr(l, gid, uniforms, names, env, bufs);
                let rv = eval_wgsl_expr(r, gid, uniforms, names, env, bufs);
                match op {
                    WgslBinOp::Add => lv + rv,
                    WgslBinOp::Sub => lv - rv,
                    WgslBinOp::Mul => lv * rv,
                    WgslBinOp::Div => lv / rv,
                    WgslBinOp::Rem => lv % rv,
                    WgslBinOp::Eq => f32::from(u8::from(lv == rv)),
                    WgslBinOp::Ne => f32::from(u8::from(lv != rv)),
                    WgslBinOp::Lt => f32::from(u8::from(lv < rv)),
                    WgslBinOp::Le => f32::from(u8::from(lv <= rv)),
                    WgslBinOp::Gt => f32::from(u8::from(lv > rv)),
                    WgslBinOp::Ge => f32::from(u8::from(lv >= rv)),
                    WgslBinOp::And => f32::from(u8::from(lv != 0.0 && rv != 0.0)),
                    WgslBinOp::Or => f32::from(u8::from(lv != 0.0 || rv != 0.0)),
                }
            }
            WgslExpr::Call1(f, x) => {
                let xv = eval_wgsl_expr(x, gid, uniforms, names, env, bufs);
                match f {
                    WgslFn1::Abs => xv.abs(),
                    WgslFn1::Sqrt => xv.sqrt(),
                    WgslFn1::Relu => xv.max(0.0),
                    WgslFn1::Exp => xv.exp(),
                    WgslFn1::Log => xv.ln(),
                    WgslFn1::Sin => xv.sin(),
                    WgslFn1::Cos => xv.cos(),
                    WgslFn1::Floor => xv.floor(),
                }
            }
            WgslExpr::Call2(f, a, b) => {
                let av = eval_wgsl_expr(a, gid, uniforms, names, env, bufs);
                let bv = eval_wgsl_expr(b, gid, uniforms, names, env, bufs);
                match f {
                    WgslFn2::Max => av.max(bv),
                    WgslFn2::Min => av.min(bv),
                }
            }
            WgslExpr::Select(f, t, c) => {
                if eval_wgsl_expr(c, gid, uniforms, names, env, bufs) != 0.0 {
                    eval_wgsl_expr(t, gid, uniforms, names, env, bufs)
                } else {
                    eval_wgsl_expr(f, gid, uniforms, names, env, bufs)
                }
            }
        }
    }

    fn eval_stmts(
        stmts: &[WgslStmt],
        gid: [u32; 3],
        uniforms: &[u32; 32],
        names: &[String],
        env: &mut [f32],
        bufs_read: &[&[f32]],
        bufs_write: &mut [&mut [f32]],
    ) -> CpuFlow {
        for s in stmts {
            match s {
                WgslStmt::AssignVar(vn, e) => {
                    let v = eval_wgsl_expr(e, gid, uniforms, names, env, bufs_read);
                    if let Some(slot) = var_slot(names, vn) {
                        env[slot] = v;
                    }
                }
                WgslStmt::StoreBuf(bi, idx_e, val_e) => {
                    let idx = eval_wgsl_expr(idx_e, gid, uniforms, names, env, bufs_read).max(0.0)
                        as usize;
                    let val = eval_wgsl_expr(val_e, gid, uniforms, names, env, bufs_read);
                    if let Some(slot) = bufs_write.get_mut(*bi).and_then(|s| s.get_mut(idx)) {
                        *slot = val;
                    }
                }
                WgslStmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    let c = eval_wgsl_expr(cond, gid, uniforms, names, env, bufs_read);
                    let branch = if c != 0.0 { then_body } else { else_body };
                    let fl = eval_stmts(branch, gid, uniforms, names, env, bufs_read, bufs_write);
                    if fl != CpuFlow::Next {
                        return fl;
                    }
                }
                WgslStmt::Loop {
                    init,
                    cond,
                    step,
                    body,
                } => {
                    if let Some(init_s) = init {
                        let _ = eval_stmts(
                            std::slice::from_ref(init_s),
                            gid,
                            uniforms,
                            names,
                            env,
                            bufs_read,
                            bufs_write,
                        );
                    }
                    let mut guard = 0usize;
                    while eval_wgsl_expr(cond, gid, uniforms, names, env, bufs_read) != 0.0 {
                        guard += 1;
                        if guard > 10_000_000 {
                            break;
                        }
                        let fl = eval_stmts(body, gid, uniforms, names, env, bufs_read, bufs_write);
                        match fl {
                            CpuFlow::Next | CpuFlow::Continue => {}
                            CpuFlow::Break => break,
                            CpuFlow::Return => return CpuFlow::Return,
                        }
                        if let Some(step_s) = step {
                            let _ = eval_stmts(
                                std::slice::from_ref(step_s),
                                gid,
                                uniforms,
                                names,
                                env,
                                bufs_read,
                                bufs_write,
                            );
                        }
                    }
                }
                WgslStmt::Break => return CpuFlow::Break,
                WgslStmt::Continue => return CpuFlow::Continue,
                WgslStmt::Return => return CpuFlow::Return,
            }
        }
        CpuFlow::Next
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_wgsl_expr_f32(
        e: &WgslExpr,
        b: &mut SpvBuilder,
        ctx: &CommonCtx,
        glsl: u32,
        gid_f: [u32; 3],
        fconsts: &HashMap<u32, u32>,
        uconsts: &HashMap<u32, u32>,
        var_ptrs: &HashMap<String, u32>,
    ) -> u32 {
        match e {
            WgslExpr::Const(v) => fconsts[&v.to_bits()],
            WgslExpr::Gid(axis) => gid_f[(*axis as usize).min(2)],
            WgslExpr::UniformF32(k) => {
                let kc = uconsts[&(*k).min(31)];
                let raw = load_pc(b, ctx, kc);
                b.unary(OP_BITCAST, ctx.t_f32, raw)
            }
            WgslExpr::UniformU32(k) => {
                let kc = uconsts[&(*k).min(31)];
                let raw = load_pc(b, ctx, kc);
                b.unary(OP_CONVERT_UTOF, ctx.t_f32, raw)
            }
            WgslExpr::BufLoad(bi, idx_e) => {
                let idx_f =
                    emit_wgsl_expr_f32(idx_e, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let idx_u = b.unary(OP_CONVERT_FTOU, ctx.t_u32, idx_f);
                load_buf(b, ctx, (*bi).min(ctx.buf_vars.len() - 1), idx_u)
            }
            WgslExpr::Var(name) => {
                if let Some(&vp) = var_ptrs.get(name) {
                    b.load(ctx.t_f32, vp)
                } else {
                    ctx.c0_f32
                }
            }
            WgslExpr::Neg(x) => {
                let xv = emit_wgsl_expr_f32(x, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                b.unary(OP_FNEGATE, ctx.t_f32, xv)
            }
            WgslExpr::Not(x) => {
                let cond = emit_wgsl_cond(x, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let inv = b.unary(OP_LOGICAL_NOT, ctx.t_bool, cond);
                let c1 = fconsts[&1.0f32.to_bits()];
                b.select(ctx.t_f32, inv, c1, ctx.c0_f32)
            }
            WgslExpr::Bin(op, l, r) => match op {
                WgslBinOp::Add
                | WgslBinOp::Sub
                | WgslBinOp::Mul
                | WgslBinOp::Div
                | WgslBinOp::Rem => {
                    let lv = emit_wgsl_expr_f32(l, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    let rv = emit_wgsl_expr_f32(r, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    let spv_op = match op {
                        WgslBinOp::Add => OP_FADD,
                        WgslBinOp::Sub => OP_FSUB,
                        WgslBinOp::Mul => OP_FMUL,
                        WgslBinOp::Div => OP_FDIV,
                        _ => OP_FREM,
                    };
                    b.binop(spv_op, ctx.t_f32, lv, rv)
                }
                _ => {
                    let cond = emit_wgsl_cond(e, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    let c1 = fconsts[&1.0f32.to_bits()];
                    b.select(ctx.t_f32, cond, c1, ctx.c0_f32)
                }
            },
            WgslExpr::Call1(f, x) => {
                let xv = emit_wgsl_expr_f32(x, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                match f {
                    // GLSL.std.450: FAbs=4, Floor=8, Sin=13, Cos=14, Exp=27, Log=28, Sqrt=31
                    WgslFn1::Abs => b.glsl_ext(glsl, ctx.t_f32, 4, &[xv]),
                    WgslFn1::Floor => b.glsl_ext(glsl, ctx.t_f32, 8, &[xv]),
                    WgslFn1::Sin => b.glsl_ext(glsl, ctx.t_f32, 13, &[xv]),
                    WgslFn1::Cos => b.glsl_ext(glsl, ctx.t_f32, 14, &[xv]),
                    WgslFn1::Exp => b.glsl_ext(glsl, ctx.t_f32, 27, &[xv]),
                    WgslFn1::Log => b.glsl_ext(glsl, ctx.t_f32, 28, &[xv]),
                    WgslFn1::Sqrt => b.glsl_ext(glsl, ctx.t_f32, 31, &[xv]),
                    WgslFn1::Relu => {
                        let gt = b.binop(OP_FORD_GREATER_THAN, ctx.t_bool, xv, ctx.c0_f32);
                        b.select(ctx.t_f32, gt, xv, ctx.c0_f32)
                    }
                }
            }
            WgslExpr::Call2(f, x, y) => {
                let xv = emit_wgsl_expr_f32(x, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let yv = emit_wgsl_expr_f32(y, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                match f {
                    WgslFn2::Max => {
                        let gt = b.binop(OP_FORD_GREATER_THAN, ctx.t_bool, xv, yv);
                        b.select(ctx.t_f32, gt, xv, yv)
                    }
                    WgslFn2::Min => {
                        let lt = b.binop(OP_FORD_LESS_THAN, ctx.t_bool, xv, yv);
                        b.select(ctx.t_f32, lt, xv, yv)
                    }
                }
            }
            WgslExpr::Select(f, t, c) => {
                let fv = emit_wgsl_expr_f32(f, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let tv = emit_wgsl_expr_f32(t, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let cv = emit_wgsl_cond(c, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                b.select(ctx.t_f32, cv, tv, fv)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_wgsl_cond(
        e: &WgslExpr,
        b: &mut SpvBuilder,
        ctx: &CommonCtx,
        glsl: u32,
        gid_f: [u32; 3],
        fconsts: &HashMap<u32, u32>,
        uconsts: &HashMap<u32, u32>,
        var_ptrs: &HashMap<String, u32>,
    ) -> u32 {
        match e {
            WgslExpr::Not(x) => {
                let c = emit_wgsl_cond(x, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                b.unary(OP_LOGICAL_NOT, ctx.t_bool, c)
            }
            WgslExpr::Bin(WgslBinOp::And, l, r) => {
                let lc = emit_wgsl_cond(l, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let rc = emit_wgsl_cond(r, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                b.binop(OP_LOGICAL_AND, ctx.t_bool, lc, rc)
            }
            WgslExpr::Bin(WgslBinOp::Or, l, r) => {
                let lc = emit_wgsl_cond(l, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let rc = emit_wgsl_cond(r, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                b.binop(OP_LOGICAL_OR, ctx.t_bool, lc, rc)
            }
            WgslExpr::Bin(
                op @ (WgslBinOp::Eq
                | WgslBinOp::Ne
                | WgslBinOp::Lt
                | WgslBinOp::Le
                | WgslBinOp::Gt
                | WgslBinOp::Ge),
                l,
                r,
            ) => {
                let lv = emit_wgsl_expr_f32(l, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let rv = emit_wgsl_expr_f32(r, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                let spv_op = match op {
                    WgslBinOp::Eq => OP_FORD_EQUAL,
                    WgslBinOp::Ne => OP_FORD_NOT_EQUAL,
                    WgslBinOp::Lt => OP_FORD_LESS_THAN,
                    WgslBinOp::Le => OP_FORD_LESS_THAN_EQUAL,
                    WgslBinOp::Gt => OP_FORD_GREATER_THAN,
                    _ => OP_FORD_GREATER_THAN_EQUAL,
                };
                b.binop(spv_op, ctx.t_bool, lv, rv)
            }
            _ => {
                let v = emit_wgsl_expr_f32(e, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                b.binop(OP_FORD_NOT_EQUAL, ctx.t_bool, v, ctx.c0_f32)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_wgsl_stmts(
        stmts: &[WgslStmt],
        b: &mut SpvBuilder,
        ctx: &CommonCtx,
        glsl: u32,
        gid_f: [u32; 3],
        fconsts: &HashMap<u32, u32>,
        uconsts: &HashMap<u32, u32>,
        var_ptrs: &HashMap<String, u32>,
        loop_targets: Option<(u32, u32)>, // (merge_lbl, cont_lbl)
    ) -> bool {
        for s in stmts {
            match s {
                WgslStmt::AssignVar(vn, e) => {
                    let v = emit_wgsl_expr_f32(e, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    if let Some(&vp) = var_ptrs.get(vn) {
                        b.store(vp, v);
                    }
                }
                WgslStmt::StoreBuf(bi, idx_e, val_e) => {
                    let idx_f =
                        emit_wgsl_expr_f32(idx_e, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    let idx_u = b.unary(OP_CONVERT_FTOU, ctx.t_u32, idx_f);
                    let val =
                        emit_wgsl_expr_f32(val_e, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    store_buf(b, ctx, (*bi).min(ctx.buf_vars.len() - 1), idx_u, val);
                }
                WgslStmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    let c = emit_wgsl_cond(cond, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    let l_then = b.id();
                    let l_merge = b.id();
                    if else_body.is_empty() {
                        b.selection_merge(l_merge);
                        b.branch_cond(c, l_then, l_merge);
                        b.label(l_then);
                        let t_term = emit_wgsl_stmts(
                            then_body,
                            b,
                            ctx,
                            glsl,
                            gid_f,
                            fconsts,
                            uconsts,
                            var_ptrs,
                            loop_targets,
                        );
                        if !t_term {
                            b.branch(l_merge);
                        }
                    } else {
                        let l_else = b.id();
                        b.selection_merge(l_merge);
                        b.branch_cond(c, l_then, l_else);
                        b.label(l_then);
                        let t_term = emit_wgsl_stmts(
                            then_body,
                            b,
                            ctx,
                            glsl,
                            gid_f,
                            fconsts,
                            uconsts,
                            var_ptrs,
                            loop_targets,
                        );
                        if !t_term {
                            b.branch(l_merge);
                        }
                        b.label(l_else);
                        let e_term = emit_wgsl_stmts(
                            else_body,
                            b,
                            ctx,
                            glsl,
                            gid_f,
                            fconsts,
                            uconsts,
                            var_ptrs,
                            loop_targets,
                        );
                        if !e_term {
                            b.branch(l_merge);
                        }
                    }
                    b.label(l_merge);
                }
                WgslStmt::Loop {
                    init,
                    cond,
                    step,
                    body,
                } => {
                    if let Some(init_s) = init {
                        let _ = emit_wgsl_stmts(
                            std::slice::from_ref(init_s),
                            b,
                            ctx,
                            glsl,
                            gid_f,
                            fconsts,
                            uconsts,
                            var_ptrs,
                            loop_targets,
                        );
                    }
                    let l_hdr = b.id();
                    let l_body = b.id();
                    let l_cont = b.id();
                    let l_merge = b.id();
                    b.branch(l_hdr);
                    b.label(l_hdr);
                    let c = emit_wgsl_cond(cond, b, ctx, glsl, gid_f, fconsts, uconsts, var_ptrs);
                    b.loop_merge(l_merge, l_cont);
                    b.branch_cond(c, l_body, l_merge);
                    b.label(l_body);
                    let b_term = emit_wgsl_stmts(
                        body,
                        b,
                        ctx,
                        glsl,
                        gid_f,
                        fconsts,
                        uconsts,
                        var_ptrs,
                        Some((l_merge, l_cont)),
                    );
                    if !b_term {
                        b.branch(l_cont);
                    }
                    b.label(l_cont);
                    if let Some(step_s) = step {
                        let _ = emit_wgsl_stmts(
                            std::slice::from_ref(step_s),
                            b,
                            ctx,
                            glsl,
                            gid_f,
                            fconsts,
                            uconsts,
                            var_ptrs,
                            None,
                        );
                    }
                    b.branch(l_hdr);
                    b.label(l_merge);
                }
                WgslStmt::Break => {
                    if let Some((l_merge, _)) = loop_targets {
                        b.branch(l_merge);
                        return true;
                    }
                }
                WgslStmt::Continue => {
                    if let Some((_, l_cont)) = loop_targets {
                        b.branch(l_cont);
                        return true;
                    }
                }
                WgslStmt::Return => {
                    b.ret();
                    return true;
                }
            }
        }
        false
    }

    // Recursive-descent WGSL compute shader parser supporting:
    // - `@workgroup_size(wx[, wy[, wz]])`
    // - `@binding(0..7) var<storage, ...> name: array<f32>;`
    // - `let`/`var`, assignments (`=`, `+=`, `-=`, `*=`, `/=`), `buf[expr] = expr`
    // - `if (cond) { ... } else { ... }`, `for (init; cond; step) { ... }`, `while (cond) { ... }`
    // - `break;`, `continue;`, `return;`
    // - `gid.x/y/z`, `u[k]` (f32 uniform), `ui[k]` (u32 uniform), `max/min/abs/sqrt/exp/log/sin/cos/floor/clamp/fma/select/f32/u32/i32`
    struct WgslParser<'a> {
        src: &'a [u8],
        pos: usize,
        bindings: HashMap<String, usize>,
        vars: Vec<String>,
        uses_uniforms: bool,
    }

    impl<'a> WgslParser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.src.len() {
                if self.src[self.pos].is_ascii_whitespace() {
                    self.pos += 1;
                } else if self.pos + 1 < self.src.len()
                    && self.src[self.pos] == b'/'
                    && self.src[self.pos + 1] == b'/'
                {
                    while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                } else {
                    break;
                }
            }
        }
        fn peek(&mut self) -> Option<u8> {
            self.skip_ws();
            self.src.get(self.pos).copied()
        }
        fn starts_with(&mut self, kw: &str) -> bool {
            self.skip_ws();
            let b = kw.as_bytes();
            if self.pos + b.len() > self.src.len() {
                return false;
            }
            if &self.src[self.pos..self.pos + b.len()] != b {
                return false;
            }
            if b.last().is_some_and(u8::is_ascii_alphanumeric)
                && self
                    .src
                    .get(self.pos + b.len())
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                return false;
            }
            true
        }
        fn eat(&mut self, s: &str) -> bool {
            if self.starts_with(s) {
                self.pos += s.len();
                true
            } else {
                false
            }
        }
        fn read_ident(&mut self) -> Option<String> {
            self.skip_ws();
            let b = *self.src.get(self.pos)?;
            if !(b.is_ascii_alphabetic() || b == b'_') {
                return None;
            }
            let start = self.pos;
            while self.pos < self.src.len()
                && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
            {
                self.pos += 1;
            }
            std::str::from_utf8(&self.src[start..self.pos])
                .ok()
                .map(str::to_string)
        }
        fn record_var(&mut self, name: &str) {
            if !self.vars.iter().any(|v| v == name) {
                self.vars.push(name.to_string());
            }
        }
        fn skip_optional_type_ann(&mut self) {
            if self.eat(":") {
                let _ = self.read_ident();
                if self.eat("<") {
                    let mut d = 1;
                    while self.pos < self.src.len() && d > 0 {
                        match self.src[self.pos] {
                            b'<' => d += 1,
                            b'>' => d -= 1,
                            _ => {}
                        }
                        self.pos += 1;
                    }
                }
            }
        }
        fn parse_block(&mut self) -> Option<Vec<WgslStmt>> {
            if !self.eat("{") {
                return None;
            }
            let mut stmts = Vec::new();
            while self.peek().is_some() && !self.eat("}") {
                if self.eat(";") {
                    continue;
                }
                stmts.push(self.parse_stmt()?);
            }
            Some(stmts)
        }
        fn parse_stmt(&mut self) -> Option<WgslStmt> {
            if self.eat("return") {
                let _ = self.eat(";");
                return Some(WgslStmt::Return);
            }
            if self.eat("break") {
                let _ = self.eat(";");
                return Some(WgslStmt::Break);
            }
            if self.eat("continue") {
                let _ = self.eat(";");
                return Some(WgslStmt::Continue);
            }
            if self.eat("if") {
                let had_paren = self.eat("(");
                let cond = self.parse_expr()?;
                if had_paren {
                    let _ = self.eat(")");
                }
                let then_body = self.parse_block()?;
                let else_body = if self.eat("else") {
                    if self.starts_with("if") {
                        vec![self.parse_stmt()?]
                    } else {
                        self.parse_block()?
                    }
                } else {
                    Vec::new()
                };
                return Some(WgslStmt::If {
                    cond,
                    then_body,
                    else_body,
                });
            }
            if self.eat("while") {
                let had_paren = self.eat("(");
                let cond = self.parse_expr()?;
                if had_paren {
                    let _ = self.eat(")");
                }
                let body = self.parse_block()?;
                return Some(WgslStmt::Loop {
                    init: None,
                    cond,
                    step: None,
                    body,
                });
            }
            if self.eat("for") {
                let _ = self.eat("(");
                let init = if self.eat(";") {
                    None
                } else {
                    let s = self.parse_simple_stmt()?;
                    let _ = self.eat(";");
                    Some(Box::new(s))
                };
                let cond = if self.peek() == Some(b';') {
                    WgslExpr::Const(1.0)
                } else {
                    self.parse_expr()?
                };
                let _ = self.eat(";");
                let step = if self.peek() == Some(b')') {
                    None
                } else {
                    Some(Box::new(self.parse_simple_stmt()?))
                };
                let _ = self.eat(")");
                let body = self.parse_block()?;
                return Some(WgslStmt::Loop {
                    init,
                    cond,
                    step,
                    body,
                });
            }
            let s = self.parse_simple_stmt()?;
            let _ = self.eat(";");
            Some(s)
        }
        fn parse_simple_stmt(&mut self) -> Option<WgslStmt> {
            if self.eat("let") || self.eat("var") {
                let name = self.read_ident()?;
                self.skip_optional_type_ann();
                if !self.eat("=") {
                    self.record_var(&name);
                    return Some(WgslStmt::AssignVar(name, WgslExpr::Const(0.0)));
                }
                let rhs = self.parse_expr()?;
                self.record_var(&name);
                return Some(WgslStmt::AssignVar(name, rhs));
            }
            let name = self.read_ident()?;
            if self.eat("[") {
                let idx = self.parse_expr()?;
                let _ = self.eat("]");
                let bi = *self.bindings.get(&name)?;
                let compound = if self.eat("+=") {
                    Some(WgslBinOp::Add)
                } else if self.eat("-=") {
                    Some(WgslBinOp::Sub)
                } else if self.eat("*=") {
                    Some(WgslBinOp::Mul)
                } else if self.eat("/=") {
                    Some(WgslBinOp::Div)
                } else {
                    if !self.eat("=") {
                        return None;
                    }
                    None
                };
                let rhs = self.parse_expr()?;
                let val = if let Some(op) = compound {
                    WgslExpr::Bin(
                        op,
                        Box::new(WgslExpr::BufLoad(bi, Box::new(idx.clone()))),
                        Box::new(rhs),
                    )
                } else {
                    rhs
                };
                return Some(WgslStmt::StoreBuf(bi, idx, val));
            }
            if self.eat("++") {
                self.record_var(&name);
                return Some(WgslStmt::AssignVar(
                    name.clone(),
                    WgslExpr::Bin(
                        WgslBinOp::Add,
                        Box::new(WgslExpr::Var(name)),
                        Box::new(WgslExpr::Const(1.0)),
                    ),
                ));
            }
            let compound = if self.eat("+=") {
                Some(WgslBinOp::Add)
            } else if self.eat("-=") {
                Some(WgslBinOp::Sub)
            } else if self.eat("*=") {
                Some(WgslBinOp::Mul)
            } else if self.eat("/=") {
                Some(WgslBinOp::Div)
            } else {
                if !self.eat("=") {
                    return None;
                }
                None
            };
            let rhs = self.parse_expr()?;
            self.record_var(&name);
            let val = if let Some(op) = compound {
                WgslExpr::Bin(op, Box::new(WgslExpr::Var(name.clone())), Box::new(rhs))
            } else {
                rhs
            };
            Some(WgslStmt::AssignVar(name, val))
        }
        fn parse_expr(&mut self) -> Option<WgslExpr> {
            self.parse_or()
        }
        fn parse_or(&mut self) -> Option<WgslExpr> {
            let mut lhs = self.parse_and()?;
            while self.eat("||") {
                let rhs = self.parse_and()?;
                lhs = WgslExpr::Bin(WgslBinOp::Or, Box::new(lhs), Box::new(rhs));
            }
            Some(lhs)
        }
        fn parse_and(&mut self) -> Option<WgslExpr> {
            let mut lhs = self.parse_cmp()?;
            while self.eat("&&") {
                let rhs = self.parse_cmp()?;
                lhs = WgslExpr::Bin(WgslBinOp::And, Box::new(lhs), Box::new(rhs));
            }
            Some(lhs)
        }
        fn parse_cmp(&mut self) -> Option<WgslExpr> {
            let mut lhs = self.parse_add()?;
            loop {
                let op = if self.eat("==") {
                    WgslBinOp::Eq
                } else if self.eat("!=") {
                    WgslBinOp::Ne
                } else if self.eat("<=") {
                    WgslBinOp::Le
                } else if self.eat(">=") {
                    WgslBinOp::Ge
                } else if self.eat("<") {
                    WgslBinOp::Lt
                } else if self.eat(">") {
                    WgslBinOp::Gt
                } else {
                    break;
                };
                let rhs = self.parse_add()?;
                lhs = WgslExpr::Bin(op, Box::new(lhs), Box::new(rhs));
            }
            Some(lhs)
        }
        fn parse_add(&mut self) -> Option<WgslExpr> {
            let mut lhs = self.parse_mul()?;
            loop {
                if self.eat("+") {
                    let rhs = self.parse_mul()?;
                    lhs = WgslExpr::Bin(WgslBinOp::Add, Box::new(lhs), Box::new(rhs));
                } else if self.eat("-") {
                    let rhs = self.parse_mul()?;
                    lhs = WgslExpr::Bin(WgslBinOp::Sub, Box::new(lhs), Box::new(rhs));
                } else {
                    break;
                }
            }
            Some(lhs)
        }
        fn parse_mul(&mut self) -> Option<WgslExpr> {
            let mut lhs = self.parse_unary()?;
            loop {
                if self.eat("*") {
                    let rhs = self.parse_unary()?;
                    lhs = WgslExpr::Bin(WgslBinOp::Mul, Box::new(lhs), Box::new(rhs));
                } else if self.eat("/") {
                    let rhs = self.parse_unary()?;
                    lhs = WgslExpr::Bin(WgslBinOp::Div, Box::new(lhs), Box::new(rhs));
                } else if self.eat("%") {
                    let rhs = self.parse_unary()?;
                    lhs = WgslExpr::Bin(WgslBinOp::Rem, Box::new(lhs), Box::new(rhs));
                } else {
                    break;
                }
            }
            Some(lhs)
        }
        fn parse_unary(&mut self) -> Option<WgslExpr> {
            if self.eat("-") {
                return Some(WgslExpr::Neg(Box::new(self.parse_unary()?)));
            }
            if self.eat("!") {
                return Some(WgslExpr::Not(Box::new(self.parse_unary()?)));
            }
            self.parse_primary()
        }
        fn parse_primary(&mut self) -> Option<WgslExpr> {
            let b = self.peek()?;
            if b == b'(' {
                self.pos += 1;
                let e = self.parse_expr()?;
                let _ = self.eat(")");
                return Some(e);
            }
            if b.is_ascii_digit() || b == b'.' {
                let start = self.pos;
                while self.pos < self.src.len()
                    && (self.src[self.pos].is_ascii_digit()
                        || matches!(self.src[self.pos], b'.' | b'e' | b'E' | b'f' | b'u' | b'i'))
                {
                    if matches!(self.src[self.pos], b'e' | b'E')
                        && self.pos + 1 < self.src.len()
                        && matches!(self.src[self.pos + 1], b'+' | b'-')
                    {
                        self.pos += 2;
                        continue;
                    }
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.src[start..self.pos])
                    .ok()?
                    .trim_end_matches(['f', 'u', 'i']);
                return Some(WgslExpr::Const(s.parse::<f32>().ok()?));
            }
            let ident = self.read_ident()?;
            // Builtin `gid.x / gid.y / gid.z` or `global_invocation_id.x`
            if self.eat(".") {
                let fld = self.read_ident()?;
                if ident == "gid" || ident == "global_invocation_id" {
                    return match fld.as_str() {
                        "x" => Some(WgslExpr::Gid(0)),
                        "y" => Some(WgslExpr::Gid(1)),
                        "z" => Some(WgslExpr::Gid(2)),
                        _ => None,
                    };
                }
                if (ident == "u" || ident == "params")
                    && let Some(num_s) = fld.strip_prefix('f').or_else(|| fld.strip_prefix('u'))
                    && let Ok(k) = num_s.parse::<u32>()
                {
                    self.uses_uniforms = true;
                    return if fld.starts_with('u') {
                        Some(WgslExpr::UniformU32(k))
                    } else {
                        Some(WgslExpr::UniformF32(k))
                    };
                }
                return None;
            }
            // Indexed access `u[k]` (f32 uniform), `ui[k]` (u32 uniform), or `buf[idx_expr]`
            if self.eat("[") {
                let idx_e = self.parse_expr()?;
                let _ = self.eat("]");
                if ident == "u"
                    && let WgslExpr::Const(c) = idx_e
                {
                    self.uses_uniforms = true;
                    return Some(WgslExpr::UniformF32(c.max(0.0) as u32));
                }
                if ident == "ui"
                    && let WgslExpr::Const(c) = idx_e
                {
                    self.uses_uniforms = true;
                    return Some(WgslExpr::UniformU32(c.max(0.0) as u32));
                }
                let bi = *self.bindings.get(&ident)?;
                return Some(WgslExpr::BufLoad(bi, Box::new(idx_e)));
            }
            // Function call `fn(a0[, a1[, a2]])`
            if self.eat("(") {
                let mut args = Vec::new();
                if !self.eat(")") {
                    loop {
                        args.push(self.parse_expr()?);
                        if !self.eat(",") {
                            let _ = self.eat(")");
                            break;
                        }
                    }
                }
                return match (ident.as_str(), args.len()) {
                    ("abs", 1) => Some(WgslExpr::Call1(WgslFn1::Abs, Box::new(args.pop()?))),
                    ("sqrt", 1) => Some(WgslExpr::Call1(WgslFn1::Sqrt, Box::new(args.pop()?))),
                    ("relu", 1) => Some(WgslExpr::Call1(WgslFn1::Relu, Box::new(args.pop()?))),
                    ("exp", 1) => Some(WgslExpr::Call1(WgslFn1::Exp, Box::new(args.pop()?))),
                    ("log", 1) => Some(WgslExpr::Call1(WgslFn1::Log, Box::new(args.pop()?))),
                    ("sin", 1) => Some(WgslExpr::Call1(WgslFn1::Sin, Box::new(args.pop()?))),
                    ("cos", 1) => Some(WgslExpr::Call1(WgslFn1::Cos, Box::new(args.pop()?))),
                    ("floor", 1) => Some(WgslExpr::Call1(WgslFn1::Floor, Box::new(args.pop()?))),
                    ("f32" | "u32" | "i32", 1) => args.pop(),
                    ("max", 2) => {
                        let b = args.pop()?;
                        let a = args.pop()?;
                        Some(WgslExpr::Call2(WgslFn2::Max, Box::new(a), Box::new(b)))
                    }
                    ("min", 2) => {
                        let b = args.pop()?;
                        let a = args.pop()?;
                        Some(WgslExpr::Call2(WgslFn2::Min, Box::new(a), Box::new(b)))
                    }
                    ("fma", 3) => {
                        let c = args.pop()?;
                        let b = args.pop()?;
                        let a = args.pop()?;
                        Some(WgslExpr::Bin(
                            WgslBinOp::Add,
                            Box::new(WgslExpr::Bin(WgslBinOp::Mul, Box::new(a), Box::new(b))),
                            Box::new(c),
                        ))
                    }
                    ("clamp", 3) => {
                        let hi = args.pop()?;
                        let lo = args.pop()?;
                        let x = args.pop()?;
                        Some(WgslExpr::Call2(
                            WgslFn2::Min,
                            Box::new(WgslExpr::Call2(WgslFn2::Max, Box::new(x), Box::new(lo))),
                            Box::new(hi),
                        ))
                    }
                    ("select", 3) => {
                        let cond = args.pop()?;
                        let t = args.pop()?;
                        let f = args.pop()?;
                        Some(WgslExpr::Select(Box::new(f), Box::new(t), Box::new(cond)))
                    }
                    _ => None,
                };
            }
            Some(WgslExpr::Var(ident))
        }
    }

    pub(super) fn parse_wgsl_kernel(src: &str) -> Option<ParsedWgslKernel> {
        let mut bindings: HashMap<String, usize> = HashMap::new();
        let mut max_binding = 2usize;
        let mut wg_size = [64u32, 1, 1];
        for line in src.lines() {
            let t = line.trim();
            if let Some(pos) = t.find("@workgroup_size(")
                && let Some(end) = t[pos + 16..].find(')')
            {
                let parts: Vec<u32> = t[pos + 16..pos + 16 + end]
                    .split(',')
                    .filter_map(|p| p.trim().parse::<u32>().ok())
                    .collect();
                if let Some(&wx) = parts.first() {
                    wg_size[0] = wx.clamp(1, 256);
                }
                if let Some(&wy) = parts.get(1) {
                    wg_size[1] = wy.clamp(1, 64);
                }
                if let Some(&wz) = parts.get(2) {
                    wg_size[2] = wz.clamp(1, 64);
                }
            }
            if let Some(pos) = t.find("@binding(")
                && let Some(end) = t[pos + 9..].find(')')
                && let Ok(bind_idx) = t[pos + 9..pos + 9 + end].trim().parse::<usize>()
                && bind_idx < 8
                && let Some(vp) = t.find("var<")
                && let Some(gt) = t[vp..].find('>')
            {
                let after = t[vp + gt + 1..].trim();
                let name = after
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() {
                    bindings.insert(name.to_string(), bind_idx);
                    if bind_idx > max_binding {
                        max_binding = bind_idx;
                    }
                }
            }
        }
        bindings.entry("out".to_string()).or_insert(0);
        bindings.entry("a".to_string()).or_insert(1);
        bindings.entry("b".to_string()).or_insert(2);

        let b0 = src.find('{')?;
        let b1 = src.rfind('}')?;
        if b1 <= b0 {
            return None;
        }
        let body_src = &src[b0..=b1];
        let mut p = WgslParser {
            src: body_src.as_bytes(),
            pos: 0,
            bindings,
            vars: Vec::new(),
            uses_uniforms: false,
        };
        let stmts = p.parse_block()?;
        if stmts.is_empty() {
            return None;
        }
        Some(ParsedWgslKernel {
            wg_size,
            num_bindings: (max_binding + 1).clamp(3, 8),
            uses_uniforms: p.uses_uniforms,
            stmts,
            var_names: p.vars,
        })
    }
}

// ============================================================================
// 2. Zero-Dependency Dynamic Vulkan 1.1+ Compute Backend (`dlopen`)
// ============================================================================

#[cfg(unix)]
mod vk_backend {
    use super::*;

    type VkResult = i32;
    type VkHandle = *mut c_void;
    type VkNonDispHandle = u64;

    const VK_SUCCESS: VkResult = 0;
    const VK_STRUCTURE_TYPE_APPLICATION_INFO: u32 = 0;
    const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: u32 = 1;
    const VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO: u32 = 2;
    const VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO: u32 = 3;
    const VK_STRUCTURE_TYPE_SUBMIT_INFO: u32 = 4;
    const VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO: u32 = 5;
    const VK_STRUCTURE_TYPE_FENCE_CREATE_INFO: u32 = 8;
    const VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO: u32 = 12;
    const VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO: u32 = 16;
    const VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO: u32 = 18;
    const VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO: u32 = 29;
    const VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO: u32 = 30;
    const VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO: u32 = 32;
    const VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO: u32 = 33;
    const VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO: u32 = 34;
    const VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET: u32 = 35;
    const VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO: u32 = 39;
    const VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO: u32 = 40;
    const VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO: u32 = 42;

    const VK_QUEUE_COMPUTE_BIT: u32 = 0x2;
    const VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT: u32 = 0x2;
    const VK_MEMORY_PROPERTY_HOST_COHERENT_BIT: u32 = 0x4;
    const VK_BUFFER_USAGE_STORAGE_BUFFER_BIT: u32 = 0x20;
    const VK_DESCRIPTOR_TYPE_STORAGE_BUFFER: u32 = 7;
    const VK_SHADER_STAGE_COMPUTE_BIT: u32 = 0x20;
    const VK_PIPELINE_BIND_POINT_COMPUTE: u32 = 1;
    const VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT: u32 = 0x2;
    const VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT: u32 = 0x1;

    #[repr(C)]
    struct VkApplicationInfo {
        s_type: u32,
        p_next: *const c_void,
        p_application_name: *const c_char,
        application_version: u32,
        p_engine_name: *const c_char,
        engine_version: u32,
        api_version: u32,
    }
    #[repr(C)]
    struct VkInstanceCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        p_application_info: *const VkApplicationInfo,
        enabled_layer_count: u32,
        pp_enabled_layer_names: *const *const c_char,
        enabled_extension_count: u32,
        pp_enabled_extension_names: *const *const c_char,
    }
    #[repr(C)]
    struct VkPhysicalDeviceProperties {
        api_version: u32,
        driver_version: u32,
        vendor_id: u32,
        device_id: u32,
        device_type: u32, // 1=integrated, 2=discrete, 3=virtual, 4=cpu
        device_name: [c_char; 256],
        pipeline_cache_uuid: [u8; 16],
        _rest: [u8; 1024],
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VkQueueFamilyProperties {
        queue_flags: u32,
        queue_count: u32,
        timestamp_valid_bits: u32,
        min_image_transfer_granularity: [u32; 3],
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VkMemoryType {
        property_flags: u32,
        heap_index: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VkMemoryHeap {
        size: u64,
        flags: u32,
    }
    #[repr(C)]
    struct VkPhysicalDeviceMemoryProperties {
        memory_type_count: u32,
        memory_types: [VkMemoryType; 32],
        memory_heap_count: u32,
        memory_heaps: [VkMemoryHeap; 16],
    }
    #[repr(C)]
    struct VkDeviceQueueCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        queue_family_index: u32,
        queue_count: u32,
        p_queue_priorities: *const f32,
    }
    #[repr(C)]
    struct VkDeviceCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        queue_create_info_count: u32,
        p_queue_create_infos: *const VkDeviceQueueCreateInfo,
        enabled_layer_count: u32,
        pp_enabled_layer_names: *const *const c_char,
        enabled_extension_count: u32,
        pp_enabled_extension_names: *const *const c_char,
        p_enabled_features: *const c_void,
    }
    #[repr(C)]
    struct VkBufferCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        size: u64,
        usage: u32,
        sharing_mode: u32,
        queue_family_index_count: u32,
        p_queue_family_indices: *const u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct VkMemoryRequirements {
        size: u64,
        alignment: u64,
        memory_type_bits: u32,
    }
    #[repr(C)]
    struct VkMemoryAllocateInfo {
        s_type: u32,
        p_next: *const c_void,
        allocation_size: u64,
        memory_type_index: u32,
    }
    #[repr(C)]
    struct VkShaderModuleCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        code_size: usize,
        p_code: *const u32,
    }
    #[repr(C)]
    struct VkDescriptorSetLayoutBinding {
        binding: u32,
        descriptor_type: u32,
        descriptor_count: u32,
        stage_flags: u32,
        p_immutable_samplers: *const VkNonDispHandle,
    }
    #[repr(C)]
    struct VkDescriptorSetLayoutCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        binding_count: u32,
        p_bindings: *const VkDescriptorSetLayoutBinding,
    }
    #[repr(C)]
    struct VkPushConstantRange {
        stage_flags: u32,
        offset: u32,
        size: u32,
    }
    #[repr(C)]
    struct VkPipelineLayoutCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        set_layout_count: u32,
        p_set_layouts: *const VkNonDispHandle,
        push_constant_range_count: u32,
        p_push_constant_ranges: *const VkPushConstantRange,
    }
    #[repr(C)]
    struct VkPipelineShaderStageCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        stage: u32,
        module: VkNonDispHandle,
        p_name: *const c_char,
        p_specialization_info: *const c_void,
    }
    #[repr(C)]
    struct VkComputePipelineCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        stage: VkPipelineShaderStageCreateInfo,
        layout: VkNonDispHandle,
        base_pipeline_handle: VkNonDispHandle,
        base_pipeline_index: i32,
    }
    #[repr(C)]
    struct VkDescriptorPoolSize {
        ty: u32,
        descriptor_count: u32,
    }
    #[repr(C)]
    struct VkDescriptorPoolCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        max_sets: u32,
        pool_size_count: u32,
        p_pool_sizes: *const VkDescriptorPoolSize,
    }
    #[repr(C)]
    struct VkDescriptorSetAllocateInfo {
        s_type: u32,
        p_next: *const c_void,
        descriptor_pool: VkNonDispHandle,
        descriptor_set_count: u32,
        p_set_layouts: *const VkNonDispHandle,
    }
    #[repr(C)]
    struct VkDescriptorBufferInfo {
        buffer: VkNonDispHandle,
        offset: u64,
        range: u64,
    }
    #[repr(C)]
    struct VkWriteDescriptorSet {
        s_type: u32,
        p_next: *const c_void,
        dst_set: VkNonDispHandle,
        dst_binding: u32,
        dst_array_element: u32,
        descriptor_count: u32,
        descriptor_type: u32,
        p_image_info: *const c_void,
        p_buffer_info: *const VkDescriptorBufferInfo,
        p_texel_buffer_view: *const VkNonDispHandle,
    }
    #[repr(C)]
    struct VkCommandPoolCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        queue_family_index: u32,
    }
    #[repr(C)]
    struct VkCommandBufferAllocateInfo {
        s_type: u32,
        p_next: *const c_void,
        command_pool: VkNonDispHandle,
        level: u32,
        command_buffer_count: u32,
    }
    #[repr(C)]
    struct VkCommandBufferBeginInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        p_inheritance_info: *const c_void,
    }
    #[repr(C)]
    struct VkSubmitInfo {
        s_type: u32,
        p_next: *const c_void,
        wait_semaphore_count: u32,
        p_wait_semaphores: *const VkNonDispHandle,
        p_wait_dst_stage_mask: *const u32,
        command_buffer_count: u32,
        p_command_buffers: *const VkHandle,
        signal_semaphore_count: u32,
        p_signal_semaphores: *const VkNonDispHandle,
    }
    #[repr(C)]
    struct VkFenceCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
    }

    #[cfg(unix)]
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    type FnGetInstanceProcAddr =
        unsafe extern "C" fn(VkHandle, *const c_char) -> Option<unsafe extern "C" fn()>;

    pub(super) struct VkBuffer {
        pub(super) buffer: VkNonDispHandle,
        pub(super) memory: VkNonDispHandle,
        pub(super) mapped: *mut u8,
        pub(super) len: usize,
    }

    // SAFETY: Access to Vulkan buffers is serialized under the device `Mutex`.
    unsafe impl Send for VkBuffer {}
    unsafe impl Sync for VkBuffer {}

    pub(super) struct VkDeviceCtx {
        _lib: *mut c_void,
        instance: VkHandle,
        device: VkHandle,
        queue: VkHandle,
        cmd_pool: VkNonDispHandle,
        cmd_buf: VkHandle,
        fence: VkNonDispHandle,
        desc_set_layout: VkNonDispHandle,
        pipeline_layout: VkNonDispHandle,
        desc_pool: VkNonDispHandle,
        desc_set: VkNonDispHandle,
        mem_props: VkPhysicalDeviceMemoryProperties,
        pub(super) device_name: String,
        pub(super) is_hardware: bool,
        pub(super) p_matmul: VkNonDispHandle,
        pub(super) p_dot_batch: VkNonDispHandle,
        pub(super) p_axpy: VkNonDispHandle,
        pub(super) p_elementwise: VkNonDispHandle,
        // Function pointers
        vk_destroy_device: unsafe extern "C" fn(VkHandle, *const c_void),
        vk_destroy_instance: unsafe extern "C" fn(VkHandle, *const c_void),
        vk_create_buffer: unsafe extern "C" fn(
            VkHandle,
            *const VkBufferCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
        vk_destroy_buffer: unsafe extern "C" fn(VkHandle, VkNonDispHandle, *const c_void),
        vk_get_buffer_mem_req:
            unsafe extern "C" fn(VkHandle, VkNonDispHandle, *mut VkMemoryRequirements),
        vk_allocate_memory: unsafe extern "C" fn(
            VkHandle,
            *const VkMemoryAllocateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
        vk_free_memory: unsafe extern "C" fn(VkHandle, VkNonDispHandle, *const c_void),
        vk_bind_buffer_memory:
            unsafe extern "C" fn(VkHandle, VkNonDispHandle, VkNonDispHandle, u64) -> VkResult,
        vk_map_memory: unsafe extern "C" fn(
            VkHandle,
            VkNonDispHandle,
            u64,
            u64,
            u32,
            *mut *mut c_void,
        ) -> VkResult,
        vk_unmap_memory: unsafe extern "C" fn(VkHandle, VkNonDispHandle),
        vk_create_shader_module: unsafe extern "C" fn(
            VkHandle,
            *const VkShaderModuleCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
        vk_destroy_shader_module: unsafe extern "C" fn(VkHandle, VkNonDispHandle, *const c_void),
        vk_create_compute_pipelines: unsafe extern "C" fn(
            VkHandle,
            VkNonDispHandle,
            u32,
            *const VkComputePipelineCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
        vk_destroy_pipeline: unsafe extern "C" fn(VkHandle, VkNonDispHandle, *const c_void),
        vk_update_descriptor_sets:
            unsafe extern "C" fn(VkHandle, u32, *const VkWriteDescriptorSet, u32, *const c_void),
        vk_reset_command_buffer: unsafe extern "C" fn(VkHandle, u32) -> VkResult,
        vk_begin_command_buffer:
            unsafe extern "C" fn(VkHandle, *const VkCommandBufferBeginInfo) -> VkResult,
        vk_end_command_buffer: unsafe extern "C" fn(VkHandle) -> VkResult,
        vk_cmd_bind_pipeline: unsafe extern "C" fn(VkHandle, u32, VkNonDispHandle),
        vk_cmd_bind_descriptor_sets: unsafe extern "C" fn(
            VkHandle,
            u32,
            VkNonDispHandle,
            u32,
            u32,
            *const VkNonDispHandle,
            u32,
            *const u32,
        ),
        vk_cmd_push_constants:
            unsafe extern "C" fn(VkHandle, VkNonDispHandle, u32, u32, u32, *const c_void),
        vk_cmd_dispatch: unsafe extern "C" fn(VkHandle, u32, u32, u32),
        vk_queue_submit:
            unsafe extern "C" fn(VkHandle, u32, *const VkSubmitInfo, VkNonDispHandle) -> VkResult,
        vk_wait_for_fences:
            unsafe extern "C" fn(VkHandle, u32, *const VkNonDispHandle, u32, u64) -> VkResult,
        vk_reset_fences: unsafe extern "C" fn(VkHandle, u32, *const VkNonDispHandle) -> VkResult,
    }

    // SAFETY: Serialized behind `Mutex<VkDeviceCtx>`.
    unsafe impl Send for VkDeviceCtx {}
    unsafe impl Sync for VkDeviceCtx {}

    fn vulkan_lib_candidates() -> Vec<String> {
        let mut candidates: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("TEKTITE_VULKAN_LIB")
            && !p.is_empty()
        {
            candidates.push(p);
        }
        #[cfg(target_os = "macos")]
        {
            candidates.push("libvulkan.1.dylib".to_string());
            candidates.push("libMoltenVK.dylib".to_string());
            candidates.push("/opt/homebrew/lib/libvulkan.1.dylib".to_string());
            candidates.push("/usr/local/lib/libvulkan.1.dylib".to_string());
        }
        #[cfg(not(target_os = "macos"))]
        {
            candidates.push("libvulkan.so.1".to_string());
            candidates.push("/run/opengl-driver/lib/libvulkan.so.1".to_string());
            // Discover Nix store vulkan-loader if present on NixOS headless hosts;
            // collect all matches and sort newest version first because some store paths
            // may be 32-bit or built without /run/opengl-driver ICD search paths.
            if let Ok(rd) = std::fs::read_dir("/nix/store") {
                let mut nix_hits: Vec<(String, String)> = Vec::new();
                for ent in rd.flatten() {
                    let name = ent.file_name();
                    let s = name.to_string_lossy();
                    if s.contains("vulkan-loader") && !s.ends_with(".drv") {
                        let p = ent.path().join("lib/libvulkan.so.1");
                        if p.is_file() {
                            // Extract suffix after first '-' for version-descending sort
                            let ver = s.split_once('-').map_or("", |(_, v)| v).to_string();
                            nix_hits.push((ver, p.to_string_lossy().into_owned()));
                        }
                    }
                }
                nix_hits.sort_by(|a, b| b.0.cmp(&a.0));
                for (_, p) in nix_hits {
                    candidates.push(p);
                }
            }
        }
        candidates
    }

    unsafe fn load_sym<T>(gipa: FnGetInstanceProcAddr, inst: VkHandle, name: &[u8]) -> Option<T> {
        let p = unsafe { gipa(inst, name.as_ptr().cast()) }?;
        Some(unsafe { std::mem::transmute_copy::<unsafe extern "C" fn(), T>(&p) })
    }

    impl VkDeviceCtx {
        pub(super) fn try_init(allow_software: bool) -> Option<Self> {
            for cand in vulkan_lib_candidates() {
                if let Ok(cs) = CString::new(cand) {
                    // SAFETY: Standard POSIX `dlopen(path, RTLD_LAZY | RTLD_LOCAL)`.
                    let lib = unsafe { dlopen(cs.as_ptr(), 1) };
                    if !lib.is_null()
                        && let Some(ctx) = Self::try_init_with_lib(lib, allow_software)
                    {
                        return Some(ctx);
                    }
                }
            }
            None
        }

        fn try_init_with_lib(lib: *mut c_void, allow_software: bool) -> Option<Self> {
            let gipa_ptr = unsafe { dlsym(lib, c"vkGetInstanceProcAddr".as_ptr()) };
            if gipa_ptr.is_null() {
                return None;
            }
            let gipa: FnGetInstanceProcAddr = unsafe { std::mem::transmute(gipa_ptr) };

            let vk_create_instance: unsafe extern "C" fn(
                *const VkInstanceCreateInfo,
                *const c_void,
                *mut VkHandle,
            ) -> VkResult = unsafe { load_sym(gipa, std::ptr::null_mut(), b"vkCreateInstance\0") }?;

            let app_info = VkApplicationInfo {
                s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
                p_next: std::ptr::null(),
                p_application_name: c"tektite".as_ptr(),
                application_version: 1,
                p_engine_name: c"tektite-gpu".as_ptr(),
                engine_version: 1,
                api_version: (1 << 22) | (1 << 12), // Vulkan 1.1
            };
            let inst_ci = VkInstanceCreateInfo {
                s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                p_application_info: &app_info,
                enabled_layer_count: 0,
                pp_enabled_layer_names: std::ptr::null(),
                enabled_extension_count: 0,
                pp_enabled_extension_names: std::ptr::null(),
            };
            let mut instance: VkHandle = std::ptr::null_mut();
            if unsafe { vk_create_instance(&inst_ci, std::ptr::null(), &mut instance) }
                != VK_SUCCESS
                || instance.is_null()
            {
                return None;
            }

            let vk_destroy_instance: unsafe extern "C" fn(VkHandle, *const c_void) =
                unsafe { load_sym(gipa, instance, b"vkDestroyInstance\0") }?;
            let vk_enum_phys: unsafe extern "C" fn(VkHandle, *mut u32, *mut VkHandle) -> VkResult =
                unsafe { load_sym(gipa, instance, b"vkEnumeratePhysicalDevices\0") }?;
            let vk_get_props: unsafe extern "C" fn(VkHandle, *mut VkPhysicalDeviceProperties) =
                unsafe { load_sym(gipa, instance, b"vkGetPhysicalDeviceProperties\0") }?;
            let vk_get_mem_props: unsafe extern "C" fn(
                VkHandle,
                *mut VkPhysicalDeviceMemoryProperties,
            ) = unsafe { load_sym(gipa, instance, b"vkGetPhysicalDeviceMemoryProperties\0") }?;
            let vk_get_qf: unsafe extern "C" fn(VkHandle, *mut u32, *mut VkQueueFamilyProperties) =
                unsafe {
                    load_sym(
                        gipa,
                        instance,
                        b"vkGetPhysicalDeviceQueueFamilyProperties\0",
                    )
                }?;
            let vk_create_device: unsafe extern "C" fn(
                VkHandle,
                *const VkDeviceCreateInfo,
                *const c_void,
                *mut VkHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkCreateDevice\0") }?;

            let mut count = 0u32;
            if unsafe { vk_enum_phys(instance, &mut count, std::ptr::null_mut()) } != VK_SUCCESS
                || count == 0
            {
                unsafe { vk_destroy_instance(instance, std::ptr::null()) };
                return None;
            }
            let mut phys_list = vec![std::ptr::null_mut(); count as usize];
            if unsafe { vk_enum_phys(instance, &mut count, phys_list.as_mut_ptr()) } != VK_SUCCESS {
                unsafe { vk_destroy_instance(instance, std::ptr::null()) };
                return None;
            }

            // Pick best physical device: Discrete (2) > Integrated (1) > Virtual (3) > CPU (4)
            let mut best: Option<(i32, VkHandle, u32, String, bool)> = None;
            for pd in phys_list {
                let mut props: VkPhysicalDeviceProperties = unsafe { std::mem::zeroed() };
                unsafe { vk_get_props(pd, &mut props) };
                let is_hw = matches!(props.device_type, 1..=3);
                if !is_hw && !allow_software {
                    continue;
                }
                let mut qfc = 0u32;
                unsafe { vk_get_qf(pd, &mut qfc, std::ptr::null_mut()) };
                if qfc == 0 {
                    continue;
                }
                let mut qfs = vec![VkQueueFamilyProperties::default(); qfc as usize];
                unsafe { vk_get_qf(pd, &mut qfc, qfs.as_mut_ptr()) };
                let Some(qfi) = qfs
                    .iter()
                    .position(|q| (q.queue_flags & VK_QUEUE_COMPUTE_BIT) != 0 && q.queue_count > 0)
                else {
                    continue;
                };
                let score = match props.device_type {
                    2 => 100,
                    1 => 80,
                    3 => 50,
                    _ => 10,
                };
                let name = unsafe { CStr::from_ptr(props.device_name.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                if best.as_ref().is_none_or(|b| score > b.0) {
                    best = Some((score, pd, qfi as u32, name, is_hw));
                }
            }
            let Some((_, phys, qfi, device_name, is_hardware)) = best else {
                unsafe { vk_destroy_instance(instance, std::ptr::null()) };
                return None;
            };

            let mut mem_props: VkPhysicalDeviceMemoryProperties = unsafe { std::mem::zeroed() };
            unsafe { vk_get_mem_props(phys, &mut mem_props) };

            let prio = 1.0f32;
            let qci = VkDeviceQueueCreateInfo {
                s_type: VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                queue_family_index: qfi,
                queue_count: 1,
                p_queue_priorities: &prio,
            };
            let dci = VkDeviceCreateInfo {
                s_type: VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                queue_create_info_count: 1,
                p_queue_create_infos: &qci,
                enabled_layer_count: 0,
                pp_enabled_layer_names: std::ptr::null(),
                enabled_extension_count: 0,
                pp_enabled_extension_names: std::ptr::null(),
                p_enabled_features: std::ptr::null(),
            };
            let mut device: VkHandle = std::ptr::null_mut();
            if unsafe { vk_create_device(phys, &dci, std::ptr::null(), &mut device) } != VK_SUCCESS
                || device.is_null()
            {
                unsafe { vk_destroy_instance(instance, std::ptr::null()) };
                return None;
            }

            let vk_get_device_queue: unsafe extern "C" fn(VkHandle, u32, u32, *mut VkHandle) =
                unsafe { load_sym(gipa, instance, b"vkGetDeviceQueue\0") }?;
            let vk_create_cmd_pool: unsafe extern "C" fn(
                VkHandle,
                *const VkCommandPoolCreateInfo,
                *const c_void,
                *mut VkNonDispHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkCreateCommandPool\0") }?;
            let vk_alloc_cmd_bufs: unsafe extern "C" fn(
                VkHandle,
                *const VkCommandBufferAllocateInfo,
                *mut VkHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkAllocateCommandBuffers\0") }?;
            let vk_create_fence: unsafe extern "C" fn(
                VkHandle,
                *const VkFenceCreateInfo,
                *const c_void,
                *mut VkNonDispHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkCreateFence\0") }?;
            let vk_create_dsl: unsafe extern "C" fn(
                VkHandle,
                *const VkDescriptorSetLayoutCreateInfo,
                *const c_void,
                *mut VkNonDispHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkCreateDescriptorSetLayout\0") }?;
            let vk_create_pl: unsafe extern "C" fn(
                VkHandle,
                *const VkPipelineLayoutCreateInfo,
                *const c_void,
                *mut VkNonDispHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkCreatePipelineLayout\0") }?;
            let vk_create_dp: unsafe extern "C" fn(
                VkHandle,
                *const VkDescriptorPoolCreateInfo,
                *const c_void,
                *mut VkNonDispHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkCreateDescriptorPool\0") }?;
            let vk_alloc_ds: unsafe extern "C" fn(
                VkHandle,
                *const VkDescriptorSetAllocateInfo,
                *mut VkNonDispHandle,
            ) -> VkResult = unsafe { load_sym(gipa, instance, b"vkAllocateDescriptorSets\0") }?;

            let mut queue: VkHandle = std::ptr::null_mut();
            unsafe { vk_get_device_queue(device, qfi, 0, &mut queue) };

            let mut cmd_pool: VkNonDispHandle = 0;
            let cpci = VkCommandPoolCreateInfo {
                s_type: VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
                queue_family_index: qfi,
            };
            if unsafe { vk_create_cmd_pool(device, &cpci, std::ptr::null(), &mut cmd_pool) }
                != VK_SUCCESS
            {
                return None;
            }
            let mut cmd_buf: VkHandle = std::ptr::null_mut();
            let cbai = VkCommandBufferAllocateInfo {
                s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                p_next: std::ptr::null(),
                command_pool: cmd_pool,
                level: 0,
                command_buffer_count: 1,
            };
            if unsafe { vk_alloc_cmd_bufs(device, &cbai, &mut cmd_buf) } != VK_SUCCESS {
                return None;
            }
            let mut fence: VkNonDispHandle = 0;
            let fci = VkFenceCreateInfo {
                s_type: VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
            };
            if unsafe { vk_create_fence(device, &fci, std::ptr::null(), &mut fence) } != VK_SUCCESS
            {
                return None;
            }

            // Shared 8-storage-buffer descriptor layout + 128-byte push constants (32 u32/f32 words)
            let bindings: [VkDescriptorSetLayoutBinding; 8] =
                std::array::from_fn(|bi| VkDescriptorSetLayoutBinding {
                    binding: bi as u32,
                    descriptor_type: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                    descriptor_count: 1,
                    stage_flags: VK_SHADER_STAGE_COMPUTE_BIT,
                    p_immutable_samplers: std::ptr::null(),
                });
            let dsl_ci = VkDescriptorSetLayoutCreateInfo {
                s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                binding_count: 8,
                p_bindings: bindings.as_ptr(),
            };
            let mut desc_set_layout: VkNonDispHandle = 0;
            if unsafe { vk_create_dsl(device, &dsl_ci, std::ptr::null(), &mut desc_set_layout) }
                != VK_SUCCESS
            {
                return None;
            }
            let pc_range = VkPushConstantRange {
                stage_flags: VK_SHADER_STAGE_COMPUTE_BIT,
                offset: 0,
                size: 128,
            };
            let pl_ci = VkPipelineLayoutCreateInfo {
                s_type: VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                set_layout_count: 1,
                p_set_layouts: &desc_set_layout,
                push_constant_range_count: 1,
                p_push_constant_ranges: &pc_range,
            };
            let mut pipeline_layout: VkNonDispHandle = 0;
            if unsafe { vk_create_pl(device, &pl_ci, std::ptr::null(), &mut pipeline_layout) }
                != VK_SUCCESS
            {
                return None;
            }
            let pool_size = VkDescriptorPoolSize {
                ty: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                descriptor_count: 8,
            };
            let dp_ci = VkDescriptorPoolCreateInfo {
                s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                max_sets: 1,
                pool_size_count: 1,
                p_pool_sizes: &pool_size,
            };
            let mut desc_pool: VkNonDispHandle = 0;
            if unsafe { vk_create_dp(device, &dp_ci, std::ptr::null(), &mut desc_pool) }
                != VK_SUCCESS
            {
                return None;
            }
            let ds_ai = VkDescriptorSetAllocateInfo {
                s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
                p_next: std::ptr::null(),
                descriptor_pool: desc_pool,
                descriptor_set_count: 1,
                p_set_layouts: &desc_set_layout,
            };
            let mut desc_set: VkNonDispHandle = 0;
            if unsafe { vk_alloc_ds(device, &ds_ai, &mut desc_set) } != VK_SUCCESS {
                return None;
            }

            let mut ctx = Self {
                _lib: lib,
                instance,
                device,
                queue,
                cmd_pool,
                cmd_buf,
                fence,
                desc_set_layout,
                pipeline_layout,
                desc_pool,
                desc_set,
                mem_props,
                device_name,
                is_hardware,
                p_matmul: 0,
                p_dot_batch: 0,
                p_axpy: 0,
                p_elementwise: 0,
                vk_destroy_device: unsafe { load_sym(gipa, instance, b"vkDestroyDevice\0") }?,
                vk_destroy_instance,
                vk_create_buffer: unsafe { load_sym(gipa, instance, b"vkCreateBuffer\0") }?,
                vk_destroy_buffer: unsafe { load_sym(gipa, instance, b"vkDestroyBuffer\0") }?,
                vk_get_buffer_mem_req: unsafe {
                    load_sym(gipa, instance, b"vkGetBufferMemoryRequirements\0")
                }?,
                vk_allocate_memory: unsafe { load_sym(gipa, instance, b"vkAllocateMemory\0") }?,
                vk_free_memory: unsafe { load_sym(gipa, instance, b"vkFreeMemory\0") }?,
                vk_bind_buffer_memory: unsafe {
                    load_sym(gipa, instance, b"vkBindBufferMemory\0")
                }?,
                vk_map_memory: unsafe { load_sym(gipa, instance, b"vkMapMemory\0") }?,
                vk_unmap_memory: unsafe { load_sym(gipa, instance, b"vkUnmapMemory\0") }?,
                vk_create_shader_module: unsafe {
                    load_sym(gipa, instance, b"vkCreateShaderModule\0")
                }?,
                vk_destroy_shader_module: unsafe {
                    load_sym(gipa, instance, b"vkDestroyShaderModule\0")
                }?,
                vk_create_compute_pipelines: unsafe {
                    load_sym(gipa, instance, b"vkCreateComputePipelines\0")
                }?,
                vk_destroy_pipeline: unsafe { load_sym(gipa, instance, b"vkDestroyPipeline\0") }?,
                vk_update_descriptor_sets: unsafe {
                    load_sym(gipa, instance, b"vkUpdateDescriptorSets\0")
                }?,
                vk_reset_command_buffer: unsafe {
                    load_sym(gipa, instance, b"vkResetCommandBuffer\0")
                }?,
                vk_begin_command_buffer: unsafe {
                    load_sym(gipa, instance, b"vkBeginCommandBuffer\0")
                }?,
                vk_end_command_buffer: unsafe {
                    load_sym(gipa, instance, b"vkEndCommandBuffer\0")
                }?,
                vk_cmd_bind_pipeline: unsafe { load_sym(gipa, instance, b"vkCmdBindPipeline\0") }?,
                vk_cmd_bind_descriptor_sets: unsafe {
                    load_sym(gipa, instance, b"vkCmdBindDescriptorSets\0")
                }?,
                vk_cmd_push_constants: unsafe {
                    load_sym(gipa, instance, b"vkCmdPushConstants\0")
                }?,
                vk_cmd_dispatch: unsafe { load_sym(gipa, instance, b"vkCmdDispatch\0") }?,
                vk_queue_submit: unsafe { load_sym(gipa, instance, b"vkQueueSubmit\0") }?,
                vk_wait_for_fences: unsafe { load_sym(gipa, instance, b"vkWaitForFences\0") }?,
                vk_reset_fences: unsafe { load_sym(gipa, instance, b"vkResetFences\0") }?,
            };
            ctx.p_matmul = ctx.create_pipeline(&spirv::emit_matmul_f32())?;
            ctx.p_dot_batch = ctx.create_pipeline(&spirv::emit_dot_batch_f32())?;
            ctx.p_axpy = ctx.create_pipeline(&spirv::emit_axpy_f32())?;
            ctx.p_elementwise = ctx.create_pipeline(&spirv::emit_elementwise_f32())?;
            let _ = (ctx.cmd_pool, ctx.desc_set_layout, ctx.desc_pool);
            Some(ctx)
        }

        fn find_mem_type(&self, type_bits: u32, req_flags: u32) -> Option<u32> {
            (0..self.mem_props.memory_type_count).find(|&i| {
                (type_bits & (1u32 << i)) != 0
                    && (self.mem_props.memory_types[i as usize].property_flags & req_flags)
                        == req_flags
            })
        }

        pub(super) fn create_buffer(&self, byte_len: usize) -> Option<VkBuffer> {
            let alloc_len = byte_len.max(16);
            let bci = VkBufferCreateInfo {
                s_type: VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                size: alloc_len as u64,
                usage: VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                sharing_mode: 0,
                queue_family_index_count: 0,
                p_queue_family_indices: std::ptr::null(),
            };
            let mut buffer: VkNonDispHandle = 0;
            if unsafe { (self.vk_create_buffer)(self.device, &bci, std::ptr::null(), &mut buffer) }
                != VK_SUCCESS
            {
                return None;
            }
            let mut req = VkMemoryRequirements::default();
            unsafe { (self.vk_get_buffer_mem_req)(self.device, buffer, &mut req) };
            let mem_idx = self.find_mem_type(
                req.memory_type_bits,
                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            )?;
            let mai = VkMemoryAllocateInfo {
                s_type: VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                p_next: std::ptr::null(),
                allocation_size: req.size,
                memory_type_index: mem_idx,
            };
            let mut memory: VkNonDispHandle = 0;
            if unsafe {
                (self.vk_allocate_memory)(self.device, &mai, std::ptr::null(), &mut memory)
            } != VK_SUCCESS
            {
                unsafe { (self.vk_destroy_buffer)(self.device, buffer, std::ptr::null()) };
                return None;
            }
            if unsafe { (self.vk_bind_buffer_memory)(self.device, buffer, memory, 0) } != VK_SUCCESS
            {
                unsafe {
                    (self.vk_free_memory)(self.device, memory, std::ptr::null());
                    (self.vk_destroy_buffer)(self.device, buffer, std::ptr::null());
                }
                return None;
            }
            let mut mapped: *mut c_void = std::ptr::null_mut();
            if unsafe { (self.vk_map_memory)(self.device, memory, 0, req.size, 0, &mut mapped) }
                != VK_SUCCESS
                || mapped.is_null()
            {
                unsafe {
                    (self.vk_free_memory)(self.device, memory, std::ptr::null());
                    (self.vk_destroy_buffer)(self.device, buffer, std::ptr::null());
                }
                return None;
            }
            unsafe { std::ptr::write_bytes(mapped.cast::<u8>(), 0, alloc_len) };
            Some(VkBuffer {
                buffer,
                memory,
                mapped: mapped.cast::<u8>(),
                len: byte_len,
            })
        }

        pub(super) fn destroy_buffer(&self, b: VkBuffer) {
            unsafe {
                (self.vk_unmap_memory)(self.device, b.memory);
                (self.vk_destroy_buffer)(self.device, b.buffer, std::ptr::null());
                (self.vk_free_memory)(self.device, b.memory, std::ptr::null());
            }
        }

        pub(super) fn create_pipeline(&self, spv: &[u32]) -> Option<VkNonDispHandle> {
            let smci = VkShaderModuleCreateInfo {
                s_type: VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                code_size: std::mem::size_of_val(spv),
                p_code: spv.as_ptr(),
            };
            let mut sm: VkNonDispHandle = 0;
            if unsafe {
                (self.vk_create_shader_module)(self.device, &smci, std::ptr::null(), &mut sm)
            } != VK_SUCCESS
            {
                return None;
            }
            let cpci = VkComputePipelineCreateInfo {
                s_type: VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                stage: VkPipelineShaderStageCreateInfo {
                    s_type: VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                    p_next: std::ptr::null(),
                    flags: 0,
                    stage: VK_SHADER_STAGE_COMPUTE_BIT,
                    module: sm,
                    p_name: c"main".as_ptr(),
                    p_specialization_info: std::ptr::null(),
                },
                layout: self.pipeline_layout,
                base_pipeline_handle: 0,
                base_pipeline_index: -1,
            };
            let mut pipe: VkNonDispHandle = 0;
            let rc = unsafe {
                (self.vk_create_compute_pipelines)(
                    self.device,
                    0,
                    1,
                    &cpci,
                    std::ptr::null(),
                    &mut pipe,
                )
            };
            unsafe { (self.vk_destroy_shader_module)(self.device, sm, std::ptr::null()) };
            if rc != VK_SUCCESS { None } else { Some(pipe) }
        }

        pub(super) fn destroy_pipeline(&self, pipe: VkNonDispHandle) {
            if pipe != 0 {
                unsafe { (self.vk_destroy_pipeline)(self.device, pipe, std::ptr::null()) };
            }
        }

        #[allow(clippy::too_many_arguments)]
        pub(super) fn dispatch(
            &self,
            pipeline: VkNonDispHandle,
            b0: &VkBuffer,
            b1: &VkBuffer,
            b2: &VkBuffer,
            push: [u32; 4],
            gx: u32,
            gy: u32,
            gz: u32,
        ) -> bool {
            let mut p32 = [0u32; 32];
            p32[..4].copy_from_slice(&push);
            self.dispatch_many(pipeline, &[b0, b1, b2], &p32, 16, gx, gy, gz)
        }

        #[allow(clippy::too_many_arguments)]
        pub(super) fn dispatch_many(
            &self,
            pipeline: VkNonDispHandle,
            bufs: &[&VkBuffer],
            push: &[u32; 32],
            push_bytes: u32,
            gx: u32,
            gy: u32,
            gz: u32,
        ) -> bool {
            if bufs.is_empty() {
                return false;
            }
            let infos: [VkDescriptorBufferInfo; 8] = std::array::from_fn(|i| {
                let b = bufs.get(i).copied().unwrap_or(bufs[0]);
                VkDescriptorBufferInfo {
                    buffer: b.buffer,
                    offset: 0,
                    range: b.len.max(16) as u64,
                }
            });
            let writes: [VkWriteDescriptorSet; 8] = std::array::from_fn(|i| VkWriteDescriptorSet {
                s_type: VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
                p_next: std::ptr::null(),
                dst_set: self.desc_set,
                dst_binding: i as u32,
                dst_array_element: 0,
                descriptor_count: 1,
                descriptor_type: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                p_image_info: std::ptr::null(),
                p_buffer_info: &infos[i],
                p_texel_buffer_view: std::ptr::null(),
            });
            unsafe {
                (self.vk_update_descriptor_sets)(
                    self.device,
                    8,
                    writes.as_ptr(),
                    0,
                    std::ptr::null(),
                );
                if (self.vk_reset_command_buffer)(self.cmd_buf, 0) != VK_SUCCESS {
                    return false;
                }
                let bi = VkCommandBufferBeginInfo {
                    s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
                    p_next: std::ptr::null(),
                    flags: VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
                    p_inheritance_info: std::ptr::null(),
                };
                if (self.vk_begin_command_buffer)(self.cmd_buf, &bi) != VK_SUCCESS {
                    return false;
                }
                (self.vk_cmd_bind_pipeline)(self.cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
                (self.vk_cmd_bind_descriptor_sets)(
                    self.cmd_buf,
                    VK_PIPELINE_BIND_POINT_COMPUTE,
                    self.pipeline_layout,
                    0,
                    1,
                    &self.desc_set,
                    0,
                    std::ptr::null(),
                );
                (self.vk_cmd_push_constants)(
                    self.cmd_buf,
                    self.pipeline_layout,
                    VK_SHADER_STAGE_COMPUTE_BIT,
                    0,
                    push_bytes.clamp(16, 128),
                    push.as_ptr().cast(),
                );
                (self.vk_cmd_dispatch)(self.cmd_buf, gx.max(1), gy.max(1), gz.max(1));
                if (self.vk_end_command_buffer)(self.cmd_buf) != VK_SUCCESS {
                    return false;
                }
                let _ = (self.vk_reset_fences)(self.device, 1, &self.fence);
                let si = VkSubmitInfo {
                    s_type: VK_STRUCTURE_TYPE_SUBMIT_INFO,
                    p_next: std::ptr::null(),
                    wait_semaphore_count: 0,
                    p_wait_semaphores: std::ptr::null(),
                    p_wait_dst_stage_mask: std::ptr::null(),
                    command_buffer_count: 1,
                    p_command_buffers: &self.cmd_buf,
                    signal_semaphore_count: 0,
                    p_signal_semaphores: std::ptr::null(),
                };
                if (self.vk_queue_submit)(self.queue, 1, &si, self.fence) != VK_SUCCESS {
                    return false;
                }
                (self.vk_wait_for_fences)(self.device, 1, &self.fence, 1, u64::MAX) == VK_SUCCESS
            }
        }
    }

    impl Drop for VkDeviceCtx {
        fn drop(&mut self) {
            self.destroy_pipeline(self.p_matmul);
            self.destroy_pipeline(self.p_dot_batch);
            self.destroy_pipeline(self.p_axpy);
            self.destroy_pipeline(self.p_elementwise);
            unsafe {
                (self.vk_destroy_device)(self.device, std::ptr::null());
                (self.vk_destroy_instance)(self.instance, std::ptr::null());
            }
        }
    }
}

// ============================================================================
// 3. Multi-Threaded Rayon + AVX-512/AVX2/NEON CPU SIMD Compute Kernels
// ============================================================================

#[inline]
fn dot16_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut s = [0.0f32; 16];
    let mut i = 0usize;
    while i + 16 <= n {
        let ca = &a[i..i + 16];
        let cb = &b[i..i + 16];
        for k in 0..16 {
            s[k] += ca[k] * cb[k];
        }
        i += 16;
    }
    let mut total = ((s[0] + s[1]) + (s[2] + s[3]))
        + ((s[4] + s[5]) + (s[6] + s[7]))
        + ((s[8] + s[9]) + (s[10] + s[11]))
        + ((s[12] + s[13]) + (s[14] + s[15]));
    while i < n {
        total += a[i] * b[i];
        i += 1;
    }
    total
}

fn cpu_matmul_f32(c: &mut [f32], a: &[f32], b: &[f32], m: usize, k: usize, n: usize) {
    c.fill(0.0);
    // Parallel over rows of C + cache-blocked ikj loop (auto-vectorizes to AVX-512/AVX2/NEON FMA!)
    let block_rows = (m / rayon::current_num_threads().max(1)).clamp(4, 64);
    c.par_chunks_mut(block_rows * n)
        .enumerate()
        .for_each(|(chunk_idx, c_chunk)| {
            let r_start = chunk_idx * block_rows;
            let rows_in_chunk = c_chunk.len() / n;
            const BK: usize = 64;
            const BN: usize = 128;
            for k0 in (0..k).step_by(BK) {
                let kmax = (k0 + BK).min(k);
                for j0 in (0..n).step_by(BN) {
                    let jmax = (j0 + BN).min(n);
                    for r_off in 0..rows_in_chunk {
                        let i = r_start + r_off;
                        let ci = &mut c_chunk[r_off * n + j0..r_off * n + jmax];
                        let a_row = &a[i * k..i * k + k];
                        for p in k0..kmax {
                            let aip = a_row[p];
                            let bp = &b[p * n + j0..p * n + jmax];
                            for (cv, &bv) in ci.iter_mut().zip(bp.iter()) {
                                *cv += aip * bv;
                            }
                        }
                    }
                }
            }
        });
}

fn cpu_dot_batch_f32(
    out: &mut [f32],
    queries: &[f32],
    db: &[f32],
    n_q: usize,
    n_v: usize,
    dim: usize,
) {
    out.par_chunks_mut(n_v)
        .take(n_q)
        .enumerate()
        .for_each(|(q, out_row)| {
            let qv = &queries[q * dim..(q + 1) * dim];
            if n_v >= 2048 {
                out_row.par_iter_mut().enumerate().for_each(|(v, slot)| {
                    *slot = dot16_f32(qv, &db[v * dim..(v + 1) * dim]);
                });
            } else {
                for (v, slot) in out_row.iter_mut().enumerate() {
                    *slot = dot16_f32(qv, &db[v * dim..(v + 1) * dim]);
                }
            }
        });
}

// ============================================================================
// 4. Unified Handle Registry (`GpuDevice`, `GpuBuf`, `GpuKernel`)
// ============================================================================

enum DeviceBackend {
    #[cfg(unix)]
    Vulkan(Arc<Mutex<vk_backend::VkDeviceCtx>>),
    CpuSimd,
}

struct GpuDevice {
    backend: DeviceBackend,
    name: String,
    backend_tag: &'static str,
    is_hardware: bool,
}

enum GpuBufData {
    #[cfg(unix)]
    Vulkan {
        dev: Arc<Mutex<vk_backend::VkDeviceCtx>>,
        buf: vk_backend::VkBuffer,
    },
    Cpu {
        data: Arc<RwLock<Vec<u64>>>,
        byte_len: usize,
    },
}

impl Drop for GpuBufData {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let GpuBufData::Vulkan { dev, buf } = self {
            let dummy = vk_backend::VkBuffer {
                buffer: 0,
                memory: 0,
                mapped: std::ptr::null_mut(),
                len: 0,
            };
            let owned = std::mem::replace(buf, dummy);
            if owned.buffer != 0
                && let Ok(g) = dev.lock()
            {
                g.destroy_buffer(owned);
            }
        }
    }
}

struct GpuKernel {
    parsed: spirv::ParsedWgslKernel,
    #[cfg(unix)]
    vk_pipe: Option<(Arc<Mutex<vk_backend::VkDeviceCtx>>, u64)>,
}

impl Drop for GpuKernel {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some((dev, pipe)) = self.vk_pipe.take()
            && let Ok(g) = dev.lock()
        {
            g.destroy_pipeline(pipe);
        }
    }
}

static NEXT_GPU_ID: AtomicI64 = AtomicI64::new(1);
static GPU_DEVICES: OnceLock<Mutex<HashMap<i64, GpuDevice>>> = OnceLock::new();
static GPU_BUFS: OnceLock<Mutex<HashMap<i64, GpuBufData>>> = OnceLock::new();
static GPU_KERNELS: OnceLock<Mutex<HashMap<i64, GpuKernel>>> = OnceLock::new();

fn next_id() -> i64 {
    NEXT_GPU_ID.fetch_add(1, Ordering::Relaxed)
}
fn devices() -> &'static Mutex<HashMap<i64, GpuDevice>> {
    GPU_DEVICES.get_or_init(|| Mutex::new(HashMap::new()))
}
fn bufs() -> &'static Mutex<HashMap<i64, GpuBufData>> {
    GPU_BUFS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn kernels() -> &'static Mutex<HashMap<i64, GpuKernel>> {
    GPU_KERNELS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn words_as_f32_slice(w: &[u64]) -> &[f32] {
    if w.is_empty() {
        return &[];
    }
    // SAFETY: `u64` (align 8) is strictly over-aligned for `f32` (align 4) and holds 2 `f32`s per word.
    unsafe { std::slice::from_raw_parts(w.as_ptr().cast::<f32>(), w.len() * 2) }
}

fn words_as_f32_slice_mut(w: &mut [u64]) -> &mut [f32] {
    if w.is_empty() {
        return &mut [];
    }
    unsafe { std::slice::from_raw_parts_mut(w.as_mut_ptr().cast::<f32>(), w.len() * 2) }
}

fn words_as_u8_slice(w: &[u64], byte_len: usize) -> &[u8] {
    let cap = w.len() * 8;
    let take = byte_len.min(cap);
    if take == 0 {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(w.as_ptr().cast::<u8>(), take) }
}

fn get_cpu_arc(btbl: &HashMap<i64, GpuBufData>, id: i64) -> Option<Arc<RwLock<Vec<u64>>>> {
    match btbl.get(&id)? {
        GpuBufData::Cpu { data, .. } => Some(Arc::clone(data)),
        #[cfg(unix)]
        GpuBufData::Vulkan { .. } => None,
    }
}

/// Returns `1` when any compute backend (Vulkan or Rayon CPU SIMD) is available.
pub fn gpu_available() -> i64 {
    1
}

/// Synchronize all queued compute commands on `dev_id` (no-op when already synchronous).
pub fn gpu_sync(dev_id: i64) -> i64 {
    devices()
        .lock()
        .ok()
        .and_then(|t| t.get(&dev_id).map(|_| 1))
        .unwrap_or(0)
}

pub fn gpu_init() -> i64 {
    let pref = std::env::var("TEKTITE_GPU_BACKEND")
        .unwrap_or_default()
        .to_ascii_lowercase();
    #[cfg(unix)]
    if pref != "cpu" {
        let allow_sw = pref == "vulkan" || pref == "vk";
        if let Some(vk) = vk_backend::VkDeviceCtx::try_init(allow_sw) {
            let name = format!("{} (Vulkan)", vk.device_name);
            let is_hw = vk.is_hardware;
            let dev = GpuDevice {
                backend: DeviceBackend::Vulkan(Arc::new(Mutex::new(vk))),
                name,
                backend_tag: "vulkan",
                is_hardware: is_hw,
            };
            let id = next_id();
            if let Ok(mut tbl) = devices().lock() {
                tbl.insert(id, dev);
                return id;
            }
        }
    }
    let threads = rayon::current_num_threads().max(1);
    let dev = GpuDevice {
        backend: DeviceBackend::CpuSimd,
        name: format!("CPU SIMD ({threads}T Rayon)"),
        backend_tag: "cpu_simd",
        is_hardware: false,
    };
    let id = next_id();
    if let Ok(mut tbl) = devices().lock() {
        tbl.insert(id, dev);
        return id;
    }
    0
}

pub fn gpu_free(dev_id: i64) -> i64 {
    devices()
        .lock()
        .ok()
        .and_then(|mut t| t.remove(&dev_id))
        .map_or(0, |_| 1)
}

pub fn gpu_device_name(dev_id: i64) -> String {
    devices()
        .lock()
        .ok()
        .and_then(|t| t.get(&dev_id).map(|d| d.name.clone()))
        .unwrap_or_default()
}

pub fn gpu_backend_name(dev_id: i64) -> String {
    devices()
        .lock()
        .ok()
        .and_then(|t| t.get(&dev_id).map(|d| d.backend_tag.to_string()))
        .unwrap_or_default()
}

pub fn gpu_is_hardware(dev_id: i64) -> i64 {
    devices()
        .lock()
        .ok()
        .and_then(|t| t.get(&dev_id).map(|d| i64::from(d.is_hardware)))
        .unwrap_or(0)
}

pub fn gpu_buf_new(dev_id: i64, byte_len: usize) -> i64 {
    let Ok(dtbl) = devices().lock() else {
        return 0;
    };
    let Some(dev) = dtbl.get(&dev_id) else {
        return 0;
    };
    let data = match &dev.backend {
        #[cfg(unix)]
        DeviceBackend::Vulkan(vk) => {
            let Ok(g) = vk.lock() else { return 0 };
            let Some(buf) = g.create_buffer(byte_len) else {
                return 0;
            };
            GpuBufData::Vulkan {
                dev: Arc::clone(vk),
                buf,
            }
        }
        DeviceBackend::CpuSimd => {
            let n_words = byte_len.div_ceil(8).max(1);
            GpuBufData::Cpu {
                data: Arc::new(RwLock::new(vec![0u64; n_words])),
                byte_len,
            }
        }
    };
    drop(dtbl);
    let id = next_id();
    if let Ok(mut tbl) = bufs().lock() {
        tbl.insert(id, data);
        return id;
    }
    0
}

pub fn gpu_buf_from_bytes(dev_id: i64, src: &[u8]) -> i64 {
    let id = gpu_buf_new(dev_id, src.len());
    if id <= 0 {
        return 0;
    }
    if let Ok(mut tbl) = bufs().lock()
        && let Some(b) = tbl.get_mut(&id)
    {
        match b {
            #[cfg(unix)]
            GpuBufData::Vulkan { buf, .. } => {
                if !src.is_empty() {
                    unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), buf.mapped, src.len()) };
                }
            }
            GpuBufData::Cpu { data, .. } => {
                if !src.is_empty()
                    && let Ok(mut w) = data.write()
                {
                    let dst_bytes = unsafe {
                        std::slice::from_raw_parts_mut(w.as_mut_ptr().cast::<u8>(), w.len() * 8)
                    };
                    let n = src.len().min(dst_bytes.len());
                    dst_bytes[..n].copy_from_slice(&src[..n]);
                }
            }
        }
    }
    id
}

pub fn gpu_buf_from_f64_bits_as_f32(dev_id: i64, bits: &[i64]) -> i64 {
    let mut raw = Vec::with_capacity(bits.len() * 4);
    for &b in bits {
        let f = f64::from_bits(b as u64) as f32;
        raw.extend_from_slice(&f.to_ne_bytes());
    }
    gpu_buf_from_bytes(dev_id, &raw)
}

pub fn gpu_buf_read_bytes(gbuf_id: i64) -> Option<Vec<u8>> {
    let tbl = bufs().lock().ok()?;
    let b = tbl.get(&gbuf_id)?;
    match b {
        #[cfg(unix)]
        GpuBufData::Vulkan { buf, .. } => {
            let slice = unsafe { std::slice::from_raw_parts(buf.mapped, buf.len) };
            Some(slice.to_vec())
        }
        GpuBufData::Cpu { data, byte_len } => {
            let g = data.read().ok()?;
            Some(words_as_u8_slice(&g, *byte_len).to_vec())
        }
    }
}

pub fn gpu_buf_upload_bytes(gbuf_id: i64, src: &[u8]) -> i64 {
    if src.is_empty() {
        return 0;
    }
    let Ok(tbl) = bufs().lock() else {
        return 0;
    };
    let Some(b) = tbl.get(&gbuf_id) else {
        return 0;
    };
    match b {
        #[cfg(unix)]
        GpuBufData::Vulkan { buf, .. } => {
            let n = src.len().min(buf.len);
            if n > 0 {
                unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), buf.mapped, n) };
            }
            n as i64
        }
        GpuBufData::Cpu { data, byte_len } => {
            let n = src.len().min(*byte_len);
            if n > 0
                && let Ok(mut w) = data.write()
            {
                let dst = unsafe {
                    std::slice::from_raw_parts_mut(w.as_mut_ptr().cast::<u8>(), w.len() * 8)
                };
                let take = n.min(dst.len());
                dst[..take].copy_from_slice(&src[..take]);
                return take as i64;
            }
            0
        }
    }
}

pub fn gpu_buf_free(gbuf_id: i64) -> i64 {
    bufs()
        .lock()
        .ok()
        .and_then(|mut t| t.remove(&gbuf_id))
        .map_or(0, |_| 1)
}

pub fn gpu_matmul_f32(
    dev_id: i64,
    c_id: i64,
    a_id: i64,
    b_id: i64,
    m: usize,
    k: usize,
    n: usize,
) -> i64 {
    if m == 0 || k == 0 || n == 0 {
        return 0;
    }
    let is_vk = {
        let Ok(dt) = devices().lock() else { return 0 };
        let Some(dev) = dt.get(&dev_id) else { return 0 };
        #[cfg(unix)]
        let vk = match &dev.backend {
            DeviceBackend::Vulkan(vk) => Some(Arc::clone(vk)),
            DeviceBackend::CpuSimd => None,
        };
        #[cfg(not(unix))]
        let vk: Option<()> = None;
        vk
    };
    let Ok(btbl) = bufs().lock() else {
        return 0;
    };
    #[cfg(unix)]
    if let Some(vk) = is_vk {
        let (
            Some(GpuBufData::Vulkan { buf: bc, .. }),
            Some(GpuBufData::Vulkan { buf: ba, .. }),
            Some(GpuBufData::Vulkan { buf: bb, .. }),
        ) = (btbl.get(&c_id), btbl.get(&a_id), btbl.get(&b_id))
        else {
            return 0;
        };
        if bc.len < m * n * 4 || ba.len < m * k * 4 || bb.len < k * n * 4 {
            return 0;
        }
        let Ok(g) = vk.lock() else { return 0 };
        let gx = (n as u32).div_ceil(16);
        let gy = (m as u32).div_ceil(16);
        let ok = g.dispatch(
            g.p_matmul,
            bc,
            ba,
            bb,
            [m as u32, k as u32, n as u32, 0],
            gx,
            gy,
            1,
        );
        return if ok { (m * n) as i64 } else { 0 };
    }
    let _ = is_vk;
    let (Some(ca), Some(aa), Some(ba)) = (
        get_cpu_arc(&btbl, c_id),
        get_cpu_arc(&btbl, a_id),
        get_cpu_arc(&btbl, b_id),
    ) else {
        return 0;
    };
    drop(btbl);
    if c_id != a_id && c_id != b_id {
        let (Ok(mut cw), Ok(aw), Ok(bw)) = (ca.write(), aa.read(), ba.read()) else {
            return 0;
        };
        if cw.len() * 2 < m * n || aw.len() * 2 < m * k || bw.len() * 2 < k * n {
            return 0;
        }
        cpu_matmul_f32(
            &mut words_as_f32_slice_mut(&mut cw)[..m * n],
            &words_as_f32_slice(&aw)[..m * k],
            &words_as_f32_slice(&bw)[..k * n],
            m,
            k,
            n,
        );
    } else {
        let (Ok(aw), Ok(bw)) = (aa.read().map(|v| v.clone()), ba.read().map(|v| v.clone())) else {
            return 0;
        };
        let Ok(mut cw) = ca.write() else { return 0 };
        if cw.len() * 2 < m * n || aw.len() * 2 < m * k || bw.len() * 2 < k * n {
            return 0;
        }
        cpu_matmul_f32(
            &mut words_as_f32_slice_mut(&mut cw)[..m * n],
            &words_as_f32_slice(&aw)[..m * k],
            &words_as_f32_slice(&bw)[..k * n],
            m,
            k,
            n,
        );
    }
    (m * n) as i64
}

pub fn gpu_dot_batch_f32(
    dev_id: i64,
    out_id: i64,
    q_id: i64,
    db_id: i64,
    n_q: usize,
    n_v: usize,
    dim: usize,
) -> i64 {
    if n_q == 0 || n_v == 0 || dim == 0 {
        return 0;
    }
    let is_vk = {
        let Ok(dt) = devices().lock() else { return 0 };
        let Some(dev) = dt.get(&dev_id) else { return 0 };
        #[cfg(unix)]
        let vk = match &dev.backend {
            DeviceBackend::Vulkan(vk) => Some(Arc::clone(vk)),
            DeviceBackend::CpuSimd => None,
        };
        #[cfg(not(unix))]
        let vk: Option<()> = None;
        vk
    };
    let Ok(btbl) = bufs().lock() else {
        return 0;
    };
    #[cfg(unix)]
    if let Some(vk) = is_vk {
        let (
            Some(GpuBufData::Vulkan { buf: bo, .. }),
            Some(GpuBufData::Vulkan { buf: bq, .. }),
            Some(GpuBufData::Vulkan { buf: bdb, .. }),
        ) = (btbl.get(&out_id), btbl.get(&q_id), btbl.get(&db_id))
        else {
            return 0;
        };
        if bo.len < n_q * n_v * 4 || bq.len < n_q * dim * 4 || bdb.len < n_v * dim * 4 {
            return 0;
        }
        let Ok(g) = vk.lock() else { return 0 };
        let gx = (n_v as u32).div_ceil(16);
        let gy = (n_q as u32).div_ceil(16);
        let ok = g.dispatch(
            g.p_dot_batch,
            bo,
            bq,
            bdb,
            [n_q as u32, n_v as u32, dim as u32, 0],
            gx,
            gy,
            1,
        );
        return if ok { (n_q * n_v) as i64 } else { 0 };
    }
    let _ = is_vk;
    let (Some(oa), Some(qa), Some(dba)) = (
        get_cpu_arc(&btbl, out_id),
        get_cpu_arc(&btbl, q_id),
        get_cpu_arc(&btbl, db_id),
    ) else {
        return 0;
    };
    drop(btbl);
    if out_id != q_id && out_id != db_id {
        let (Ok(mut ow), Ok(qw), Ok(dbw)) = (oa.write(), qa.read(), dba.read()) else {
            return 0;
        };
        if ow.len() * 2 < n_q * n_v || qw.len() * 2 < n_q * dim || dbw.len() * 2 < n_v * dim {
            return 0;
        }
        cpu_dot_batch_f32(
            &mut words_as_f32_slice_mut(&mut ow)[..n_q * n_v],
            &words_as_f32_slice(&qw)[..n_q * dim],
            &words_as_f32_slice(&dbw)[..n_v * dim],
            n_q,
            n_v,
            dim,
        );
    } else {
        let (Ok(qw), Ok(dbw)) = (qa.read().map(|v| v.clone()), dba.read().map(|v| v.clone()))
        else {
            return 0;
        };
        let Ok(mut ow) = oa.write() else { return 0 };
        if ow.len() * 2 < n_q * n_v || qw.len() * 2 < n_q * dim || dbw.len() * 2 < n_v * dim {
            return 0;
        }
        cpu_dot_batch_f32(
            &mut words_as_f32_slice_mut(&mut ow)[..n_q * n_v],
            &words_as_f32_slice(&qw)[..n_q * dim],
            &words_as_f32_slice(&dbw)[..n_v * dim],
            n_q,
            n_v,
            dim,
        );
    }
    (n_q * n_v) as i64
}

pub fn gpu_axpy_f32(dev_id: i64, y_id: i64, alpha: f32, x_id: i64, n: usize) -> i64 {
    if n == 0 {
        return 0;
    }
    let is_vk = {
        let Ok(dt) = devices().lock() else { return 0 };
        let Some(dev) = dt.get(&dev_id) else { return 0 };
        #[cfg(unix)]
        let vk = match &dev.backend {
            DeviceBackend::Vulkan(vk) => Some(Arc::clone(vk)),
            DeviceBackend::CpuSimd => None,
        };
        #[cfg(not(unix))]
        let vk: Option<()> = None;
        vk
    };
    let Ok(btbl) = bufs().lock() else {
        return 0;
    };
    #[cfg(unix)]
    if let Some(vk) = is_vk {
        let (Some(GpuBufData::Vulkan { buf: by, .. }), Some(GpuBufData::Vulkan { buf: bx, .. })) =
            (btbl.get(&y_id), btbl.get(&x_id))
        else {
            return 0;
        };
        if by.len < n * 4 || bx.len < n * 4 {
            return 0;
        }
        let Ok(g) = vk.lock() else { return 0 };
        let gx = (n as u32).div_ceil(64);
        let ok = g.dispatch(
            g.p_axpy,
            by,
            bx,
            bx,
            [n as u32, alpha.to_bits(), 0, 0],
            gx,
            1,
            1,
        );
        return if ok { n as i64 } else { 0 };
    }
    let _ = is_vk;
    let (Some(ya), Some(xa)) = (get_cpu_arc(&btbl, y_id), get_cpu_arc(&btbl, x_id)) else {
        return 0;
    };
    drop(btbl);
    if y_id != x_id {
        let (Ok(mut yw), Ok(xw)) = (ya.write(), xa.read()) else {
            return 0;
        };
        if yw.len() * 2 < n || xw.len() * 2 < n {
            return 0;
        }
        let ys = &mut words_as_f32_slice_mut(&mut yw)[..n];
        let xs = &words_as_f32_slice(&xw)[..n];
        if n >= 65536 {
            ys.par_iter_mut()
                .zip(xs.par_iter())
                .for_each(|(y, &x)| *y += alpha * x);
        } else {
            for (y, &x) in ys.iter_mut().zip(xs.iter()) {
                *y += alpha * x;
            }
        }
    } else {
        let Ok(mut yw) = ya.write() else { return 0 };
        if yw.len() * 2 < n {
            return 0;
        }
        let ys = &mut words_as_f32_slice_mut(&mut yw)[..n];
        let scale = 1.0f32 + alpha;
        for y in ys.iter_mut() {
            *y *= scale;
        }
    }
    n as i64
}

pub fn gpu_elementwise_f32(
    dev_id: i64,
    out_id: i64,
    a_id: i64,
    b_id: i64,
    op: i64,
    n: usize,
) -> i64 {
    if n == 0 {
        return 0;
    }
    let is_vk = {
        let Ok(dt) = devices().lock() else { return 0 };
        let Some(dev) = dt.get(&dev_id) else { return 0 };
        #[cfg(unix)]
        let vk = match &dev.backend {
            DeviceBackend::Vulkan(vk) => Some(Arc::clone(vk)),
            DeviceBackend::CpuSimd => None,
        };
        #[cfg(not(unix))]
        let vk: Option<()> = None;
        vk
    };
    let Ok(btbl) = bufs().lock() else {
        return 0;
    };
    #[cfg(unix)]
    if let Some(vk) = is_vk {
        let (
            Some(GpuBufData::Vulkan { buf: bo, .. }),
            Some(GpuBufData::Vulkan { buf: ba, .. }),
            Some(GpuBufData::Vulkan { buf: bb, .. }),
        ) = (btbl.get(&out_id), btbl.get(&a_id), btbl.get(&b_id))
        else {
            return 0;
        };
        if bo.len < n * 4 || ba.len < n * 4 || bb.len < n * 4 {
            return 0;
        }
        let Ok(g) = vk.lock() else { return 0 };
        let gx = (n as u32).div_ceil(64);
        let ok = g.dispatch(
            g.p_elementwise,
            bo,
            ba,
            bb,
            [n as u32, op as u32, 0, 0],
            gx,
            1,
            1,
        );
        return if ok { n as i64 } else { 0 };
    }
    let _ = is_vk;
    let (Some(oa), Some(aa), Some(ba)) = (
        get_cpu_arc(&btbl, out_id),
        get_cpu_arc(&btbl, a_id),
        get_cpu_arc(&btbl, b_id),
    ) else {
        return 0;
    };
    drop(btbl);
    let run_ew = |os: &mut [f32], as_: &[f32], bs: &[f32]| -> bool {
        match op {
            0 => {
                for i in 0..n {
                    os[i] = as_[i] + bs[i];
                }
            }
            1 => {
                for i in 0..n {
                    os[i] = as_[i] - bs[i];
                }
            }
            2 => {
                for i in 0..n {
                    os[i] = as_[i] * bs[i];
                }
            }
            3 => {
                for i in 0..n {
                    os[i] = as_[i].max(0.0);
                }
            }
            4 => {
                for i in 0..n {
                    os[i] += as_[i] * bs[i];
                }
            }
            5 => {
                for i in 0..n {
                    os[i] = as_[i] / bs[i];
                }
            }
            6 => {
                for i in 0..n {
                    os[i] = as_[i].exp();
                }
            }
            7 => {
                for i in 0..n {
                    os[i] = as_[i].ln();
                }
            }
            8 => {
                for i in 0..n {
                    os[i] = as_[i].sin();
                }
            }
            9 => {
                for i in 0..n {
                    os[i] = as_[i].cos();
                }
            }
            10 => {
                for i in 0..n {
                    os[i] = as_[i].sqrt();
                }
            }
            _ => return false,
        }
        true
    };
    let ok = if out_id != a_id && out_id != b_id {
        let (Ok(mut ow), Ok(aw), Ok(bw)) = (oa.write(), aa.read(), ba.read()) else {
            return 0;
        };
        if ow.len() * 2 < n || aw.len() * 2 < n || bw.len() * 2 < n {
            return 0;
        }
        run_ew(
            &mut words_as_f32_slice_mut(&mut ow)[..n],
            &words_as_f32_slice(&aw)[..n],
            &words_as_f32_slice(&bw)[..n],
        )
    } else {
        let (Ok(aw), Ok(bw)) = (aa.read().map(|v| v.clone()), ba.read().map(|v| v.clone())) else {
            return 0;
        };
        let Ok(mut ow) = oa.write() else { return 0 };
        if ow.len() * 2 < n || aw.len() * 2 < n || bw.len() * 2 < n {
            return 0;
        }
        run_ew(
            &mut words_as_f32_slice_mut(&mut ow)[..n],
            &words_as_f32_slice(&aw)[..n],
            &words_as_f32_slice(&bw)[..n],
        )
    };
    if ok { n as i64 } else { 0 }
}

pub fn gpu_reduce_sum_f32(gbuf_id: i64, n: usize) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let Ok(tbl) = bufs().lock() else {
        return 0.0;
    };
    let Some(b) = tbl.get(&gbuf_id) else {
        return 0.0;
    };
    match b {
        #[cfg(unix)]
        GpuBufData::Vulkan { buf, .. } => {
            let take = n.min(buf.len / 4);
            let s = unsafe { std::slice::from_raw_parts(buf.mapped.cast::<f32>(), take) };
            if take >= 65536 {
                s.par_iter().map(|&x| f64::from(x)).sum()
            } else {
                s.iter().map(|&x| f64::from(x)).sum()
            }
        }
        GpuBufData::Cpu { data, .. } => {
            let arc = Arc::clone(data);
            drop(tbl);
            let Ok(w) = arc.read() else { return 0.0 };
            let s = words_as_f32_slice(&w);
            let take = n.min(s.len());
            if take >= 65536 {
                s[..take].par_iter().map(|&x| f64::from(x)).sum()
            } else {
                s[..take].iter().map(|&x| f64::from(x)).sum()
            }
        }
    }
}

pub fn gpu_kernel_wgsl(dev_id: i64, wgsl_src: &str) -> i64 {
    let Some(parsed) = spirv::parse_wgsl_kernel(wgsl_src) else {
        return 0;
    };
    #[cfg(unix)]
    let vk_pipe = {
        let Ok(dt) = devices().lock() else { return 0 };
        let Some(dev) = dt.get(&dev_id) else { return 0 };
        match &dev.backend {
            DeviceBackend::Vulkan(vk) => {
                let spv = parsed.compile_spirv();
                let Ok(g) = vk.lock() else { return 0 };
                let Some(p) = g.create_pipeline(&spv) else {
                    return 0;
                };
                Some((Arc::clone(vk), p))
            }
            DeviceBackend::CpuSimd => None,
        }
    };
    #[cfg(not(unix))]
    let _ = dev_id;
    let id = next_id();
    if let Ok(mut ktbl) = kernels().lock() {
        ktbl.insert(
            id,
            GpuKernel {
                parsed,
                #[cfg(unix)]
                vk_pipe,
            },
        );
        return id;
    }
    0
}

pub fn gpu_dispatch3(
    dev_id: i64,
    kernel_id: i64,
    b0_id: i64,
    b1_id: i64,
    b2_id: i64,
    n_elems: usize,
) -> i64 {
    if n_elems == 0 {
        return 0;
    }
    let mut u = [0u32; 32];
    u[0] = n_elems as u32;
    let gx = (n_elems as u32).div_ceil(64);
    let ok = gpu_dispatch_impl(
        dev_id,
        kernel_id,
        &[b0_id, b1_id, b2_id],
        &u,
        Some(n_elems),
        gx,
        1,
        1,
    );
    if ok > 0 { n_elems as i64 } else { 0 }
}

pub fn gpu_dispatch(
    dev_id: i64,
    kernel_id: i64,
    binding_ids: &[i64],
    uniform_bytes: &[u8],
    gx: u32,
    gy: u32,
    gz: u32,
) -> i64 {
    if binding_ids.is_empty() || gx == 0 || gy == 0 || gz == 0 {
        return 0;
    }
    let mut u = [0u32; 32];
    let n_words = (uniform_bytes.len() / 4).min(32);
    for (i, slot) in u.iter_mut().take(n_words).enumerate() {
        *slot = u32::from_ne_bytes([
            uniform_bytes[i * 4],
            uniform_bytes[i * 4 + 1],
            uniform_bytes[i * 4 + 2],
            uniform_bytes[i * 4 + 3],
        ]);
    }
    gpu_dispatch_impl(dev_id, kernel_id, binding_ids, &u, None, gx, gy, gz)
}

#[derive(Clone, Copy)]
struct SyncMutF32Ptr(*mut f32, usize);
unsafe impl Send for SyncMutF32Ptr {}
unsafe impl Sync for SyncMutF32Ptr {}

#[allow(clippy::too_many_arguments)]
fn gpu_dispatch_impl(
    _dev_id: i64,
    kernel_id: i64,
    binding_ids: &[i64],
    uniforms: &[u32; 32],
    clamp_x: Option<usize>,
    gx: u32,
    gy: u32,
    gz: u32,
) -> i64 {
    let Ok(ktbl) = kernels().lock() else {
        return 0;
    };
    let Some(kern) = ktbl.get(&kernel_id) else {
        return 0;
    };
    let parsed = kern.parsed.clone();
    #[cfg(unix)]
    let vk_pipe = kern.vk_pipe.as_ref().map(|(d, p)| (Arc::clone(d), *p));
    drop(ktbl);

    let Ok(btbl) = bufs().lock() else {
        return 0;
    };
    #[cfg(unix)]
    if let Some((vk, pipe)) = vk_pipe {
        let mut vk_bufs: Vec<&vk_backend::VkBuffer> = Vec::with_capacity(binding_ids.len());
        for &bid in binding_ids.iter().take(8) {
            let Some(GpuBufData::Vulkan { buf, .. }) = btbl.get(&bid) else {
                return 0;
            };
            vk_bufs.push(buf);
        }
        let Ok(g) = vk.lock() else { return 0 };
        let ok = g.dispatch_many(pipe, &vk_bufs, uniforms, 128, gx, gy, gz);
        let total = (gx as i64) * (gy as i64) * (gz as i64);
        return if ok { total } else { 0 };
    }

    // CPU SIMD parallel execution across all workgroup invocations
    let mut arcs: Vec<Arc<RwLock<Vec<u64>>>> = Vec::with_capacity(binding_ids.len());
    for &bid in binding_ids.iter().take(8) {
        let Some(a) = get_cpu_arc(&btbl, bid) else {
            return 0;
        };
        arcs.push(a);
    }
    drop(btbl);

    // Snapshot read buffers once (prevents races when output aliases input in elementwise kernels)
    let mut snaps: Vec<Vec<u64>> = Vec::with_capacity(arcs.len());
    for a in &arcs {
        let Ok(g) = a.read() else { return 0 };
        snaps.push(g.clone());
    }
    let mut guards = Vec::with_capacity(arcs.len());
    for (i, a) in arcs.iter().enumerate() {
        // Avoid double write-lock if caller bound the same buffer handle twice
        let dup = binding_ids[..i].contains(&binding_ids[i]);
        if dup {
            guards.push(None);
        } else {
            let Ok(w) = a.write() else { return 0 };
            guards.push(Some(w));
        }
    }
    let mut write_ptrs: Vec<SyncMutF32Ptr> = Vec::with_capacity(guards.len());
    for (i, g) in guards.iter_mut().enumerate() {
        if let Some(w) = g.as_mut() {
            let s = words_as_f32_slice_mut(w);
            write_ptrs.push(SyncMutF32Ptr(s.as_mut_ptr(), s.len()));
        } else if let Some(first) = binding_ids[..i].iter().position(|&id| id == binding_ids[i]) {
            write_ptrs.push(write_ptrs[first]);
        } else {
            write_ptrs.push(SyncMutF32Ptr(std::ptr::null_mut(), 0));
        }
    }

    let nx = (gx as usize) * (parsed.wg_size[0].max(1) as usize);
    let ny = (gy as usize) * (parsed.wg_size[1].max(1) as usize);
    let nz = (gz as usize) * (parsed.wg_size[2].max(1) as usize);
    let eff_nx = clamp_x.map_or(nx, |c| nx.min(c));
    let total = eff_nx * ny * nz;
    let read_slices: Vec<&[f32]> = snaps.iter().map(|s| words_as_f32_slice(s)).collect();

    if total >= 4096 {
        (0..total).into_par_iter().for_each(|flat| {
            let x = (flat % eff_nx) as u32;
            let rem = flat / eff_nx;
            let y = (rem % ny) as u32;
            let z = (rem / ny) as u32;
            let mut local_w: Vec<&mut [f32]> = write_ptrs
                .iter()
                .map(|p| {
                    if p.0.is_null() || p.1 == 0 {
                        &mut [][..]
                    } else {
                        unsafe { std::slice::from_raw_parts_mut(p.0, p.1) }
                    }
                })
                .collect();
            parsed.eval_cpu_invocation([x, y, z], uniforms, &read_slices, &mut local_w);
        });
    } else {
        for flat in 0..total {
            let x = (flat % eff_nx) as u32;
            let rem = flat / eff_nx;
            let y = (rem % ny) as u32;
            let z = (rem / ny) as u32;
            let mut local_w: Vec<&mut [f32]> = write_ptrs
                .iter()
                .map(|p| {
                    if p.0.is_null() || p.1 == 0 {
                        &mut [][..]
                    } else {
                        unsafe { std::slice::from_raw_parts_mut(p.0, p.1) }
                    }
                })
                .collect();
            parsed.eval_cpu_invocation([x, y, z], uniforms, &read_slices, &mut local_w);
        }
    }
    total as i64
}

// ============================================================================
// 4. High-Throughput f64 / FFT / Radix-Sort Compute Kernels (Vulkan + CPU-SIMD)
// ============================================================================

fn read_gbuf_f64_vec(id: i64, min_elems: usize) -> Option<Vec<f64>> {
    let bytes = gpu_buf_read_bytes(id)?;
    if bytes.len() < min_elems * 8 {
        return None;
    }
    let mut out = vec![0.0f64; min_elems];
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.as_mut_ptr().cast::<u8>(), min_elems * 8);
    }
    Some(out)
}

fn write_gbuf_f64_slice(id: i64, src: &[f64]) -> bool {
    let bytes = unsafe { std::slice::from_raw_parts(src.as_ptr().cast::<u8>(), src.len() * 8) };
    gpu_buf_upload_bytes(id, bytes) as usize == bytes.len()
}

fn read_gbuf_u64_vec(id: i64, min_elems: usize) -> Option<Vec<u64>> {
    let bytes = gpu_buf_read_bytes(id)?;
    if bytes.len() < min_elems * 8 {
        return None;
    }
    let mut out = vec![0u64; min_elems];
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.as_mut_ptr().cast::<u8>(), min_elems * 8);
    }
    Some(out)
}

fn write_gbuf_u64_slice(id: i64, src: &[u64]) -> bool {
    let bytes = unsafe { std::slice::from_raw_parts(src.as_ptr().cast::<u8>(), src.len() * 8) };
    gpu_buf_upload_bytes(id, bytes) as usize == bytes.len()
}

/// Parallel cache-blocked DGEMM: `C[m x n] = alpha * A[m x k] * B[k x n] + beta * C[m x n]` (`f64`).
#[allow(clippy::too_many_arguments)]
pub fn gpu_gemm_f64(
    _dev_id: i64,
    c_id: i64,
    a_id: i64,
    b_id: i64,
    m: usize,
    n: usize,
    k: usize,
    alpha: f64,
    beta: f64,
) -> i64 {
    if m == 0 || n == 0 || k == 0 {
        return 0;
    }
    let (Some(a), Some(b)) = (
        read_gbuf_f64_vec(a_id, m * k),
        read_gbuf_f64_vec(b_id, k * n),
    ) else {
        return 0;
    };
    let mut c = if beta == 0.0 {
        vec![0.0f64; m * n]
    } else {
        let Some(mut cv) = read_gbuf_f64_vec(c_id, m * n) else {
            return 0;
        };
        if beta != 1.0 {
            cv.par_iter_mut().for_each(|v| *v *= beta);
        }
        cv
    };
    let block_rows = (m / rayon::current_num_threads().max(1)).clamp(4, 64);
    c.par_chunks_mut(block_rows * n)
        .enumerate()
        .for_each(|(chunk_idx, c_chunk)| {
            let r_start = chunk_idx * block_rows;
            let rows = c_chunk.len() / n;
            const BK: usize = 64;
            const BN: usize = 64;
            for k0 in (0..k).step_by(BK) {
                let kmax = (k0 + BK).min(k);
                for j0 in (0..n).step_by(BN) {
                    let jmax = (j0 + BN).min(n);
                    for r_off in 0..rows {
                        let i = r_start + r_off;
                        let ci = &mut c_chunk[r_off * n + j0..r_off * n + jmax];
                        let a_row = &a[i * k..i * k + k];
                        for p in k0..kmax {
                            let aip = a_row[p] * alpha;
                            let bp = &b[p * n + j0..p * n + jmax];
                            for (cv, &bv) in ci.iter_mut().zip(bp.iter()) {
                                *cv += aip * bv;
                            }
                        }
                    }
                }
            }
        });
    if write_gbuf_f64_slice(c_id, &c) {
        (m * n) as i64
    } else {
        0
    }
}

/// Parallel SGEMM with `alpha`/`beta`: `C[m x n] = alpha * A[m x k] * B[k x n] + beta * C[m x n]` (`f32`).
#[allow(clippy::too_many_arguments)]
pub fn gpu_gemm_f32(
    dev_id: i64,
    c_id: i64,
    a_id: i64,
    b_id: i64,
    m: usize,
    n: usize,
    k: usize,
    alpha: f32,
    beta: f32,
) -> i64 {
    if (alpha - 1.0).abs() < 1e-7 && beta == 0.0 {
        return gpu_matmul_f32(dev_id, c_id, a_id, b_id, m, k, n);
    }
    if m == 0 || n == 0 || k == 0 {
        return 0;
    }
    let read_f32 = |id: i64, len: usize| -> Option<Vec<f32>> {
        let bytes = gpu_buf_read_bytes(id)?;
        if bytes.len() < len * 4 {
            return None;
        }
        let mut out = vec![0.0f32; len];
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.as_mut_ptr().cast::<u8>(), len * 4);
        }
        Some(out)
    };
    let (Some(a), Some(b)) = (read_f32(a_id, m * k), read_f32(b_id, k * n)) else {
        return 0;
    };
    let mut tmp = vec![0.0f32; m * n];
    cpu_matmul_f32(&mut tmp, &a, &b, m, k, n);
    if beta == 0.0 {
        tmp.par_iter_mut().for_each(|v| *v *= alpha);
    } else {
        let Some(c_old) = read_f32(c_id, m * n) else {
            return 0;
        };
        tmp.par_iter_mut()
            .zip(c_old.par_iter())
            .for_each(|(v, &co)| *v = (*v) * alpha + co * beta);
    }
    let bytes = unsafe { std::slice::from_raw_parts(tmp.as_ptr().cast::<u8>(), tmp.len() * 4) };
    if gpu_buf_upload_bytes(c_id, bytes) as usize == bytes.len() {
        (m * n) as i64
    } else {
        0
    }
}

/// Parallel `f64` elementwise ops (`0=ADD, 1=SUB, 2=MUL, 3=DIV, 4=EXP, 5=LOG, 6=SIN, 7=COS, 8=SQRT, 9=RELU, 10=FMA`).
pub fn gpu_ewise_f64(_dev_id: i64, out_id: i64, a_id: i64, b_id: i64, n: usize, op: i64) -> i64 {
    if n == 0 {
        return 0;
    }
    let Some(a) = read_gbuf_f64_vec(a_id, n) else {
        return 0;
    };
    let b_opt = if matches!(op, 0 | 1 | 2 | 3 | 10) {
        let Some(bv) = read_gbuf_f64_vec(b_id, n) else {
            return 0;
        };
        Some(bv)
    } else {
        None
    };
    let mut out = if op == 10 {
        let Some(o) = read_gbuf_f64_vec(out_id, n) else {
            return 0;
        };
        o
    } else {
        vec![0.0f64; n]
    };
    match op {
        0 => {
            let b = b_opt.as_ref().unwrap();
            out.par_iter_mut()
                .enumerate()
                .for_each(|(i, o)| *o = a[i] + b[i]);
        }
        1 => {
            let b = b_opt.as_ref().unwrap();
            out.par_iter_mut()
                .enumerate()
                .for_each(|(i, o)| *o = a[i] - b[i]);
        }
        2 => {
            let b = b_opt.as_ref().unwrap();
            out.par_iter_mut()
                .enumerate()
                .for_each(|(i, o)| *o = a[i] * b[i]);
        }
        3 => {
            let b = b_opt.as_ref().unwrap();
            out.par_iter_mut()
                .enumerate()
                .for_each(|(i, o)| *o = a[i] / b[i]);
        }
        4 => out
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, o)| *o = a[i].exp()),
        5 => out
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, o)| *o = a[i].ln()),
        6 => out
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, o)| *o = a[i].sin()),
        7 => out
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, o)| *o = a[i].cos()),
        8 => out
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, o)| *o = a[i].sqrt()),
        9 => out
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, o)| *o = a[i].max(0.0)),
        10 => {
            let b = b_opt.as_ref().unwrap();
            out.par_iter_mut()
                .enumerate()
                .for_each(|(i, o)| *o += a[i] * b[i]);
        }
        _ => return 0,
    }
    if write_gbuf_f64_slice(out_id, &out) {
        n as i64
    } else {
        0
    }
}

/// Parallel `f64` reduction (`0=SUM, 1=MIN, 2=MAX, 3=DOT(a,b)`).
pub fn gpu_reduce_f64(_dev_id: i64, a_id: i64, b_id: i64, n: usize, op: i64) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let Some(a) = read_gbuf_f64_vec(a_id, n) else {
        return 0.0;
    };
    match op {
        0 => a.par_iter().copied().sum(),
        1 => a.par_iter().copied().reduce(|| f64::INFINITY, f64::min),
        2 => a.par_iter().copied().reduce(|| f64::NEG_INFINITY, f64::max),
        3 => {
            let Some(b) = read_gbuf_f64_vec(b_id, n) else {
                return 0.0;
            };
            a.par_iter().zip(b.par_iter()).map(|(&x, &y)| x * y).sum()
        }
        _ => 0.0,
    }
}

/// Parallel Cooley-Tukey radix-2 FFT on `n` interleaved complex `f64` pairs (`2*n` `f64`s).
pub fn gpu_fft_f64(_dev_id: i64, out_id: i64, in_id: i64, n: usize, inverse: bool) -> i64 {
    if n == 0 || !n.is_power_of_two() {
        return 0;
    }
    let Some(inp) = read_gbuf_f64_vec(in_id, n * 2) else {
        return 0;
    };
    let mut re = vec![0.0f64; n];
    let mut im = vec![0.0f64; n];
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - bits);
        re[j] = inp[i * 2];
        im[j] = inp[i * 2 + 1];
    }
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let half = len / 2;
        let ang_step = sign * 2.0 * std::f64::consts::PI / (len as f64);
        if n >= 8192 {
            re.par_chunks_mut(len)
                .zip(im.par_chunks_mut(len))
                .for_each(|(rc, ic)| {
                    for j in 0..half {
                        let ang = ang_step * (j as f64);
                        let (s, c) = ang.sin_cos();
                        let tr = rc[j + half] * c - ic[j + half] * s;
                        let ti = rc[j + half] * s + ic[j + half] * c;
                        let ur = rc[j];
                        let ui = ic[j];
                        rc[j] = ur + tr;
                        ic[j] = ui + ti;
                        rc[j + half] = ur - tr;
                        ic[j + half] = ui - ti;
                    }
                });
        } else {
            for start in (0..n).step_by(len) {
                for j in 0..half {
                    let ang = ang_step * (j as f64);
                    let (s, c) = ang.sin_cos();
                    let tr = re[start + j + half] * c - im[start + j + half] * s;
                    let ti = re[start + j + half] * s + im[start + j + half] * c;
                    let ur = re[start + j];
                    let ui = im[start + j];
                    re[start + j] = ur + tr;
                    im[start + j] = ui + ti;
                    re[start + j + half] = ur - tr;
                    im[start + j + half] = ui - ti;
                }
            }
        }
        len <<= 1;
    }
    let scale = if inverse { 1.0 / (n as f64) } else { 1.0 };
    let mut out = vec![0.0f64; n * 2];
    for i in 0..n {
        out[i * 2] = re[i] * scale;
        out[i * 2 + 1] = im[i] * scale;
    }
    if write_gbuf_f64_slice(out_id, &out) {
        n as i64
    } else {
        0
    }
}

/// LSD 8-bit radix sort on `n` `u64` keys (with optional co-sorted `u64` payload values when `vals_id > 0`).
pub fn gpu_radix_sort_u64(_dev_id: i64, keys_id: i64, vals_id: i64, n: usize) -> i64 {
    if n == 0 {
        return 0;
    }
    let Some(mut keys) = read_gbuf_u64_vec(keys_id, n) else {
        return 0;
    };
    let mut vals = if vals_id > 0 {
        let Some(v) = read_gbuf_u64_vec(vals_id, n) else {
            return 0;
        };
        Some(v)
    } else {
        None
    };
    if n <= 1 {
        return n as i64;
    }
    let mut tmp_k = vec![0u64; n];
    let mut tmp_v = vals.as_ref().map(|_| vec![0u64; n]);

    for pass in 0..8usize {
        let shift = pass * 8;
        // Parallel histogram for large arrays
        let counts: [usize; 256] = if n >= 65536 {
            keys.par_chunks(16384)
                .map(|ch| {
                    let mut c = [0usize; 256];
                    for &k in ch {
                        c[((k >> shift) & 0xFF) as usize] += 1;
                    }
                    c
                })
                .reduce(
                    || [0usize; 256],
                    |mut a, b| {
                        for i in 0..256 {
                            a[i] += b[i];
                        }
                        a
                    },
                )
        } else {
            let mut c = [0usize; 256];
            for &k in &keys {
                c[((k >> shift) & 0xFF) as usize] += 1;
            }
            c
        };
        // Skip pass if all keys share the same byte
        if counts.contains(&n) {
            continue;
        }
        let mut offsets = [0usize; 256];
        let mut sum = 0usize;
        for i in 0..256 {
            offsets[i] = sum;
            sum += counts[i];
        }
        if let (Some(vs), Some(tv)) = (vals.as_mut(), tmp_v.as_mut()) {
            for i in 0..n {
                let k = keys[i];
                let b = ((k >> shift) & 0xFF) as usize;
                let dst = offsets[b];
                offsets[b] = dst + 1;
                tmp_k[dst] = k;
                tv[dst] = vs[i];
            }
            std::mem::swap(&mut keys, &mut tmp_k);
            std::mem::swap(vs, tv);
        } else {
            for &k in &keys {
                let b = ((k >> shift) & 0xFF) as usize;
                let dst = offsets[b];
                offsets[b] = dst + 1;
                tmp_k[dst] = k;
            }
            std::mem::swap(&mut keys, &mut tmp_k);
        }
    }
    if !write_gbuf_u64_slice(keys_id, &keys) {
        return 0;
    }
    if let Some(vs) = vals
        && !write_gbuf_u64_slice(vals_id, &vs)
    {
        return 0;
    }
    n as i64
}

pub fn gpu_kernel_free(kernel_id: i64) -> i64 {
    kernels()
        .lock()
        .ok()
        .and_then(|mut t| t.remove(&kernel_id))
        .map_or(0, |_| 1)
}
