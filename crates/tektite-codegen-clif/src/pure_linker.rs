//! Pure-Rust, zero-external-toolchain Cranelift + direct static linker across 6 targets:
//! - Linux static ELF64 (`x86_64`, `aarch64`)
//! - macOS ad-hoc signed Mach-O 64-bit (`arm64`, `x86_64`)
//! - Windows PE32+ `.exe` (`x86_64`, `arm64`)
//!
//! Compiles `.tek` modules — including heap data structures (`Vec`, `Map`, `ByteBuf`, `IntArr`,
//! `Str`, `f"..."` formatting, `Slice`, `bitstruct`, `ConstArray`, 128-bit SIMD) — directly to
//! standalone native executables with **zero** `cc`, `gcc`, `clang`, `ld`, `zig`, or `llvm`
//! invocations and **zero** `libc` dependency.

#![forbid(unsafe_code)]

use crate::CodegenError;
use crate::lower::{RodataSink, RtFuncRefs, build_signature, lower_mir_fn_to_clif_with_sink};
use crate::pure_rt::{
    STANDALONE_INTRINSICS, StandaloneRtAddrs, build_standalone_heap_helpers,
    emit_standalone_ro_ptr, is_standalone_intrinsic,
};
use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    AbiParam, ExtFuncData, ExternalName, InstBuilder, MemFlags, Signature, StackSlotData,
    StackSlotKind, UserExternalName, types,
};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context, FinalizedRelocTarget};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::str::FromStr;
use tektite_mir::{MirInst, MirModule, MirType};

const ELF_VADDR_BASE: u64 = 0x0040_0000;
const ELF_BSS_VADDR: u64 = 0x1000_0000;
const ELF_HEADER_SIZE: usize = 64;
const ELF_PHDR_SIZE: usize = 56;
const ELF_PHDR_COUNT: usize = 4;
const ELF_RODATA_OFFSET: usize = 0x200;

/// Supported standalone targets for pure-Rust zero-toolchain direct linking
/// (Linux ELF64, macOS Mach-O 64-bit with ad-hoc `LC_CODE_SIGNATURE`, and Windows PE32+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PureStandaloneTarget {
    LinuxX86_64,
    LinuxAarch64,
    MacosArm64,
    WindowsX86_64,
    WindowsArm64,
}

impl PureStandaloneTarget {
    #[must_use]
    pub fn from_target_triple(triple: &str) -> Option<Self> {
        if triple.contains("linux") {
            if triple.starts_with("x86_64") {
                Some(Self::LinuxX86_64)
            } else if triple.starts_with("aarch64") || triple.starts_with("arm64") {
                Some(Self::LinuxAarch64)
            } else {
                None
            }
        } else if triple.contains("apple") || triple.contains("darwin") || triple.contains("macos")
        {
            if triple.starts_with("aarch64") || triple.starts_with("arm64") {
                Some(Self::MacosArm64)
            } else {
                None
            }
        } else if triple.contains("windows") {
            if triple.starts_with("x86_64") {
                Some(Self::WindowsX86_64)
            } else if triple.starts_with("aarch64") || triple.starts_with("arm64") {
                Some(Self::WindowsArm64)
            } else {
                None
            }
        } else {
            None
        }
    }

    fn triple_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "x86_64-unknown-linux-musl",
            Self::LinuxAarch64 => "aarch64-unknown-linux-musl",
            Self::MacosArm64 => "aarch64-apple-darwin",
            Self::WindowsX86_64 => "x86_64-pc-windows-msvc",
            Self::WindowsArm64 => "aarch64-pc-windows-msvc",
        }
    }
}

/// Supported Linux architectures for pure-Rust standalone static ELF64 linking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PureElfArch {
    X86_64,
    Aarch64,
}

impl PureElfArch {
    #[must_use]
    pub fn from_target_triple(triple: &str) -> Option<Self> {
        if !triple.contains("linux") {
            return None;
        }
        if triple.starts_with("x86_64") {
            Some(Self::X86_64)
        } else if triple.starts_with("aarch64") || triple.starts_with("arm64") {
            Some(Self::Aarch64)
        } else {
            None
        }
    }

    fn elf_machine(self) -> u16 {
        match self {
            Self::X86_64 => 62,   // EM_X86_64
            Self::Aarch64 => 183, // EM_AARCH64
        }
    }
}

/// Check whether `mir` can be compiled and linked 100% standalone via Cranelift + pure-Rust
/// direct linker (zero libc, zero external runtime archive, zero external compiler/linker).
pub fn can_emit_standalone_elf(mir: &MirModule) -> Result<(), String> {
    let Some(main_fn) = mir.find_fn("main") else {
        return Err("module has no `main` function".to_string());
    };
    if !main_fn.params.is_empty() {
        return Err("standalone ELF `main` must take 0 parameters".to_string());
    }
    if main_fn.ret_ty == MirType::F64 {
        return Err("standalone ELF `main` cannot return `f64`".to_string());
    }

    let user_fns: BTreeSet<&str> = mir.functions.iter().map(|f| f.name.as_str()).collect();
    for f in &mir.functions {
        if f.name == "_start" || f.name.starts_with("__tk_") || f.name.starts_with("tk_rt_") {
            return Err(format!(
                "function `{}` collides with reserved standalone runtime symbol",
                f.name
            ));
        }
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::ConstInt(_, _)
                    | MirInst::ConstFloat(_, _)
                    | MirInst::ConstBool(_, _)
                    | MirInst::ConstStr(_, _)
                    | MirInst::LoadLocal(_, _)
                    | MirInst::StoreLocal(_, _)
                    | MirInst::AddrOfLocal(_, _)
                    | MirInst::LoadPtr(_, _, _)
                    | MirInst::StorePtr(_, _)
                    | MirInst::BinOp(_, _, _, _)
                    | MirInst::UnaryOp(_, _, _)
                    | MirInst::CastIntToFloat(_, _)
                    | MirInst::CastFloatToInt(_, _)
                    | MirInst::F64ToBits(_, _)
                    | MirInst::I64ToF64Bits(_, _)
                    | MirInst::Sqrt(_, _)
                    | MirInst::Fabs(_, _)
                    | MirInst::SimdSplatF64(_, _)
                    | MirInst::SimdSplatI64(_, _)
                    | MirInst::SimdLoadF64x2 { .. }
                    | MirInst::SimdLoadI64x2 { .. }
                    | MirInst::SimdBinOp(_, _, _, _)
                    | MirInst::SimdReduceAddF64(_, _)
                    | MirInst::SimdReduceAddI64(_, _)
                    | MirInst::SliceLen(_, _)
                    | MirInst::SliceLoad { .. }
                    | MirInst::SliceStore { .. }
                    | MirInst::SliceRangeEq { .. }
                    | MirInst::BitStructView { .. }
                    | MirInst::BitStructFieldLoad { .. }
                    | MirInst::ConstArrayLoad { .. }
                    | MirInst::StructConstruct { .. }
                    | MirInst::StructField { .. }
                    | MirInst::Assume(_)
                    | MirInst::Assert { .. }
                    | MirInst::AssertEq { .. }
                    | MirInst::PrintStr(_)
                    | MirInst::PrintInt(_) => {}
                    MirInst::Call { callee, .. } => {
                        if !is_standalone_intrinsic(callee.as_str())
                            && !user_fns.contains(callee.as_str())
                        {
                            return Err(format!(
                                "calls external runtime symbol `{callee}` (requires runtime archive)"
                            ));
                        }
                    }
                    other => {
                        return Err(format!(
                            "instruction `{other:?}` requires runtime support beyond standalone pure-Rust linker"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct FnReloc {
    pub(crate) offset: u32,
    pub(crate) kind: Reloc,
    pub(crate) addend: i64,
    pub(crate) target: String,
}

pub(crate) type CompiledBlock = (String, Vec<u8>, Vec<FnReloc>);

/// Keep only blocks transitively reachable from `"_start"` so unused standalone runtime
/// helpers add zero bytes to the output executable.
fn prune_reachable_blocks(blocks: Vec<CompiledBlock>) -> Vec<CompiledBlock> {
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, _, relocs) in &blocks {
        edges.insert(
            name.clone(),
            relocs.iter().map(|r| r.target.clone()).collect(),
        );
    }
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    if visited.insert("_start".to_string()) {
        queue.push_back("_start".to_string());
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(targets) = edges.get(&cur) {
            for t in targets {
                if visited.insert(t.clone()) {
                    queue.push_back(t.clone());
                }
            }
        }
    }
    blocks
        .into_iter()
        .filter(|(name, _, _)| visited.contains(name))
        .collect()
}

fn build_syscall_mmap_stub(arch: PureElfArch) -> Vec<u8> {
    match arch {
        PureElfArch::X86_64 => {
            // Linux x86_64 SYS_mmap(0, size, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANON=0x22, -1, 0)
            // mov rsi, rdi; xor edi, edi; mov edx, 3; mov r10d, 0x22; mov r8, -1; xor r9d, r9d; mov eax, 9; syscall; ret
            vec![
                0x48, 0x89, 0xfe, // mov rsi, rdi
                0x31, 0xff, // xor edi, edi
                0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, 3
                0x41, 0xba, 0x22, 0x00, 0x00, 0x00, // mov r10d, 0x22
                0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
                0x45, 0x31, 0xc9, // xor r9d, r9d
                0xb8, 0x09, 0x00, 0x00, 0x00, // mov eax, 9 (SYS_mmap)
                0x0f, 0x05, // syscall
                0xc3, // ret
            ]
        }
        PureElfArch::Aarch64 => {
            // Linux aarch64 SYS_mmap (222): x0=0, x1=size, x2=3, x3=0x22, x4=-1, x5=0
            let mut b = Vec::with_capacity(36);
            b.extend_from_slice(&0xaa00_03e1u32.to_le_bytes()); // mov x1, x0
            b.extend_from_slice(&0xd280_0000u32.to_le_bytes()); // mov x0, #0
            b.extend_from_slice(&0xd280_0062u32.to_le_bytes()); // mov x2, #3
            b.extend_from_slice(&0xd280_0443u32.to_le_bytes()); // mov x3, #0x22
            b.extend_from_slice(&0x9280_0004u32.to_le_bytes()); // mov x4, #-1
            b.extend_from_slice(&0xd280_0005u32.to_le_bytes()); // mov x5, #0
            b.extend_from_slice(&0xd280_1bc8u32.to_le_bytes()); // mov x8, #222
            b.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
            b.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
            b
        }
    }
}

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        v
    } else {
        (v + align - 1) & !(align - 1)
    }
}

fn build_syscall_write_stub(arch: PureElfArch) -> Vec<u8> {
    match arch {
        PureElfArch::X86_64 => {
            // SysV args (rdi=fd, rsi=ptr, rdx=len) match Linux x86_64 syscall ABI!
            // mov eax, 1 (SYS_write); syscall; ret
            vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3]
        }
        PureElfArch::Aarch64 => {
            // AAPCS64 args (x0=fd, x1=ptr, x2=len) match Linux aarch64 syscall ABI!
            // mov x8, #64 (SYS_write); svc #0; ret
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&0xd280_0808u32.to_le_bytes());
            b.extend_from_slice(&0xd400_0001u32.to_le_bytes());
            b.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
            b
        }
    }
}

fn build_syscall_exit_stub(arch: PureElfArch) -> Vec<u8> {
    match arch {
        PureElfArch::X86_64 => {
            // mov eax, 231 (SYS_exit_group); syscall; ud2
            vec![0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x0f, 0x0b]
        }
        PureElfArch::Aarch64 => {
            // mov x8, #94 (SYS_exit_group); svc #0; brk #0
            let mut b = Vec::with_capacity(12);
            b.extend_from_slice(&0xd280_0bc8u32.to_le_bytes());
            b.extend_from_slice(&0xd400_0001u32.to_le_bytes());
            b.extend_from_slice(&0xd420_0000u32.to_le_bytes());
            b
        }
    }
}

fn build_start_stub(arch: PureElfArch, main_is_void: bool) -> (Vec<u8>, Vec<FnReloc>) {
    match arch {
        PureElfArch::X86_64 => {
            // xor rbp, rbp          (48 31 ed)       [0..3]
            // and rsp, -16          (48 83 e4 f0)    [3..7]
            // call main             (e8 00 00 00 00) [7..12], reloc at offset 8, addend -4
            // If void main: xor edi, edi (31 ff), else: mov rdi, rax (48 89 c7)
            // mov eax, 231          (b8 e7 00 00 00)
            // syscall               (0f 05)
            // ud2                   (0f 0b)
            let mut code = vec![
                0x48, 0x31, 0xed, 0x48, 0x83, 0xe4, 0xf0, 0xe8, 0x00, 0x00, 0x00, 0x00,
            ];
            if main_is_void {
                code.extend_from_slice(&[0x31, 0xff]);
            } else {
                code.extend_from_slice(&[0x48, 0x89, 0xc7]);
            }
            code.extend_from_slice(&[0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x0f, 0x0b]);
            let relocs = vec![FnReloc {
                offset: 8,
                kind: Reloc::X86CallPCRel4,
                addend: -4,
                target: "main".to_string(),
            }];
            (code, relocs)
        }
        PureElfArch::Aarch64 => {
            // bl main               (94000000) [0..4]
            // [if void main: mov x0, #0 (d2800000)]
            // mov x8, #94           (d2800bc8)
            // svc #0                (d4000001)
            // brk #0                (d4200000)
            let mut code = Vec::with_capacity(20);
            code.extend_from_slice(&0x9400_0000u32.to_le_bytes());
            if main_is_void {
                code.extend_from_slice(&0xd280_0000u32.to_le_bytes());
            }
            code.extend_from_slice(&0xd280_0bc8u32.to_le_bytes());
            code.extend_from_slice(&0xd400_0001u32.to_le_bytes());
            code.extend_from_slice(&0xd420_0000u32.to_le_bytes());
            let relocs = vec![FnReloc {
                offset: 0,
                kind: Reloc::Arm64Call,
                addend: 0,
                target: "main".to_string(),
            }];
            (code, relocs)
        }
    }
}

pub(crate) fn compile_clif_helper(
    isa: &dyn cranelift_codegen::isa::TargetIsa,
    name: &str,
    ctx: &mut Context,
    ext_names: &[String],
) -> Result<CompiledBlock, CodegenError> {
    let mut ctrl = cranelift_codegen::control::ControlPlane::default();
    let compiled = ctx
        .compile(isa, &mut ctrl)
        .map_err(|e| CodegenError::Module(format!("standalone helper `{name}`: {e:?}")))?;
    let bytes = compiled.code_buffer().to_vec();
    let mut raw_relocs: Vec<(u32, Reloc, i64, cranelift_codegen::ir::UserExternalNameRef)> =
        Vec::new();
    for r in compiled.buffer.relocs() {
        if let FinalizedRelocTarget::ExternalName(ExternalName::User(uref)) = &r.target {
            raw_relocs.push((r.offset, r.kind, r.addend, *uref));
        } else {
            return Err(CodegenError::Linker(format!(
                "unsupported non-user relocation target `{:?}` in standalone function `{name}`",
                r.target
            )));
        }
    }
    let mut relocs = Vec::with_capacity(raw_relocs.len());
    for (offset, kind, addend, uref) in raw_relocs {
        let uname = &ctx.func.params.user_named_funcs()[uref];
        let Some(target_name) = ext_names.get(uname.index as usize) else {
            return Err(CodegenError::Linker(format!(
                "relocation index {} out of range in standalone function `{name}`",
                uname.index
            )));
        };
        relocs.push(FnReloc {
            offset,
            kind,
            addend,
            target: target_name.clone(),
        });
    }
    Ok((name.to_string(), bytes, relocs))
}

pub(crate) fn import_ext(
    func: &mut cranelift_codegen::ir::Function,
    ext_names: &mut Vec<String>,
    call_conv: cranelift_codegen::isa::CallConv,
    sym: &str,
    params: &[types::Type],
    returns: &[types::Type],
) -> cranelift_codegen::ir::FuncRef {
    let idx = ext_names.len() as u32;
    ext_names.push(sym.to_string());
    let mut sig = Signature::new(call_conv);
    for &p in params {
        sig.params.push(AbiParam::new(p));
    }
    for &r in returns {
        sig.returns.push(AbiParam::new(r));
    }
    let sig_ref = func.import_signature(sig);
    let nr = func.declare_imported_user_function(UserExternalName::new(0, idx));
    func.import_function(ExtFuncData {
        name: ExternalName::user(nr),
        signature: sig_ref,
        colocated: true,
    })
}

/// Emit Cranelift-compiled pure-syscall helper functions (`tk_rt_print_str`, `tk_rt_print_i64`,
/// `tk_rt_assert`, `tk_rt_assert_eq_i64`) portable across both `x86_64` and `aarch64`.
fn build_cranelift_runtime_helpers(
    isa: &dyn cranelift_codegen::isa::TargetIsa,
    rt_addrs: StandaloneRtAddrs,
) -> Result<Vec<CompiledBlock>, CodegenError> {
    let cc = isa.default_call_conv();
    let mut out = Vec::new();

    // 0. __tk_write_all(fd: i64, ptr: i64, len: i64) — retries on EINTR (-4) and handles short writes
    {
        let mut ctx = Context::new();
        ctx.func.signature = Signature::new(cc);
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        let mut ext_names = Vec::new();
        let sys_write = import_ext(
            &mut ctx.func,
            &mut ext_names,
            cc,
            "__tk_sys_write",
            &[types::I64, types::I64, types::I64],
            &[types::I64],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let loop_bb = fb.create_block();
        let body_bb = fb.create_block();
        let advance_bb = fb.create_block();
        let check_eintr_bb = fb.create_block();
        let done_bb = fb.create_block();

        let v_ptr = Variable::from_u32(0);
        let v_rem = Variable::from_u32(1);
        fb.declare_var(v_ptr, types::I64);
        fb.declare_var(v_rem, types::I64);

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let fd = fb.block_params(entry)[0];
        let ptr0 = fb.block_params(entry)[1];
        let len0 = fb.block_params(entry)[2];
        fb.def_var(v_ptr, ptr0);
        fb.def_var(v_rem, len0);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(loop_bb);
        let rem = fb.use_var(v_rem);
        let zero = fb.ins().iconst(types::I64, 0);
        let has_more = fb.ins().icmp(IntCC::SignedGreaterThan, rem, zero);
        fb.ins().brif(has_more, body_bb, &[], done_bb, &[]);

        fb.switch_to_block(body_bb);
        let cur_p = fb.use_var(v_ptr);
        let cur_r = fb.use_var(v_rem);
        let call = fb.ins().call(sys_write, &[fd, cur_p, cur_r]);
        let written = fb.inst_results(call)[0];
        let pos = fb.ins().icmp(IntCC::SignedGreaterThan, written, zero);
        fb.ins().brif(pos, advance_bb, &[], check_eintr_bb, &[]);

        fb.switch_to_block(advance_bb);
        let next_p = fb.ins().iadd(cur_p, written);
        let next_r = fb.ins().isub(cur_r, written);
        fb.def_var(v_ptr, next_p);
        fb.def_var(v_rem, next_r);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(check_eintr_bb);
        let eintr = fb.ins().iconst(types::I64, -4);
        let is_eintr = fb.ins().icmp(IntCC::Equal, written, eintr);
        fb.ins().brif(is_eintr, loop_bb, &[], done_bb, &[]);

        fb.switch_to_block(done_bb);
        fb.ins().return_(&[]);

        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "__tk_write_all",
            &mut ctx,
            &ext_names,
        )?);
    }

    // 1. tk_rt_print_str(ptr: i64, len: i64)
    {
        let mut ctx = Context::new();
        ctx.func.signature = Signature::new(cc);
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        let mut ext_names = Vec::new();
        let write_all = import_ext(
            &mut ctx.func,
            &mut ext_names,
            cc,
            "__tk_write_all",
            &[types::I64, types::I64, types::I64],
            &[],
        );
        let ro_fn = rt_addrs.pic_mode.then(|| {
            import_ext(
                &mut ctx.func,
                &mut ext_names,
                cc,
                "__tk_rodata_ptr",
                &[types::I64],
                &[types::I64],
            )
        });
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let bb = fb.create_block();
        fb.append_block_params_for_function_params(bb);
        fb.switch_to_block(bb);
        fb.seal_block(bb);
        let ptr = fb.block_params(bb)[0];
        let len = fb.block_params(bb)[1];
        let one = fb.ins().iconst(types::I64, 1);
        fb.ins().call(write_all, &[one, ptr, len]);
        let nl_ptr = emit_standalone_ro_ptr(&mut fb, rt_addrs, rt_addrs.nl_vaddr, ro_fn);
        fb.ins().call(write_all, &[one, nl_ptr, one]);
        fb.ins().return_(&[]);
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_print_str",
            &mut ctx,
            &ext_names,
        )?);
    }

    // 2. tk_rt_print_i64(val: i64) — decimal format on stack + SYS_write (handles i64::MIN cleanly)
    {
        let mut ctx = Context::new();
        ctx.func.signature = Signature::new(cc);
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        let mut ext_names = Vec::new();
        let write_all = import_ext(
            &mut ctx.func,
            &mut ext_names,
            cc,
            "__tk_write_all",
            &[types::I64, types::I64, types::I64],
            &[],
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
        let v_is_neg = Variable::from_u32(2);
        fb.declare_var(v_u, types::I64);
        fb.declare_var(v_pos, types::I64);
        fb.declare_var(v_is_neg, types::I64);

        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let val = fb.block_params(entry)[0];
        let buf_base = fb.ins().stack_addr(types::I64, slot, 0);
        // Write trailing '\n' at buf[31]
        let nl = fb.ins().iconst(types::I8, 10);
        fb.ins().store(MemFlags::new(), nl, buf_base, 31);
        let start_pos = fb.ins().iconst(types::I64, 31);
        fb.def_var(v_pos, start_pos);
        let zero = fb.ins().iconst(types::I64, 0);
        let is_lt0 = fb.ins().icmp(IntCC::SignedLessThan, val, zero);
        fb.ins().brif(is_lt0, neg_bb, &[], pos_bb, &[]);

        fb.switch_to_block(neg_bb);
        let one = fb.ins().iconst(types::I64, 1);
        fb.def_var(v_is_neg, one);
        let mag = fb.ins().isub(zero, val); // wrapping 0 - val handles i64::MIN as u64 2^63!
        fb.def_var(v_u, mag);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(pos_bb);
        fb.def_var(v_is_neg, zero);
        fb.def_var(v_u, val);
        fb.ins().jump(loop_bb, &[]);

        fb.switch_to_block(loop_bb);
        let cur_u = fb.use_var(v_u);
        let cur_p = fb.use_var(v_pos);
        let next_p = fb.ins().iadd_imm(cur_p, -1);
        let ten = fb.ins().iconst(types::I64, 10);
        let digit = fb.ins().urem(cur_u, ten);
        let q = fb.ins().udiv(cur_u, ten);
        let ch64 = fb.ins().iadd_imm(digit, 48); // '0'
        let ch8 = fb.ins().ireduce(types::I8, ch64);
        let dst = fb.ins().iadd(buf_base, next_p);
        fb.ins().store(MemFlags::new(), ch8, dst, 0);
        fb.def_var(v_pos, next_p);
        fb.def_var(v_u, q);
        let more = fb.ins().icmp(IntCC::NotEqual, q, zero);
        fb.ins().brif(more, loop_bb, &[], after_loop, &[]);

        fb.switch_to_block(after_loop);
        let neg_flag = fb.use_var(v_is_neg);
        fb.ins().brif(neg_flag, write_minus, &[], emit_bb, &[]);

        fb.switch_to_block(write_minus);
        let mp = fb.use_var(v_pos);
        let mp2 = fb.ins().iadd_imm(mp, -1);
        let minus = fb.ins().iconst(types::I8, 45); // '-'
        let mdst = fb.ins().iadd(buf_base, mp2);
        fb.ins().store(MemFlags::new(), minus, mdst, 0);
        fb.def_var(v_pos, mp2);
        fb.ins().jump(emit_bb, &[]);

        fb.switch_to_block(emit_bb);
        let final_p = fb.use_var(v_pos);
        let out_ptr = fb.ins().iadd(buf_base, final_p);
        let c32 = fb.ins().iconst(types::I64, 32);
        let out_len = fb.ins().isub(c32, final_p);
        let fd1 = fb.ins().iconst(types::I64, 1);
        fb.ins().call(write_all, &[fd1, out_ptr, out_len]);
        fb.ins().return_(&[]);

        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_print_i64",
            &mut ctx,
            &ext_names,
        )?);
    }

    // 3. tk_rt_assert(cond: i64, line: i64)
    {
        let mut ctx = Context::new();
        ctx.func.signature = Signature::new(cc);
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        let mut ext_names = Vec::new();
        let sys_exit = import_ext(
            &mut ctx.func,
            &mut ext_names,
            cc,
            "__tk_sys_exit",
            &[types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok_bb = fb.create_block();
        let fail_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let cond = fb.block_params(entry)[0];
        fb.ins().brif(cond, ok_bb, &[], fail_bb, &[]);
        fb.switch_to_block(ok_bb);
        fb.ins().return_(&[]);
        fb.switch_to_block(fail_bb);
        let code = fb.ins().iconst(types::I64, 101);
        fb.ins().call(sys_exit, &[code]);
        fb.ins().return_(&[]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_assert",
            &mut ctx,
            &ext_names,
        )?);
    }

    // 4. tk_rt_assert_eq_i64(lhs: i64, rhs: i64, line: i64)
    {
        let mut ctx = Context::new();
        ctx.func.signature = Signature::new(cc);
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        let mut ext_names = Vec::new();
        let sys_exit = import_ext(
            &mut ctx.func,
            &mut ext_names,
            cc,
            "__tk_sys_exit",
            &[types::I64],
            &[],
        );
        let mut fb_ctx = FunctionBuilderContext::new();
        let mut fb = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
        let entry = fb.create_block();
        let ok_bb = fb.create_block();
        let fail_bb = fb.create_block();
        fb.append_block_params_for_function_params(entry);
        fb.switch_to_block(entry);
        let lhs = fb.block_params(entry)[0];
        let rhs = fb.block_params(entry)[1];
        let eq = fb.ins().icmp(IntCC::Equal, lhs, rhs);
        fb.ins().brif(eq, ok_bb, &[], fail_bb, &[]);
        fb.switch_to_block(ok_bb);
        fb.ins().return_(&[]);
        fb.switch_to_block(fail_bb);
        let code = fb.ins().iconst(types::I64, 101);
        fb.ins().call(sys_exit, &[code]);
        fb.ins().return_(&[]);
        fb.seal_all_blocks();
        fb.finalize();
        out.push(compile_clif_helper(
            isa,
            "tk_rt_assert_eq_i64",
            &mut ctx,
            &ext_names,
        )?);
    }

    Ok(out)
}

fn apply_relocation(
    image: &mut [u8],
    patch_file_off: usize,
    patch_vaddr: u64,
    target_vaddr: u64,
    reloc: &FnReloc,
) -> Result<(), CodegenError> {
    let s_plus_a = i128::from(target_vaddr) + i128::from(reloc.addend);
    match reloc.kind {
        Reloc::X86CallPCRel4 | Reloc::X86CallPLTRel4 | Reloc::X86PCRel4 => {
            if patch_file_off
                .checked_add(4)
                .is_none_or(|e| e > image.len())
            {
                return Err(CodegenError::Linker(
                    "relocation offset out of bounds".into(),
                ));
            }
            let disp = s_plus_a - i128::from(patch_vaddr);
            let disp32 = i32::try_from(disp).map_err(|_| {
                CodegenError::Linker(format!(
                    "x86_64 PC-relative relocation overflow for `{}` ({disp})",
                    reloc.target
                ))
            })?;
            image[patch_file_off..patch_file_off + 4].copy_from_slice(&disp32.to_le_bytes());
            Ok(())
        }
        Reloc::Abs8 => {
            if patch_file_off
                .checked_add(8)
                .is_none_or(|e| e > image.len())
            {
                return Err(CodegenError::Linker(
                    "Abs8 relocation offset out of bounds".into(),
                ));
            }
            let abs64 = u64::try_from(s_plus_a).map_err(|_| {
                CodegenError::Linker(format!(
                    "Abs8 relocation out of range for `{}` ({s_plus_a})",
                    reloc.target
                ))
            })?;
            image[patch_file_off..patch_file_off + 8].copy_from_slice(&abs64.to_le_bytes());
            Ok(())
        }
        Reloc::Arm64Call => {
            if patch_file_off
                .checked_add(4)
                .is_none_or(|e| e > image.len())
            {
                return Err(CodegenError::Linker(
                    "Arm64Call relocation offset out of bounds".into(),
                ));
            }
            let delta = s_plus_a - i128::from(patch_vaddr);
            if (delta & 3) != 0 {
                return Err(CodegenError::Linker(format!(
                    "unaligned aarch64 branch target for `{}`",
                    reloc.target
                )));
            }
            let imm26 = delta >> 2;
            if !(-(1i128 << 25)..(1i128 << 25)).contains(&imm26) {
                return Err(CodegenError::Linker(format!(
                    "aarch64 call relocation out of range for `{}`",
                    reloc.target
                )));
            }
            let orig = u32::from_le_bytes(
                image[patch_file_off..patch_file_off + 4]
                    .try_into()
                    .map_err(|_| CodegenError::Linker("truncated aarch64 reloc".into()))?,
            );
            let patched = (orig & 0xfc00_0000) | ((imm26 as u32) & 0x03ff_ffff);
            image[patch_file_off..patch_file_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }
        Reloc::Aarch64AdrGotPage21 => {
            if patch_file_off
                .checked_add(4)
                .is_none_or(|e| e > image.len())
            {
                return Err(CodegenError::Linker(
                    "Aarch64AdrGotPage21 relocation offset out of bounds".into(),
                ));
            }
            let page_delta = (s_plus_a >> 12) - (i128::from(patch_vaddr) >> 12);
            if !(-(1i128 << 20)..(1i128 << 20)).contains(&page_delta) {
                return Err(CodegenError::Linker(format!(
                    "aarch64 ADRP page relocation out of range for `{}`",
                    reloc.target
                )));
            }
            let orig = u32::from_le_bytes(
                image[patch_file_off..patch_file_off + 4]
                    .try_into()
                    .map_err(|_| CodegenError::Linker("truncated aarch64 adrp reloc".into()))?,
            );
            let imm21 = page_delta as i64 as u32;
            let immlo = (imm21 & 0x3) << 29;
            let immhi = ((imm21 >> 2) & 0x7_ffff) << 5;
            let patched = (orig & 0x9f00_001f) | immlo | immhi;
            image[patch_file_off..patch_file_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }
        other => Err(CodegenError::Linker(format!(
            "unsupported standalone ELF relocation `{other:?}` targeting `{}`",
            reloc.target
        ))),
    }
}

/// Compile `mir` using Cranelift (`all-arch`) and directly emit a runnable static Linux ELF64
/// binary in pure Rust (zero `cc`, zero `ld`, zero `zig`, zero `llvm`).
pub fn build_standalone_elf_bytes(
    mir: &MirModule,
    arch: PureElfArch,
    opt_speed: bool,
) -> Result<Vec<u8>, CodegenError> {
    can_emit_standalone_elf(mir).map_err(CodegenError::Linker)?;

    let target = match arch {
        PureElfArch::X86_64 => PureStandaloneTarget::LinuxX86_64,
        PureElfArch::Aarch64 => PureStandaloneTarget::LinuxAarch64,
    };

    // 1. Lay out `.rodata` right after ELF headers so virtual addresses are exact before codegen!
    let (rodata, rt_addrs, rodata_map) = layout_standalone_rodata(
        mir,
        ELF_VADDR_BASE + ELF_RODATA_OFFSET as u64,
        ELF_BSS_VADDR,
        false,
    );

    // 2. Compile all user MIR functions & portable Cranelift standalone runtime helpers
    let (helpers, compiled_user) =
        compile_user_and_helpers_for_target(mir, target, &rodata_map, rt_addrs, opt_speed)?;

    // 3. Assemble `.text` blocks & prune unreachable helpers from `_start`
    let main_is_void = mir
        .find_fn("main")
        .is_some_and(|m| m.ret_ty == MirType::Void);
    let (start_code, start_relocs) = build_start_stub(arch, main_is_void);
    let mut blocks: Vec<CompiledBlock> = vec![
        ("_start".to_string(), start_code, start_relocs),
        (
            "__tk_sys_write".to_string(),
            build_syscall_write_stub(arch),
            Vec::new(),
        ),
        (
            "__tk_sys_exit".to_string(),
            build_syscall_exit_stub(arch),
            Vec::new(),
        ),
        (
            "__tk_sys_mmap".to_string(),
            build_syscall_mmap_stub(arch),
            Vec::new(),
        ),
    ];
    blocks.extend(helpers);
    blocks.extend(compiled_user);
    let blocks = prune_reachable_blocks(blocks);

    // 4. Assign exact file offsets and virtual addresses with strict W^X split:
    //    PHDR 0 (PF_R):       [0 .. rodata_end)         at ELF_VADDR_BASE
    //    PHDR 1 (PF_R|PF_X):  [text_file_off .. total)  at ELF_VADDR_BASE + text_vaddr_shift + text_file_off
    //    PHDR 2 (PF_R|PF_W):  zero-disk `.bss` slab     at ELF_BSS_VADDR (0x1000_0000)
    //    PHDR 3 (PF_R|PF_W):  PT_GNU_STACK (non-exec stack)
    let mut image = vec![0u8; ELF_RODATA_OFFSET];
    image.extend_from_slice(&rodata);
    let rodata_end = image.len();
    let text_file_off = align_up(rodata_end, 16);
    image.resize(text_file_off, 0);
    let text_vaddr_shift = align_up(rodata_end.max(1), 0x10000) as u64;
    let text_vaddr_start = ELF_VADDR_BASE + text_vaddr_shift + text_file_off as u64;

    let mut sym_vaddrs: BTreeMap<String, u64> = BTreeMap::new();
    let mut placed_relocs: Vec<(usize, u64, FnReloc)> = Vec::new();

    for (name, bytes, relocs) in blocks {
        let aligned = align_up(image.len(), 16);
        image.resize(aligned, 0);
        let fn_off = image.len();
        let fn_vaddr = ELF_VADDR_BASE + text_vaddr_shift + fn_off as u64;
        sym_vaddrs.insert(name, fn_vaddr);
        image.extend_from_slice(&bytes);
        for r in relocs {
            let patch_off = fn_off + r.offset as usize;
            let patch_vaddr = fn_vaddr + u64::from(r.offset);
            placed_relocs.push((patch_off, patch_vaddr, r));
        }
    }

    // 5. Patch every relocation
    for (patch_off, patch_vaddr, reloc) in placed_relocs {
        let Some(&target_vaddr) = sym_vaddrs.get(&reloc.target) else {
            return Err(CodegenError::Linker(format!(
                "unresolved symbol `{}` in standalone ELF link",
                reloc.target
            )));
        };
        apply_relocation(&mut image, patch_off, patch_vaddr, target_vaddr, &reloc)?;
    }

    // 6. Write ELF64 header (64 bytes) + 4 Program Headers (4 * 56 = 224 bytes) at offset 0
    let entry_vaddr = sym_vaddrs["_start"];
    let rodata_seg_size = rodata_end as u64;
    let text_seg_size = (image.len() - text_file_off) as u64;

    let mut hdr = Vec::with_capacity(ELF_HEADER_SIZE + ELF_PHDR_COUNT * ELF_PHDR_SIZE);
    hdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    hdr.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    hdr.extend_from_slice(&arch.elf_machine().to_le_bytes()); // e_machine
    hdr.extend_from_slice(&1u32.to_le_bytes()); // e_version
    hdr.extend_from_slice(&entry_vaddr.to_le_bytes()); // e_entry
    hdr.extend_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes()); // e_phoff
    hdr.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    hdr.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    hdr.extend_from_slice(&(ELF_HEADER_SIZE as u16).to_le_bytes()); // e_ehsize
    hdr.extend_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
    hdr.extend_from_slice(&(ELF_PHDR_COUNT as u16).to_le_bytes()); // e_phnum
    hdr.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    hdr.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    hdr.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx

    // Program Header 0: PT_LOAD (PF_R only — ELF headers + `.rodata`, strictly non-executable!)
    hdr.extend_from_slice(&1u32.to_le_bytes());
    hdr.extend_from_slice(&4u32.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&ELF_VADDR_BASE.to_le_bytes());
    hdr.extend_from_slice(&ELF_VADDR_BASE.to_le_bytes());
    hdr.extend_from_slice(&rodata_seg_size.to_le_bytes());
    hdr.extend_from_slice(&rodata_seg_size.to_le_bytes());
    hdr.extend_from_slice(&0x10000u64.to_le_bytes());

    // Program Header 1: PT_LOAD (PF_R | PF_X — `.text` code only)
    hdr.extend_from_slice(&1u32.to_le_bytes());
    hdr.extend_from_slice(&5u32.to_le_bytes());
    hdr.extend_from_slice(&(text_file_off as u64).to_le_bytes());
    hdr.extend_from_slice(&text_vaddr_start.to_le_bytes());
    hdr.extend_from_slice(&text_vaddr_start.to_le_bytes());
    hdr.extend_from_slice(&text_seg_size.to_le_bytes());
    hdr.extend_from_slice(&text_seg_size.to_le_bytes());
    hdr.extend_from_slice(&0x10000u64.to_le_bytes());

    // Program Header 2: PT_LOAD (PF_R | PF_W — zero-disk `.bss` for bump-slab metadata)
    hdr.extend_from_slice(&1u32.to_le_bytes());
    hdr.extend_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    hdr.extend_from_slice(&0u64.to_le_bytes()); // p_offset = 0 (aligned to 64 KiB)
    hdr.extend_from_slice(&ELF_BSS_VADDR.to_le_bytes());
    hdr.extend_from_slice(&ELF_BSS_VADDR.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes()); // p_filesz = 0 (zero disk cost)
    hdr.extend_from_slice(&0x10000u64.to_le_bytes()); // p_memsz = 64 KiB zeroed RW
    hdr.extend_from_slice(&0x10000u64.to_le_bytes());

    // Program Header 3: PT_GNU_STACK (RW, non-executable stack)
    hdr.extend_from_slice(&0x6474_e551u32.to_le_bytes());
    hdr.extend_from_slice(&6u32.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&16u64.to_le_bytes());

    debug_assert_eq!(hdr.len(), ELF_HEADER_SIZE + ELF_PHDR_COUNT * ELF_PHDR_SIZE);
    image[..hdr.len()].copy_from_slice(&hdr);

    Ok(image)
}

/// Compile `mir` and write a directly executable standalone static Linux ELF64 file to `out_path`.
pub fn build_standalone_elf_file(
    mir: &MirModule,
    out_path: &Path,
    arch: PureElfArch,
    opt_speed: bool,
) -> Result<(), CodegenError> {
    let target = match arch {
        PureElfArch::X86_64 => PureStandaloneTarget::LinuxX86_64,
        PureElfArch::Aarch64 => PureStandaloneTarget::LinuxAarch64,
    };
    build_standalone_file(mir, out_path, target, opt_speed)
}

/// Compile `mir` in pure Rust (zero external tools) to a standalone executable for any
/// supported [`PureStandaloneTarget`] (Linux ELF64, ad-hoc signed macOS Mach-O 64-bit, or Windows PE32+).
pub fn build_standalone_bytes(
    mir: &MirModule,
    target: PureStandaloneTarget,
    opt_speed: bool,
) -> Result<Vec<u8>, CodegenError> {
    match target {
        PureStandaloneTarget::LinuxX86_64 => {
            build_standalone_elf_bytes(mir, PureElfArch::X86_64, opt_speed)
        }
        PureStandaloneTarget::LinuxAarch64 => {
            build_standalone_elf_bytes(mir, PureElfArch::Aarch64, opt_speed)
        }
        PureStandaloneTarget::MacosArm64 => build_standalone_macho64_bytes(mir, opt_speed),
        PureStandaloneTarget::WindowsX86_64 => build_standalone_pe64_bytes(mir, false, opt_speed),
        PureStandaloneTarget::WindowsArm64 => build_standalone_pe64_bytes(mir, true, opt_speed),
    }
}

/// Compile `mir` and write a standalone executable to `out_path` for any [`PureStandaloneTarget`].
pub fn build_standalone_file(
    mir: &MirModule,
    out_path: &Path,
    target: PureStandaloneTarget,
    opt_speed: bool,
) -> Result<(), CodegenError> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = build_standalone_bytes(mir, target, opt_speed)?;
    std::fs::write(out_path, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn layout_standalone_rodata(
    mir: &MirModule,
    rodata_base_vaddr: u64,
    bss_vaddr: u64,
    pic_mode: bool,
) -> (Vec<u8>, StandaloneRtAddrs, BTreeMap<String, u64>) {
    let mut rodata: Vec<u8> = Vec::new();
    let nl_vaddr = rodata_base_vaddr;
    rodata.push(b'\n');
    let true_vaddr = rodata_base_vaddr + rodata.len() as u64;
    rodata.extend_from_slice(b"true");
    let false_vaddr = rodata_base_vaddr + rodata.len() as u64;
    rodata.extend_from_slice(b"false");

    let mut rodata_map: BTreeMap<String, u64> = BTreeMap::new();
    for f in &mir.functions {
        for bb in &f.blocks {
            for inst in &bb.insts {
                let s_opt = match inst {
                    MirInst::PrintStr(s) | MirInst::ConstStr(_, s) => Some(s),
                    _ => None,
                };
                if let Some(s) = s_opt
                    && !rodata_map.contains_key(s)
                {
                    let addr = rodata_base_vaddr + rodata.len() as u64;
                    rodata.extend_from_slice(s.as_bytes());
                    rodata_map.insert(s.clone(), addr);
                }
            }
        }
    }
    for (cname, vals) in &mir.const_arrays {
        let aligned = align_up(rodata.len(), 8);
        rodata.resize(aligned, 0);
        let addr = rodata_base_vaddr + rodata.len() as u64;
        for &v in vals {
            rodata.extend_from_slice(&v.to_le_bytes());
        }
        rodata_map.insert(format!("__const_arr:{cname}"), addr);
    }
    let addrs = StandaloneRtAddrs {
        nl_vaddr,
        true_vaddr,
        false_vaddr,
        bss_vaddr,
        pic_mode,
    };
    (rodata, addrs, rodata_map)
}

fn compile_user_and_helpers_for_target(
    mir: &MirModule,
    target: PureStandaloneTarget,
    rodata_map: &BTreeMap<String, u64>,
    rt_addrs: StandaloneRtAddrs,
    opt_speed: bool,
) -> Result<(Vec<CompiledBlock>, Vec<CompiledBlock>), CodegenError> {
    let triple = target_lexicon::Triple::from_str(target.triple_str())
        .map_err(|e| CodegenError::Isa(format!("invalid triple: {e}")))?;
    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", if opt_speed { "speed" } else { "none" })
        .map_err(|e| CodegenError::Isa(e.to_string()))?;
    flag_builder
        .set("is_pic", "false")
        .map_err(|e| CodegenError::Isa(e.to_string()))?;
    let isa = cranelift_codegen::isa::lookup(triple)
        .map_err(|e| CodegenError::Isa(format!("unsupported ISA `{target:?}`: {e}")))?
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| CodegenError::Isa(e.to_string()))?;

    let compiled_user: Result<Vec<CompiledBlock>, CodegenError> = mir
        .functions
        .par_iter()
        .map(|f| {
            let mut ctx = Context::new();
            let cc = isa.default_call_conv();
            ctx.func.signature = build_signature(mir, f, isa.as_ref());
            let mut fb_ctx = FunctionBuilderContext::new();
            let mut callees = BTreeMap::new();
            let mut ext_names: Vec<String> = Vec::new();
            for other in &mir.functions {
                let idx = ext_names.len() as u32;
                ext_names.push(other.name.clone());
                let nr = ctx
                    .func
                    .declare_imported_user_function(UserExternalName::new(0, idx));
                let sig_ref = ctx
                    .func
                    .import_signature(build_signature(mir, other, isa.as_ref()));
                let fref = ctx.func.import_function(ExtFuncData {
                    name: ExternalName::user(nr),
                    signature: sig_ref,
                    colocated: true,
                });
                callees.insert(other.name.clone(), fref);
            }
            for &(mir_name, rt_sym, params, returns) in STANDALONE_INTRINSICS {
                if !callees.contains_key(mir_name) {
                    let fref =
                        import_ext(&mut ctx.func, &mut ext_names, cc, rt_sym, params, returns);
                    callees.insert(mir_name.to_string(), fref);
                }
            }
            let rt = RtFuncRefs {
                print_i64: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_print_i64",
                    &[types::I64],
                    &[],
                ),
                print_f64: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_print_f64",
                    &[types::F64],
                    &[],
                ),
                print_str: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_print_str",
                    &[types::I64, types::I64],
                    &[],
                ),
                assert: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_assert",
                    &[types::I64, types::I64],
                    &[],
                ),
                assert_eq: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_assert_eq_i64",
                    &[types::I64, types::I64, types::I64],
                    &[],
                ),
                slice_eq_u8: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_slice_eq_u8",
                    &[types::I64, types::I64, types::I64, types::I64],
                    &[types::I64],
                ),
                clock_now: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_clock_now_ns",
                    &[],
                    &[types::I64],
                ),
                clock_sleep: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_clock_sleep_ns",
                    &[types::I64],
                    &[],
                ),
                rand_next: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_rand_next_u64",
                    &[],
                    &[types::I64],
                ),
                trace_begin: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_trace_begin",
                    &[types::I64, types::I64],
                    &[types::I64],
                ),
                trace_end: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_trace_end",
                    &[types::I64, types::I64],
                    &[],
                ),
                parquet_vwap: import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "tk_rt_parquet_vwap",
                    &[types::I64, types::I64, types::I64, types::I64, types::F64],
                    &[types::I64],
                ),
            };
            let mut sink = if rt_addrs.pic_mode {
                let ro_fn = import_ext(
                    &mut ctx.func,
                    &mut ext_names,
                    cc,
                    "__tk_rodata_ptr",
                    &[types::I64],
                    &[types::I64],
                );
                RodataSink::PicBase {
                    base_fn: ro_fn,
                    offsets: rodata_map,
                }
            } else {
                RodataSink::FixedAddrs(rodata_map)
            };
            lower_mir_fn_to_clif_with_sink(
                mir,
                f,
                &mut ctx.func,
                &mut fb_ctx,
                &callees,
                &rt,
                &mut sink,
            );
            compile_clif_helper(isa.as_ref(), &f.name, &mut ctx, &ext_names)
        })
        .collect();
    let mut helpers = build_cranelift_runtime_helpers(isa.as_ref(), rt_addrs)?;
    helpers.extend(build_standalone_heap_helpers(isa.as_ref(), rt_addrs)?);
    Ok((helpers, compiled_user?))
}

/// Pure-Rust zero-toolchain Apple Silicon macOS Mach-O 64-bit PIE executable emitter (`macos-arm64`)
/// with `LC_LOAD_DYLINKER`, `LC_LOAD_DYLIB`, `LC_BUILD_VERSION`, PC-relative ASLR-safe data/rodata
/// addressing, and automatic pure-Rust `LC_CODE_SIGNATURE` ad-hoc signing (`macho_sign`).
pub fn build_standalone_macho64_bytes(
    mir: &MirModule,
    opt_speed: bool,
) -> Result<Vec<u8>, CodegenError> {
    can_emit_standalone_elf(mir).map_err(CodegenError::Linker)?;

    const MACHO_VM_BASE: u64 = 0x0000_0001_0000_0000;
    const MACHO_RODATA_OFF: usize = 0x400; // headroom for Mach-O header + 13 load commands (<= 920 B)
    const PAGE_ALIGN: usize = 0x4000;
    let target = PureStandaloneTarget::MacosArm64;

    // Pass offsets from `__TEXT` base (`MACHO_RODATA_OFF`) and `pic_mode = true` so every
    // rodata / bss reference resolves PC-relatively through `__tk_rodata_ptr` / `__tk_bss_ptr`!
    let (rodata, rt_addrs, rodata_map) =
        layout_standalone_rodata(mir, MACHO_RODATA_OFF as u64, 0, true);
    let (helpers, compiled_user) =
        compile_user_and_helpers_for_target(mir, target, &rodata_map, rt_addrs, opt_speed)?;

    let main_is_void = mir
        .find_fn("main")
        .is_some_and(|m| m.ret_ty == MirType::Void);

    // Darwin ARM64 syscalls: write = 4, exit = 1, mmap = 197 (x16), trap = svc #0x80
    let mut start_code = Vec::with_capacity(20);
    start_code.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // bl main
    if main_is_void {
        start_code.extend_from_slice(&0xd280_0000u32.to_le_bytes()); // mov x0, #0
    }
    start_code.extend_from_slice(&0xd280_0030u32.to_le_bytes()); // mov x16, #1 (SYS_exit)
    start_code.extend_from_slice(&0xd400_1001u32.to_le_bytes()); // svc #0x80
    start_code.extend_from_slice(&0xd420_0000u32.to_le_bytes()); // brk #0
    let start_relocs = vec![FnReloc {
        offset: 0,
        kind: Reloc::Arm64Call,
        addend: 0,
        target: "main".to_string(),
    }];
    let mut write_stub = Vec::with_capacity(12);
    write_stub.extend_from_slice(&0xd280_0090u32.to_le_bytes()); // mov x16, #4 (SYS_write)
    write_stub.extend_from_slice(&0xd400_1001u32.to_le_bytes()); // svc #0x80
    write_stub.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    let mut exit_stub = Vec::with_capacity(12);
    exit_stub.extend_from_slice(&0xd280_0030u32.to_le_bytes()); // mov x16, #1 (SYS_exit)
    exit_stub.extend_from_slice(&0xd400_1001u32.to_le_bytes()); // svc #0x80
    exit_stub.extend_from_slice(&0xd420_0000u32.to_le_bytes()); // brk #0
    let mut mmap_stub = Vec::with_capacity(36);
    mmap_stub.extend_from_slice(&0xaa00_03e1u32.to_le_bytes()); // mov x1, x0
    mmap_stub.extend_from_slice(&0xd280_0000u32.to_le_bytes()); // mov x0, #0
    mmap_stub.extend_from_slice(&0xd280_0062u32.to_le_bytes()); // mov x2, #3 (PROT_READ|PROT_WRITE)
    mmap_stub.extend_from_slice(&0xd282_0043u32.to_le_bytes()); // mov x3, #0x1002 (MAP_PRIVATE|MAP_ANON)
    mmap_stub.extend_from_slice(&0x9280_0004u32.to_le_bytes()); // mov x4, #-1
    mmap_stub.extend_from_slice(&0xd280_0005u32.to_le_bytes()); // mov x5, #0
    mmap_stub.extend_from_slice(&0xd280_18b0u32.to_le_bytes()); // mov x16, #197 (SYS_mmap)
    mmap_stub.extend_from_slice(&0xd400_1001u32.to_le_bytes()); // svc #0x80
    mmap_stub.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret

    // __tk_rodata_ptr(x0 = off) -> runtime_TEXT_base + off (100% ASLR/PIE safe!)
    let mut rodata_ptr_stub = Vec::with_capacity(12);
    rodata_ptr_stub.extend_from_slice(&0x9000_0001u32.to_le_bytes()); // adrp x1, __tk_text_base
    rodata_ptr_stub.extend_from_slice(&0x8b00_0020u32.to_le_bytes()); // add x0, x1, x0
    rodata_ptr_stub.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    let rodata_ptr_relocs = vec![FnReloc {
        offset: 0,
        kind: Reloc::Aarch64AdrGotPage21,
        addend: 0,
        target: "__tk_text_base".to_string(),
    }];

    // __tk_bss_ptr() -> runtime_DATA_base (16 KiB aligned, low 12 bits = 0)
    let mut bss_ptr_stub = Vec::with_capacity(8);
    bss_ptr_stub.extend_from_slice(&0x9000_0000u32.to_le_bytes()); // adrp x0, __tk_bss
    bss_ptr_stub.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    let bss_ptr_relocs = vec![FnReloc {
        offset: 0,
        kind: Reloc::Aarch64AdrGotPage21,
        addend: 0,
        target: "__tk_bss".to_string(),
    }];

    let mut blocks: Vec<CompiledBlock> = vec![
        ("_start".to_string(), start_code, start_relocs),
        ("__tk_sys_write".to_string(), write_stub, Vec::new()),
        ("__tk_sys_exit".to_string(), exit_stub, Vec::new()),
        ("__tk_sys_mmap".to_string(), mmap_stub, Vec::new()),
        (
            "__tk_rodata_ptr".to_string(),
            rodata_ptr_stub,
            rodata_ptr_relocs,
        ),
        ("__tk_bss_ptr".to_string(), bss_ptr_stub, bss_ptr_relocs),
    ];
    blocks.extend(helpers);
    blocks.extend(compiled_user);
    let blocks = prune_reachable_blocks(blocks);

    let mut image = vec![0u8; MACHO_RODATA_OFF];
    image.extend_from_slice(&rodata);
    let rodata_size = rodata.len();
    let text_off = align_up(image.len(), 16);
    image.resize(text_off, 0);

    let mut sym_vaddrs: BTreeMap<String, u64> = BTreeMap::new();
    let mut placed_relocs: Vec<(usize, u64, FnReloc)> = Vec::new();
    for (name, bytes, relocs) in blocks {
        let aligned = align_up(image.len(), 16);
        image.resize(aligned, 0);
        let fn_off = image.len();
        let fn_vaddr = MACHO_VM_BASE + fn_off as u64;
        sym_vaddrs.insert(name, fn_vaddr);
        image.extend_from_slice(&bytes);
        for r in relocs {
            placed_relocs.push((
                fn_off + r.offset as usize,
                fn_vaddr + u64::from(r.offset),
                r,
            ));
        }
    }
    let text_size = image.len() - text_off;
    let text_seg_size = align_up(image.len(), PAGE_ALIGN);
    image.resize(text_seg_size, 0);

    // Contiguous segment virtual layout required by modern macOS dyld:
    //   __PAGEZERO: [0 .. 0x1_0000_0000)
    //   __TEXT:     [0x1_0000_0000 .. +text_seg_size)
    //   __DATA:     [+text_seg_size .. +PAGE_ALIGN)  (zero-fill __bss, 0 disk bytes)
    //   __LINKEDIT: [+text_seg_size+PAGE_ALIGN .. )  (LC_CODE_SIGNATURE at fileoff = text_seg_size)
    let data_vmaddr = MACHO_VM_BASE + text_seg_size as u64;
    let linkedit_vmaddr = data_vmaddr + PAGE_ALIGN as u64;
    sym_vaddrs.insert("__tk_text_base".to_string(), MACHO_VM_BASE);
    sym_vaddrs.insert("__tk_bss".to_string(), data_vmaddr);

    for (patch_off, patch_vaddr, reloc) in placed_relocs {
        let Some(&target_vaddr) = sym_vaddrs.get(&reloc.target) else {
            return Err(CodegenError::Linker(format!(
                "unresolved symbol `{}` in standalone Mach-O link",
                reloc.target
            )));
        };
        apply_relocation(&mut image, patch_off, patch_vaddr, target_vaddr, &reloc)?;
    }

    let entry_off = sym_vaddrs["_start"] - MACHO_VM_BASE;
    let cputype: u32 = 0x0100_000C; // CPU_TYPE_ARM64
    let cpusubtype: u32 = 0;

    let mut cmds = Vec::with_capacity(960);
    // 1. LC_SEGMENT_64(__PAGEZERO)
    write_macho_segment(&mut cmds, "__PAGEZERO", 0, MACHO_VM_BASE, 0, 0, 0, 0, 0);
    // 2. LC_SEGMENT_64(__TEXT) with 2 sections (`__const`, `__text`)
    write_macho_segment(
        &mut cmds,
        "__TEXT",
        MACHO_VM_BASE,
        text_seg_size as u64,
        0,
        text_seg_size as u64,
        5,
        5,
        2,
    );
    write_macho_section(
        &mut cmds,
        "__const",
        "__TEXT",
        MACHO_VM_BASE + MACHO_RODATA_OFF as u64,
        rodata_size as u64,
        MACHO_RODATA_OFF as u32,
        3,
        0,
    );
    write_macho_section(
        &mut cmds,
        "__text",
        "__TEXT",
        MACHO_VM_BASE + text_off as u64,
        text_size as u64,
        text_off as u32,
        4,
        0x8000_0400, // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    );
    // 3. LC_SEGMENT_64(__DATA) — contiguous RW zerofill `__bss` for bump-slab & sbuf stack
    write_macho_segment(
        &mut cmds,
        "__DATA",
        data_vmaddr,
        PAGE_ALIGN as u64,
        text_seg_size as u64,
        0,
        3,
        3,
        1,
    );
    write_macho_section(
        &mut cmds,
        "__bss",
        "__DATA",
        data_vmaddr,
        PAGE_ALIGN as u64,
        0,
        4,
        0x0000_0001, // S_ZEROFILL
    );
    // 4. LC_SEGMENT_64(__LINKEDIT) (populated by `ensure_adhoc_macho_signed`)
    write_macho_segment(
        &mut cmds,
        "__LINKEDIT",
        linkedit_vmaddr,
        PAGE_ALIGN as u64,
        text_seg_size as u64,
        0,
        1,
        1,
        0,
    );
    // 5. LC_DYLD_INFO_ONLY (0x8000_0022, 48 bytes)
    cmds.extend_from_slice(&0x8000_0022u32.to_le_bytes());
    cmds.extend_from_slice(&48u32.to_le_bytes());
    cmds.resize(cmds.len() + 40, 0);
    // 6. LC_SYMTAB (0x02, 24 bytes)
    cmds.extend_from_slice(&0x02u32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.resize(cmds.len() + 16, 0);
    // 7. LC_DYSYMTAB (0x0B, 80 bytes)
    cmds.extend_from_slice(&0x0Bu32.to_le_bytes());
    cmds.extend_from_slice(&80u32.to_le_bytes());
    cmds.resize(cmds.len() + 72, 0);
    // 8. LC_LOAD_DYLINKER (0x0E, 32 bytes: "/usr/lib/dyld\0")
    cmds.extend_from_slice(&0x0Eu32.to_le_bytes());
    cmds.extend_from_slice(&32u32.to_le_bytes());
    cmds.extend_from_slice(&12u32.to_le_bytes());
    cmds.extend_from_slice(b"/usr/lib/dyld\0\0\0\0\0\0\0");
    // 9. LC_UUID (0x1B, 24 bytes)
    let uuid = blake3::hash(&image[MACHO_RODATA_OFF..]);
    cmds.extend_from_slice(&0x1Bu32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid.as_bytes()[..16]);
    // 10. LC_BUILD_VERSION (0x32, 24 bytes: PLATFORM_MACOS, minos 13.0, sdk 13.0)
    cmds.extend_from_slice(&0x32u32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&1u32.to_le_bytes()); // PLATFORM_MACOS
    cmds.extend_from_slice(&0x000D_0000u32.to_le_bytes()); // minos 13.0.0
    cmds.extend_from_slice(&0x000D_0000u32.to_le_bytes()); // sdk 13.0.0
    cmds.extend_from_slice(&0u32.to_le_bytes()); // ntools = 0
    // 11. LC_MAIN (0x8000_0028, 24 bytes)
    cmds.extend_from_slice(&0x8000_0028u32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&entry_off.to_le_bytes());
    cmds.extend_from_slice(&0u64.to_le_bytes());
    // 12. LC_LOAD_DYLIB (0x0C, 56 bytes: "/usr/lib/libSystem.B.dylib\0")
    cmds.extend_from_slice(&0x0Cu32.to_le_bytes());
    cmds.extend_from_slice(&56u32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes()); // name offset
    cmds.extend_from_slice(&2u32.to_le_bytes()); // timestamp
    cmds.extend_from_slice(&0x054F_0000u32.to_le_bytes()); // current_version 1359.0.0
    cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_version 1.0.0
    cmds.extend_from_slice(b"/usr/lib/libSystem.B.dylib\0\0\0\0\0\0");

    let mut hdr = Vec::with_capacity(32 + cmds.len());
    hdr.extend_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
    hdr.extend_from_slice(&cputype.to_le_bytes());
    hdr.extend_from_slice(&cpusubtype.to_le_bytes());
    hdr.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    hdr.extend_from_slice(&12u32.to_le_bytes()); // ncmds (13 after LC_CODE_SIGNATURE)
    hdr.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&0x0020_0085u32.to_le_bytes()); // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
    hdr.extend_from_slice(&0u32.to_le_bytes()); // reserved
    hdr.extend_from_slice(&cmds);

    debug_assert!(hdr.len() + 16 <= MACHO_RODATA_OFF);
    image[..hdr.len()].copy_from_slice(&hdr);

    // Automatically apply Apple Silicon / macOS ad-hoc `LC_CODE_SIGNATURE` in pure Rust!
    crate::macho_sign::ensure_adhoc_macho_signed(&mut image, &mir.name)
        .map_err(|e| CodegenError::Linker(format!("Mach-O ad-hoc signing failed: {e}")))?;
    crate::macho_sign::verify_macho_signature(&image)
        .map_err(|e| CodegenError::Linker(format!("Mach-O signature verification failed: {e}")))?;

    Ok(image)
}

#[allow(clippy::too_many_arguments)]
fn write_macho_segment(
    out: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
) {
    let cmdsize = 72u32 + nsects * 80;
    out.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    out.extend_from_slice(&cmdsize.to_le_bytes());
    let mut name_buf = [0u8; 16];
    let nb = name.as_bytes();
    name_buf[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
    out.extend_from_slice(&name_buf);
    out.extend_from_slice(&vmaddr.to_le_bytes());
    out.extend_from_slice(&vmsize.to_le_bytes());
    out.extend_from_slice(&fileoff.to_le_bytes());
    out.extend_from_slice(&filesize.to_le_bytes());
    out.extend_from_slice(&maxprot.to_le_bytes());
    out.extend_from_slice(&initprot.to_le_bytes());
    out.extend_from_slice(&nsects.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

#[allow(clippy::too_many_arguments)]
fn write_macho_section(
    out: &mut Vec<u8>,
    sectname: &str,
    segname: &str,
    addr: u64,
    size: u64,
    offset: u32,
    align: u32,
    flags: u32,
) {
    let mut sb = [0u8; 16];
    sb[..sectname.len().min(16)].copy_from_slice(&sectname.as_bytes()[..sectname.len().min(16)]);
    let mut gb = [0u8; 16];
    gb[..segname.len().min(16)].copy_from_slice(&segname.as_bytes()[..segname.len().min(16)]);
    out.extend_from_slice(&sb);
    out.extend_from_slice(&gb);
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&align.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reloff
    out.extend_from_slice(&0u32.to_le_bytes()); // nreloc
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
}

/// Emit ARM64 instructions to materialize a 48-bit IAT virtual address into `x16`, load the
/// imported function pointer (`ldr x16, [x16]`), and either `blr x16` or tail-branch `br x16`.
fn emit_arm64_call_iat(code: &mut Vec<u8>, iat_vaddr: u64, tail: bool) {
    let lo0 = (iat_vaddr & 0xffff) as u32;
    let lo1 = ((iat_vaddr >> 16) & 0xffff) as u32;
    let lo2 = ((iat_vaddr >> 32) & 0xffff) as u32;
    code.extend_from_slice(&(0xd280_0010u32 | (lo0 << 5)).to_le_bytes()); // movz x16, #lo0
    code.extend_from_slice(&(0xf2a0_0010u32 | (lo1 << 5)).to_le_bytes()); // movk x16, #lo1, lsl #16
    code.extend_from_slice(&(0xf2c0_0010u32 | (lo2 << 5)).to_le_bytes()); // movk x16, #lo2, lsl #32
    code.extend_from_slice(&0xf940_0210u32.to_le_bytes()); // ldr x16, [x16]
    let br_inst: u32 = if tail { 0xd61f_0200 } else { 0xd63f_0200 }; // br x16 / blr x16
    code.extend_from_slice(&br_inst.to_le_bytes());
}

/// Pure-Rust zero-toolchain Windows PE32+ (`windows-x86_64` & `windows-arm64`) standalone `.exe` emitter.
///
/// Imports `ExitProcess`, `GetStdHandle`, `WriteFile`, and `VirtualAlloc` directly from `kernel32.dll`
/// via a synthesized `.idata` Import Directory + IAT, with a zero-disk `.bss` section for heap slab state.
pub fn build_standalone_pe64_bytes(
    mir: &MirModule,
    is_arm64: bool,
    opt_speed: bool,
) -> Result<Vec<u8>, CodegenError> {
    can_emit_standalone_elf(mir).map_err(CodegenError::Linker)?;

    const PE_IMAGE_BASE: u64 = 0x0000_0001_4000_0000;
    const SECT_ALIGN: usize = 0x1000;
    const FILE_ALIGN: usize = 0x200;
    const RDATA_RVA: u32 = 0x1000;

    let target = if is_arm64 {
        PureStandaloneTarget::WindowsArm64
    } else {
        PureStandaloneTarget::WindowsX86_64
    };

    // 1. Pre-compute `.rdata`, `.idata`, and `.bss` RVAs before codegen so every address is exact!
    // First compute `.rdata` size with a placeholder `bss_vaddr`, then finalize exact `rt_addrs`.
    let (rodata_probe, _, _) =
        layout_standalone_rodata(mir, PE_IMAGE_BASE + u64::from(RDATA_RVA), 0, false);
    let rdata_vsize = rodata_probe.len().max(1);
    let rdata_raw_size = align_up(rdata_vsize, FILE_ALIGN);
    let idata_rva = RDATA_RVA + align_up(rdata_vsize, SECT_ALIGN) as u32;

    // 2. Synthesize `.idata` section importing 4 Win32 APIs from `kernel32.dll`:
    //   0x00: Import Directory Table (2 * 20 = 40 bytes: kernel32 + null terminator)
    //   0x28: OriginalFirstThunk / ILT (5 * 8 = 40 bytes: 4 thunks + 0)
    //   0x50: FirstThunk / IAT (5 * 8 = 40 bytes: 4 thunks + 0)
    //   0x78: Hint/Name entries + "kernel32.dll\0"
    let mut idata = vec![0u8; 0x78];
    let ilt_rva = idata_rva + 0x28;
    let iat_rva = idata_rva + 0x50;

    let mut hn_rvas = [0u64; 4];
    for (idx, sym) in ["ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc"]
        .iter()
        .enumerate()
    {
        let aligned = align_up(idata.len(), 2);
        idata.resize(aligned, 0);
        hn_rvas[idx] = u64::from(idata_rva + idata.len() as u32);
        idata.extend_from_slice(&0u16.to_le_bytes()); // hint = 0
        idata.extend_from_slice(sym.as_bytes());
        idata.push(0);
    }
    let dll_name_rva = idata_rva + idata.len() as u32;
    idata.extend_from_slice(b"kernel32.dll\0");

    idata[0..4].copy_from_slice(&ilt_rva.to_le_bytes());
    idata[12..16].copy_from_slice(&dll_name_rva.to_le_bytes());
    idata[16..20].copy_from_slice(&iat_rva.to_le_bytes());
    for (idx, &hn) in hn_rvas.iter().enumerate() {
        idata[0x28 + idx * 8..0x28 + (idx + 1) * 8].copy_from_slice(&hn.to_le_bytes());
        idata[0x50 + idx * 8..0x50 + (idx + 1) * 8].copy_from_slice(&hn.to_le_bytes());
    }
    let idata_vsize = idata.len();
    let idata_raw_size = align_up(idata_vsize, FILE_ALIGN);
    let bss_rva = idata_rva + align_up(idata_vsize, SECT_ALIGN) as u32;
    let bss_vsize = SECT_ALIGN;
    let text_rva = bss_rva + SECT_ALIGN as u32;

    let (rodata, rt_addrs, rodata_map) = layout_standalone_rodata(
        mir,
        PE_IMAGE_BASE + u64::from(RDATA_RVA),
        PE_IMAGE_BASE + u64::from(bss_rva),
        false,
    );
    debug_assert_eq!(rodata.len(), rodata_probe.len());

    let iat_exit_vaddr = PE_IMAGE_BASE + u64::from(iat_rva);
    let iat_getstd_vaddr = PE_IMAGE_BASE + u64::from(iat_rva + 8);
    let iat_write_vaddr = PE_IMAGE_BASE + u64::from(iat_rva + 16);
    let iat_valloc_vaddr = PE_IMAGE_BASE + u64::from(iat_rva + 24);

    // 3. Compile user MIR + Cranelift standalone runtime helpers under target Windows ABI
    let (helpers, compiled_user) =
        compile_user_and_helpers_for_target(mir, target, &rodata_map, rt_addrs, opt_speed)?;

    let main_is_void = mir
        .find_fn("main")
        .is_some_and(|m| m.ret_ty == MirType::Void);

    let (
        start_code,
        start_relocs,
        write_stub,
        write_relocs,
        exit_stub,
        exit_relocs,
        mmap_stub,
        mmap_relocs,
    ) = if is_arm64 {
        // Windows ARM64 (AAPCS64) stubs using direct 48-bit IAT loads
        let mut sc = Vec::with_capacity(40);
        sc.extend_from_slice(&0xa9bf_7bfdu32.to_le_bytes()); // stp x29, x30, [sp, #-16]!
        sc.extend_from_slice(&0x9400_0000u32.to_le_bytes()); // bl main (offset 4)
        if main_is_void {
            sc.extend_from_slice(&0xd280_0000u32.to_le_bytes()); // mov x0, #0
        }
        emit_arm64_call_iat(&mut sc, iat_exit_vaddr, false);
        sc.extend_from_slice(&0xd420_0000u32.to_le_bytes()); // brk #0
        let srel = vec![FnReloc {
            offset: 4,
            kind: Reloc::Arm64Call,
            addend: 0,
            target: "main".to_string(),
        }];

        let mut ex = Vec::with_capacity(20);
        emit_arm64_call_iat(&mut ex, iat_exit_vaddr, true);

        let mut mm = Vec::with_capacity(36);
        mm.extend_from_slice(&0xaa00_03e1u32.to_le_bytes()); // mov x1, x0 (dwSize)
        mm.extend_from_slice(&0xd280_0000u32.to_le_bytes()); // mov x0, #0 (NULL)
        mm.extend_from_slice(&0xd286_0002u32.to_le_bytes()); // mov x2, #0x3000 (MEM_COMMIT|MEM_RESERVE)
        mm.extend_from_slice(&0xd280_0083u32.to_le_bytes()); // mov x3, #4 (PAGE_READWRITE)
        emit_arm64_call_iat(&mut mm, iat_valloc_vaddr, true);

        let mut w = Vec::with_capacity(96);
        w.extend_from_slice(&0xa9bd_7bfdu32.to_le_bytes()); // stp x29, x30, [sp, #-48]!
        w.extend_from_slice(&0xa901_53f3u32.to_le_bytes()); // stp x19, x20, [sp, #16]
        w.extend_from_slice(&0xaa01_03f3u32.to_le_bytes()); // mov x19, x1 (ptr)
        w.extend_from_slice(&0xaa02_03f4u32.to_le_bytes()); // mov x20, x2 (len)
        w.extend_from_slice(&0x9280_0140u32.to_le_bytes()); // movn x0, #10 (-11 = STD_OUTPUT_HANDLE)
        emit_arm64_call_iat(&mut w, iat_getstd_vaddr, false);
        w.extend_from_slice(&0xaa13_03e1u32.to_le_bytes()); // mov x1, x19
        w.extend_from_slice(&0xaa14_03e2u32.to_le_bytes()); // mov x2, x20
        w.extend_from_slice(&0x9100_83e3u32.to_le_bytes()); // add x3, sp, #32 (&written)
        w.extend_from_slice(&0xd280_0004u32.to_le_bytes()); // mov x4, #0 (lpOverlapped)
        emit_arm64_call_iat(&mut w, iat_write_vaddr, false);
        w.extend_from_slice(&0xb940_23e0u32.to_le_bytes()); // ldr w0, [sp, #32]
        w.extend_from_slice(&0xa941_53f3u32.to_le_bytes()); // ldp x19, x20, [sp, #16]
        w.extend_from_slice(&0xa8c3_7bfdu32.to_le_bytes()); // ldp x29, x30, [sp], #48
        w.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
        (sc, srel, w, Vec::new(), ex, Vec::new(), mm, Vec::new())
    } else {
        // Win64 x86_64 stubs
        let mut sc = vec![0x48, 0x83, 0xec, 0x28, 0xe8, 0x00, 0x00, 0x00, 0x00];
        if main_is_void {
            sc.extend_from_slice(&[0x31, 0xc9]); // xor ecx, ecx
        } else {
            sc.extend_from_slice(&[0x89, 0xc1]); // mov ecx, eax
        }
        let exit_rel_off = (sc.len() + 2) as u32;
        sc.extend_from_slice(&[0xff, 0x15, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x0b]);
        let srel = vec![
            FnReloc {
                offset: 5,
                kind: Reloc::X86CallPCRel4,
                addend: -4,
                target: "main".to_string(),
            },
            FnReloc {
                offset: exit_rel_off,
                kind: Reloc::X86PCRel4,
                addend: -4,
                target: "__iat_ExitProcess".to_string(),
            },
        ];

        let ex = vec![
            0x48, 0x83, 0xec, 0x28, 0xff, 0x15, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x0b,
        ];
        let erel = vec![FnReloc {
            offset: 6,
            kind: Reloc::X86PCRel4,
            addend: -4,
            target: "__iat_ExitProcess".to_string(),
        }];

        // __tk_sys_mmap(rcx=size) -> VirtualAlloc(NULL, size, 0x3000, 0x04)
        let mut mm = vec![
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0x48, 0x89, 0xca, // mov rdx, rcx (dwSize)
            0x31, 0xc9, // xor ecx, ecx (NULL)
            0x41, 0xb8, 0x00, 0x30, 0x00, 0x00, // mov r8d, 0x3000
            0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, 0x04
            0xff, 0x15, 0x00, 0x00, 0x00, 0x00, // call [rip + __iat_VirtualAlloc]
        ];
        let va_rel_off = (mm.len() - 4) as u32;
        mm.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp, 0x28; ret
        let mrel = vec![FnReloc {
            offset: va_rel_off,
            kind: Reloc::X86PCRel4,
            addend: -4,
            target: "__iat_VirtualAlloc".to_string(),
        }];

        let mut w = vec![
            0x56, // push rsi
            0x57, // push rdi
            0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
            0x48, 0x89, 0xd6, // mov rsi, rdx (ptr)
            0x4c, 0x89, 0xc7, // mov rdi, r8  (len)
            0xb9, 0xf5, 0xff, 0xff, 0xff, // mov ecx, -11 (STD_OUTPUT_HANDLE)
            0xff, 0x15, 0x00, 0x00, 0x00, 0x00, // call [rip + __iat_GetStdHandle]
        ];
        let getstd_rel_off = (w.len() - 4) as u32;
        w.extend_from_slice(&[
            0x48, 0x89, 0xc1, // mov rcx, rax (hOut)
            0x48, 0x89, 0xf2, // mov rdx, rsi (buf)
            0x41, 0x89, 0xf8, // mov r8d, edi (len)
            0x4c, 0x8d, 0x4c, 0x24, 0x28, // lea r9, [rsp + 0x28] (&written)
            0x48, 0xc7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x20], 0
            0xff, 0x15, 0x00, 0x00, 0x00, 0x00, // call [rip + __iat_WriteFile]
        ]);
        let writefile_rel_off = (w.len() - 4) as u32;
        w.extend_from_slice(&[
            0x8b, 0x44, 0x24, 0x28, // mov eax, [rsp+0x28]
            0x48, 0x83, 0xc4, 0x38, // add rsp, 0x38
            0x5f, // pop rdi
            0x5e, // pop rsi
            0xc3, // ret
        ]);
        let wrel = vec![
            FnReloc {
                offset: getstd_rel_off,
                kind: Reloc::X86PCRel4,
                addend: -4,
                target: "__iat_GetStdHandle".to_string(),
            },
            FnReloc {
                offset: writefile_rel_off,
                kind: Reloc::X86PCRel4,
                addend: -4,
                target: "__iat_WriteFile".to_string(),
            },
        ];
        (sc, srel, w, wrel, ex, erel, mm, mrel)
    };

    let mut blocks: Vec<CompiledBlock> = vec![
        ("_start".to_string(), start_code, start_relocs),
        ("__tk_sys_write".to_string(), write_stub, write_relocs),
        ("__tk_sys_exit".to_string(), exit_stub, exit_relocs),
        ("__tk_sys_mmap".to_string(), mmap_stub, mmap_relocs),
    ];
    blocks.extend(helpers);
    blocks.extend(compiled_user);
    let blocks = prune_reachable_blocks(blocks);

    // 4. Assemble `.text` section bytes & patch relocations
    let mut text_sec: Vec<u8> = Vec::new();
    let mut sym_vaddrs: BTreeMap<String, u64> = BTreeMap::new();
    sym_vaddrs.insert("__iat_ExitProcess".to_string(), iat_exit_vaddr);
    sym_vaddrs.insert("__iat_GetStdHandle".to_string(), iat_getstd_vaddr);
    sym_vaddrs.insert("__iat_WriteFile".to_string(), iat_write_vaddr);
    sym_vaddrs.insert("__iat_VirtualAlloc".to_string(), iat_valloc_vaddr);
    let mut placed_relocs: Vec<(usize, u64, FnReloc)> = Vec::new();

    for (name, bytes, relocs) in blocks {
        let aligned = align_up(text_sec.len(), 16);
        text_sec.resize(aligned, 0);
        let fn_off = text_sec.len();
        let fn_vaddr = PE_IMAGE_BASE + u64::from(text_rva) + fn_off as u64;
        sym_vaddrs.insert(name, fn_vaddr);
        text_sec.extend_from_slice(&bytes);
        for r in relocs {
            placed_relocs.push((
                fn_off + r.offset as usize,
                fn_vaddr + u64::from(r.offset),
                r,
            ));
        }
    }
    for (patch_off, patch_vaddr, reloc) in placed_relocs {
        let Some(&target_vaddr) = sym_vaddrs.get(&reloc.target) else {
            return Err(CodegenError::Linker(format!(
                "unresolved symbol `{}` in standalone PE64 link",
                reloc.target
            )));
        };
        apply_relocation(&mut text_sec, patch_off, patch_vaddr, target_vaddr, &reloc)?;
    }

    let text_vsize = text_sec.len().max(1);
    let text_raw_size = align_up(text_vsize, FILE_ALIGN);
    let size_of_image = text_rva + align_up(text_vsize, SECT_ALIGN) as u32;
    let entry_rva = (sym_vaddrs["_start"] - PE_IMAGE_BASE) as u32;

    // 5. Emit DOS header + PE32+ headers + 4 section headers (0x148 + 4*40 = 0x1E8 <= 0x200)
    let rdata_file_off = FILE_ALIGN as u32;
    let idata_file_off = rdata_file_off + rdata_raw_size as u32;
    let text_file_off = idata_file_off + idata_raw_size as u32;
    let pe_machine: u16 = if is_arm64 { 0xAA64 } else { 0x8664 };

    let mut pe = vec![0u8; FILE_ALIGN];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew = 0x40
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&pe_machine.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&4u16.to_le_bytes()); // NumberOfSections = 4
    pe[0x54..0x56].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    pe[0x56..0x58].copy_from_slice(&0x0023u16.to_le_bytes()); // RELOCS_STRIPPED | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = 0x58usize;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // Magic = PE32+
    pe[opt + 4..opt + 8].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // SizeOfCode
    pe[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes()); // AddressOfEntryPoint
    pe[opt + 20..opt + 24].copy_from_slice(&text_rva.to_le_bytes()); // BaseOfCode
    pe[opt + 24..opt + 32].copy_from_slice(&PE_IMAGE_BASE.to_le_bytes()); // ImageBase
    pe[opt + 32..opt + 36].copy_from_slice(&(SECT_ALIGN as u32).to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&(FILE_ALIGN as u32).to_le_bytes());
    pe[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
    pe[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&(FILE_ALIGN as u32).to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem = WINDOWS_CUI
    pe[opt + 70..opt + 72].copy_from_slice(&0x8100u16.to_le_bytes()); // NX_COMPAT | TERMINAL_SERVER_AWARE (fixed ImageBase)
    pe[opt + 72..opt + 80].copy_from_slice(&(0x10_0000u64).to_le_bytes());
    pe[opt + 80..opt + 88].copy_from_slice(&(0x1000u64).to_le_bytes());
    pe[opt + 88..opt + 96].copy_from_slice(&(0x10_0000u64).to_le_bytes());
    pe[opt + 96..opt + 104].copy_from_slice(&(0x1000u64).to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // DataDirectory[1] = Import Table
    pe[opt + 120..opt + 124].copy_from_slice(&idata_rva.to_le_bytes());
    pe[opt + 124..opt + 128].copy_from_slice(&(40u32).to_le_bytes());
    // DataDirectory[12] = IAT (5 * 8 = 40 bytes)
    pe[opt + 208..opt + 212].copy_from_slice(&iat_rva.to_le_bytes());
    pe[opt + 212..opt + 216].copy_from_slice(&(40u32).to_le_bytes());

    write_pe_section(
        &mut pe,
        0x148,
        b".rdata\0\0",
        rdata_vsize as u32,
        RDATA_RVA,
        rdata_raw_size as u32,
        rdata_file_off,
        0x4000_0040,
    );
    write_pe_section(
        &mut pe,
        0x148 + 40,
        b".idata\0\0",
        idata_vsize as u32,
        idata_rva,
        idata_raw_size as u32,
        idata_file_off,
        0xC000_0040,
    );
    write_pe_section(
        &mut pe,
        0x148 + 80,
        b".bss\0\0\0\0",
        bss_vsize as u32,
        bss_rva,
        0,
        0,
        0xC000_0080, // CNT_UNINITIALIZED_DATA | MEM_READ | MEM_WRITE
    );
    write_pe_section(
        &mut pe,
        0x148 + 120,
        b".text\0\0\0",
        text_vsize as u32,
        text_rva,
        text_raw_size as u32,
        text_file_off,
        0x6000_0020,
    );

    let mut rdata_padded = rodata;
    rdata_padded.resize(rdata_raw_size, 0);
    pe.extend_from_slice(&rdata_padded);

    let mut idata_padded = idata;
    idata_padded.resize(idata_raw_size, 0);
    pe.extend_from_slice(&idata_padded);

    let mut text_padded = text_sec;
    text_padded.resize(text_raw_size, 0);
    pe.extend_from_slice(&text_padded);

    Ok(pe)
}

#[allow(clippy::too_many_arguments)]
fn write_pe_section(
    pe: &mut [u8],
    off: usize,
    name: &[u8; 8],
    vsize: u32,
    rva: u32,
    raw_size: u32,
    raw_off: u32,
    characteristics: u32,
) {
    pe[off..off + 8].copy_from_slice(name);
    pe[off + 8..off + 12].copy_from_slice(&vsize.to_le_bytes());
    pe[off + 12..off + 16].copy_from_slice(&rva.to_le_bytes());
    pe[off + 16..off + 20].copy_from_slice(&raw_size.to_le_bytes());
    pe[off + 20..off + 24].copy_from_slice(&raw_off.to_le_bytes());
    pe[off + 36..off + 40].copy_from_slice(&characteristics.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::Object as _;

    fn compile_src_to_mir(src: &str) -> MirModule {
        let mut sm = tektite_span::SourceMap::new();
        let fid = sm.add_file("pure.tek", src);
        let mut diags = tektite_diag::DiagBag::new();
        let prog = tektite_syntax::parse(fid, src, &mut diags);
        assert!(!diags.has_errors(), "parse errors: {:?}", diags.items());
        let hir = tektite_hir::lower("pure", &prog, &mut diags);
        let (env, rep) = tektite_types::check_module(
            &hir,
            &tektite_types::CapabilityPolicy::default(),
            &mut diags,
        );
        assert!(!diags.has_errors(), "type errors: {:?}", diags.items());
        tektite_mir::lower_to_mir(&hir, &env, &rep)
    }

    #[test]
    fn emits_valid_static_elf64_for_x86_64_and_aarch64() {
        let mir = compile_src_to_mir(
            r#"
fn fib(n: i64) -> i64 {
    if n <= 1 { return n }
    return fib(n - 1) + fib(n - 2)
}
pub fn main() -> i64 needs { Stdout } {
    let f = fib(12)
    Stdout.writeln("standalone-elf-ok")
    Stdout.writeln(f)
    Stdout.writeln(-42)
    Stdout.writeln(0)
    Stdout.writeln(-9223372036854775807 - 1)
    assert_eq(f, 144)
    return f - 144
}
"#,
        );

        for arch in [PureElfArch::X86_64, PureElfArch::Aarch64] {
            let elf = build_standalone_elf_bytes(&mir, arch, true)
                .unwrap_or_else(|e| panic!("standalone ELF failed for {arch:?}: {e}"));
            assert!(
                elf.len() < 16_384,
                "expected tiny static ELF, got {} bytes",
                elf.len()
            );
            let parsed = object::File::parse(&*elf).expect("object::File::parse valid ELF");
            assert_eq!(parsed.format(), object::BinaryFormat::Elf);
            let expected_arch = match arch {
                PureElfArch::X86_64 => object::Architecture::X86_64,
                PureElfArch::Aarch64 => object::Architecture::Aarch64,
            };
            assert_eq!(parsed.architecture(), expected_arch);
        }

        // On Linux x86_64 hosts, actually execute the pure-Rust linked binary!
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_fib");
            build_standalone_elf_file(&mir, &bin, PureElfArch::X86_64, true)
                .expect("write standalone elf");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute pure-rust standalone elf");
            assert!(
                out.status.success(),
                "standalone ELF exited with {:?}, stderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "standalone-elf-ok\n144\n-42\n0\n-9223372036854775808\n"
            );
        }
    }

    #[test]
    fn emits_valid_standalone_all_six_targets_and_const_array() {
        let mir = compile_src_to_mir(
            r#"
const LUT: [i64; 8] = [3, 1, 4, 1, 5, 9, 2, 6]

pub fn main() -> i64 needs { Stdout } {
    var acc: i64 = 0
    for i in 0..8 {
        acc = acc + LUT[i]
    }
    Stdout.writeln("multi-os-ok")
    Stdout.writeln(acc)
    return acc - 31
}
"#,
        );

        // 1. Apple Silicon macOS ARM64 Mach-O 64-bit (ad-hoc signed & verified in pure Rust!)
        let macho = build_standalone_bytes(&mir, PureStandaloneTarget::MacosArm64, true)
            .expect("standalone Mach-O failed for MacosArm64");
        let parsed = object::File::parse(&*macho).expect("valid Mach-O 64-bit");
        assert_eq!(parsed.format(), object::BinaryFormat::MachO);
        assert_eq!(parsed.architecture(), object::Architecture::Aarch64);
        crate::macho_sign::verify_macho_signature(&macho).expect("Mach-O signature invalid");

        // 2. Windows x86_64 & ARM64 PE32+ `.exe` with 4 `kernel32.dll` imports
        for (target, expected_arch) in [
            (
                PureStandaloneTarget::WindowsX86_64,
                object::Architecture::X86_64,
            ),
            (
                PureStandaloneTarget::WindowsArm64,
                object::Architecture::Aarch64,
            ),
        ] {
            let pe = build_standalone_bytes(&mir, target, true)
                .unwrap_or_else(|e| panic!("standalone PE64 failed for {target:?}: {e}"));
            let parsed_pe = object::File::parse(&*pe).expect("valid PE32+ binary");
            assert_eq!(parsed_pe.format(), object::BinaryFormat::Pe);
            assert_eq!(parsed_pe.architecture(), expected_arch);
            let imports = parsed_pe.imports().expect("PE imports readable");
            let import_names: Vec<String> = imports
                .iter()
                .map(|imp| String::from_utf8_lossy(imp.name()).to_string())
                .collect();
            for req in ["ExitProcess", "GetStdHandle", "WriteFile", "VirtualAlloc"] {
                assert!(
                    import_names.iter().any(|s| s == req),
                    "missing `{req}` in {target:?} imports: {import_names:?}"
                );
            }
        }

        // 3. Live execution on host OS (Linux x86_64, macOS, Windows)
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_lut");
            build_standalone_file(&mir, &bin, PureStandaloneTarget::LinuxX86_64, true)
                .expect("write standalone elf with const array");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute standalone const array elf");
            assert!(out.status.success(), "exit {:?}", out.status);
            assert_eq!(String::from_utf8_lossy(&out.stdout), "multi-os-ok\n31\n");
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_lut_mac");
            build_standalone_file(&mir, &bin, PureStandaloneTarget::MacosArm64, true)
                .expect("write standalone macho64");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute standalone macho64");
            assert!(out.status.success(), "exit {:?}", out.status);
            assert_eq!(String::from_utf8_lossy(&out.stdout), "multi-os-ok\n31\n");
        }

        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_lut.exe");
            build_standalone_file(&mir, &bin, PureStandaloneTarget::WindowsX86_64, true)
                .expect("write standalone pe64");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute standalone pe64");
            assert!(out.status.success(), "exit {:?}", out.status);
            assert_eq!(String::from_utf8_lossy(&out.stdout), "multi-os-ok\n31\n");
        }
    }

    #[test]
    fn standalone_heap_containers_vec_map_buf_arr_str_work_all_targets_and_live_exec() {
        let mir = compile_src_to_mir(
            r#"
fn sum_bytes(s: Slice<u8>) -> i64 {
    var acc: i64 = 0
    var i: usize = 0
    while i < s.len {
        acc = acc + s[i]
        i = i + 1
    }
    return acc
}

pub fn main() -> i64 needs { Stdout } {
    // 1. Vec<i64> with growth beyond initial capacity
    let v = vec_new()
    for i in 1..25 {
        vec_push(v, i * 10)
    }
    assert_eq(vec_len(v), 24)
    assert_eq(vec_get(v, 0), 10)
    assert_eq(vec_get(v, 23), 240)
    vec_set(v, 0, 100)
    let popped = vec_pop(v)
    assert_eq(popped, 240)
    let vsum = vec_sum(v)

    // 2. Map<i64, i64> with growth/rehash + delete + tombstone reuse
    let m = map_new()
    for k in 0..40 {
        map_set(m, k * 7, k * 100 + 3)
    }
    assert_eq(map_len(m), 40)
    assert_eq(map_get(m, 70, -1), 1003)
    assert_eq(map_has(m, 70), 1)
    assert_eq(map_del(m, 70), 1)
    assert_eq(map_has(m, 70), 0)
    assert_eq(map_get(m, 70, -99), -99)
    assert_eq(map_len(m), 39)
    map_set(m, 70, 5555)
    assert_eq(map_get(m, 70, -1), 5555)
    assert_eq(map_len(m), 40)

    // 3. IntArr resize + set/get
    let a = arr_new(4)
    arr_resize(a, 10)
    arr_set(a, 9, 777)
    assert_eq(arr_len(a), 10)
    assert_eq(arr_get(a, 9), 777)

    // 4. ByteBuf + Slice<u8> view
    let b = buf_new(4)
    buf_push_str(b, "ABC")
    buf_push(b, 68)
    let bsum = sum_bytes(buf_as_slice(b))
    assert_eq(bsum, 65 + 66 + 67 + 68)

    // 5. Str interning, concat, f-string, slice, eq
    let s1 = f"vsum={vsum},m={map_get(m, 70, 0)},bsum={bsum},ok={true}"
    str_print(s1)
    let sub = str_slice(s1, 0, 4)
    assert_str_eq(sub, "vsum", 1)
    assert_eq(str_byte_at(sub, 0), 118)
    assert_eq(str_len(sub), 4)
    return 0
}
"#,
        );

        // Emit valid native executables for ALL 5 targets in pure Rust!
        for target in [
            PureStandaloneTarget::LinuxX86_64,
            PureStandaloneTarget::LinuxAarch64,
            PureStandaloneTarget::MacosArm64,
            PureStandaloneTarget::WindowsX86_64,
            PureStandaloneTarget::WindowsArm64,
        ] {
            let bytes = build_standalone_bytes(&mir, target, true)
                .unwrap_or_else(|e| panic!("standalone heap build failed for {target:?}: {e}"));
            let _ = object::File::parse(&*bytes)
                .unwrap_or_else(|e| panic!("invalid object output for {target:?}: {e}"));
        }

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_heap_app");
            build_standalone_file(&mir, &bin, PureStandaloneTarget::LinuxX86_64, true)
                .expect("write standalone heap elf");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute standalone heap elf");
            assert!(
                out.status.success(),
                "standalone heap ELF exited with {:?}, stderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            // vsum = (10+20+..+230) - 10 + 100 = 2760 + 90 = 2850
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "vsum=2850,m=5555,bsum=266,ok=true\n"
            );
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_heap_mac");
            build_standalone_file(&mir, &bin, PureStandaloneTarget::MacosArm64, true)
                .expect("write standalone heap macho64");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute standalone heap macho64");
            assert!(out.status.success(), "exit {:?}", out.status);
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "vsum=2850,m=5555,bsum=266,ok=true\n"
            );
        }

        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let bin = tmp.path().join("pure_heap_app.exe");
            build_standalone_file(&mir, &bin, PureStandaloneTarget::WindowsX86_64, true)
                .expect("write standalone heap pe64");
            let out = std::process::Command::new(&bin)
                .output()
                .expect("execute standalone heap pe64");
            assert!(out.status.success(), "exit {:?}", out.status);
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "vsum=2850,m=5555,bsum=266,ok=true\n"
            );
        }
    }

    #[test]
    fn tier1_simd_auto_vectorizes_dot_f64_and_sum_i64_with_exact_parity() {
        let src = r#"
pub fn dot_f64(a: Slice<f64>, b: Slice<f64>) -> f64
    where a.len == b.len
{
    var acc: f64 = 0.0
    var i: usize = 0
    while i < a.len {
        acc = acc + a[i] * b[i]
        i = i + 1
    }
    return acc
}

pub fn sum_i64(a: Slice<i64>) -> i64 {
    var acc: i64 = 0
    var i: usize = 0
    while i < a.len {
        acc = acc + a[i]
        i = i + 1
    }
    return acc
}
"#;
        let mut sm = tektite_span::SourceMap::new();
        let fid = sm.add_file("simd.tek", src);
        let mut diags = tektite_diag::DiagBag::new();
        let prog = tektite_syntax::parse(fid, src, &mut diags);
        let hir = tektite_hir::lower("simd", &prog, &mut diags);
        let (env, rep) = tektite_types::check_module(
            &hir,
            &tektite_types::CapabilityPolicy::default(),
            &mut diags,
        );
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));

        let mir_unopt = tektite_mir::lower_to_mir_unoptimized(&hir, &env, &rep);
        let mir_opt = tektite_mir::lower_to_mir(&hir, &env, &rep);
        assert!(tektite_mir::verify::verify_module(&mir_opt).is_ok());

        let dot_fn = mir_opt.find_fn("dot_f64").expect("dot_f64");
        assert!(
            dot_fn.simd_vectorizable,
            "dot_f64 should be SIMD vectorized"
        );
        assert!(
            dot_fn
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|i| matches!(i, MirInst::SimdLoadF64x2 { .. })),
            "expected SimdLoadF64x2 in dot_f64"
        );

        let sum_fn = mir_opt.find_fn("sum_i64").expect("sum_i64");
        assert!(
            sum_fn.simd_vectorizable,
            "sum_i64 should be SIMD vectorized"
        );
        assert!(
            sum_fn
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|i| matches!(i, MirInst::SimdLoadI64x2 { .. })),
            "expected SimdLoadI64x2 in sum_i64"
        );

        let jit_unopt = crate::ClifJit::compile(&mir_unopt, false).expect("jit unopt");
        let jit_opt = crate::ClifJit::compile(&mir_opt, true).expect("jit opt");

        for len in [0usize, 1, 2, 3, 4, 5, 7, 16, 101] {
            let a: Vec<f64> = (0..len).map(|i| (i as f64) * 1.25 + 0.5).collect();
            let b: Vec<f64> = (0..len).map(|i| (i as f64) * 0.5 - 2.0).collect();
            let r_unopt = jit_unopt
                .call_slice_f64_2("dot_f64", &a, &b)
                .expect("unopt");
            let r_opt = jit_opt.call_slice_f64_2("dot_f64", &a, &b).expect("opt");
            assert!(
                (r_unopt - r_opt).abs() < 1e-9,
                "dot_f64 mismatch at len={len}: unopt={r_unopt} opt={r_opt}"
            );
        }
    }
}
