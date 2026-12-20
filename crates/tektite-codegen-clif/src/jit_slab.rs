//! Contiguous `mmap`-backed W^X JIT code slab and 64-bit relocator for Cranelift.
//!
//! Why this replaces `cranelift-jit` 0.116.1:
//! 1. **Zero ±128 MiB AArch64 `BL` (`Reloc::Arm64Call`) failures**: every user function and
//!    imported runtime symbol is lowered with `is_pic = false`, `use_colocated_libcalls = false`,
//!    and `ExtFuncData { colocated: false }` so Cranelift emits full 64-bit `LoadExtName`
//!    (`Reloc::Abs8`) + indirect `BLR` / `CALL` instead of range-limited PC-relative branches.
//!    (In `cranelift-jit` 0.116.1, `is_pic = true` panics on non-x86_64 with `"PLT is currently
//!    only supported on x86_64"`, `Linkage::Export` forced `colocated = true` -> `Arm64Call`, and
//!    `compiled_blob.rs:90` even had an off-by-one `diff >> 26` check that let `[128 MiB, 256 MiB)`
//!    wrap silently into a negative branch -> SIGSEGV.)
//! 2. **Dedicated single anonymous `mmap` slab**: never calls `std::alloc::alloc` + `mprotect` on
//!    musl `mallocng` or macOS `libmalloc` heap pages (preventing heap-page SIGSEGV and SELinux
//!    `execheap` denials), keeps all module functions in one contiguous region, and unmaps cleanly
//!    on `Drop` without leaking memory.
//! 3. **Defense-in-depth veneers**: if Cranelift ever emits a PC-relative `Reloc::Arm64Call` or
//!    `Reloc::X86CallPCRel4` (e.g., for an internal `LibCall`) whose target exceeds ±128 MiB /
//!    ±2 GiB, a 16-byte in-slab veneer (`ldr x16, #8; br x16; .quad addr` / `jmp [rip+0]; .quad`)
//!    is emitted automatically inside the same contiguous slab.
//! 4. **Explicit AArch64 / macOS / Windows I-cache & W^X maintenance**:
//!    - `aarch64-darwin`: strict `RW -> RX` `mprotect` (with `MAP_JIT` + `pthread_jit_write_protect_np`
//!      fallback under Hardened Runtime) + `sys_icache_invalidate`.
//!    - `aarch64-linux`: strict `RW -> RX` `mprotect` + ARMv8 EL0 `CTR_EL0`/`DC CVAU`/`DSB ISH`/
//!      `IC IVAU`/`DSB ISH`/`ISB` + Linux `SYS_membarrier(PRIVATE_EXPEDITED_SYNC_CORE)`.
//!    - `windows`: `VirtualProtect(PAGE_EXECUTE_READ)` + `FlushInstructionCache`.

use crate::CodegenError;
use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::control::ControlPlane;
use cranelift_codegen::ir::{
    ExtFuncData, ExternalName, FuncRef, GlobalValueData, LibCall, Signature, UserExternalName,
};
use cranelift_codegen::isa::{OwnedTargetIsa, TargetIsa};
use cranelift_codegen::{Context, FinalizedRelocTarget};
use memmap2::{Mmap, MmapMut};
use std::collections::{BTreeMap, HashMap};

/// Compact index for a function declared in [`JitModule`] (either MIR-defined or host-imported).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct JitFuncId(pub(crate) u32);

struct JitFuncDecl {
    name: String,
    sig: Signature,
    is_import: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum JitRelocTarget {
    Func(JitFuncId),
    AbsAddr(usize),
    SelfOffset(u32),
}

#[derive(Debug, Clone)]
pub(crate) struct JitReloc {
    pub(crate) offset: u32,
    pub(crate) kind: Reloc,
    pub(crate) target: JitRelocTarget,
    pub(crate) addend: i64,
}

struct CompiledFunc {
    code: Vec<u8>,
    align: usize,
    relocs: Vec<JitReloc>,
}

/// Backing executable memory slab, freed automatically on `Drop`.
enum ExecutableSlab {
    /// Cross-platform W^X mapping (`MmapMut::map_anon` -> `make_exec`).
    Mmap(Mmap),
    /// macOS ARM64 Hardened Runtime fallback using `MAP_JIT` + `pthread_jit_write_protect_np`.
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    MapJit { ptr: *mut u8, len: usize },
}

// SAFETY: The slab holds immutable, read+execute machine code pages that are never mutated
// after finalization.
unsafe impl Send for ExecutableSlab {}
// SAFETY: Concurrent threads may safely read/execute immutable machine code in the slab.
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
                // SAFETY: `ptr` and `len` were returned by `mmap(..., MAP_JIT, ...)` in
                // `finalize_map_jit_macos` and are unmapped exactly once on drop.
                unsafe {
                    let _ = munmap(*ptr as *mut std::ffi::c_void, *len);
                }
            }
        }
    }
}

/// Finalized, executable JIT code slab with O(log N) function pointer lookup.
pub(crate) struct FinalizedJit {
    slab: ExecutableSlab,
    func_offsets: BTreeMap<String, usize>,
    id_offsets: Vec<Option<usize>>,
}

impl FinalizedJit {
    pub(crate) fn get_fn_ptr(&self, name: &str) -> Result<*const u8, CodegenError> {
        let &off = self
            .func_offsets
            .get(name)
            .ok_or_else(|| CodegenError::FunctionNotFound(name.to_string()))?;
        // SAFETY: `off` was computed within `self.slab.len()` during layout.
        Ok(unsafe { self.slab.as_ptr().add(off) })
    }

    pub(crate) fn get_fn_ptr_by_id(&self, id: JitFuncId) -> Option<*const u8> {
        let off = (*self.id_offsets.get(id.0 as usize)?)?;
        // SAFETY: `off` was computed within `self.slab.len()` during layout.
        Some(unsafe { self.slab.as_ptr().add(off) })
    }
}

/// Builder / compiler for a single contiguous JIT module.
pub(crate) struct JitModule {
    isa: OwnedTargetIsa,
    host_symbols: HashMap<String, usize>,
    decls: Vec<JitFuncDecl>,
    name_to_id: HashMap<String, JitFuncId>,
    compiled: Vec<Option<CompiledFunc>>,
}

impl JitModule {
    pub(crate) fn new(isa: OwnedTargetIsa) -> Self {
        let mut module = Self {
            isa,
            host_symbols: HashMap::new(),
            decls: Vec::new(),
            name_to_id: HashMap::new(),
            compiled: Vec::new(),
        };
        module.register_default_libcalls();
        module
    }

    /// Pre-register standard math & memory libcall shims so static musl binaries (where
    /// `dlsym(RTLD_DEFAULT, ...)` cannot resolve libc symbols) always succeed.
    fn register_default_libcalls(&mut self) {
        self.symbol("memcpy", tk_jit_memcpy as *const u8);
        self.symbol("memmove", tk_jit_memmove as *const u8);
        self.symbol("memset", tk_jit_memset as *const u8);
        self.symbol("memcmp", tk_jit_memcmp as *const u8);
        self.symbol("ceilf", tk_jit_ceilf as *const u8);
        self.symbol("ceil", tk_jit_ceil as *const u8);
        self.symbol("floorf", tk_jit_floorf as *const u8);
        self.symbol("floor", tk_jit_floor as *const u8);
        self.symbol("truncf", tk_jit_truncf as *const u8);
        self.symbol("trunc", tk_jit_trunc as *const u8);
        self.symbol("nearbyintf", tk_jit_nearbyintf as *const u8);
        self.symbol("nearbyint", tk_jit_nearbyint as *const u8);
        self.symbol("fmaf", tk_jit_fmaf as *const u8);
        self.symbol("fma", tk_jit_fma as *const u8);
    }

    pub(crate) fn symbol(&mut self, name: &str, ptr: *const u8) {
        self.host_symbols.insert(name.to_string(), ptr as usize);
    }

    pub(crate) fn isa(&self) -> &dyn TargetIsa {
        self.isa.as_ref()
    }

    pub(crate) fn make_signature(&self) -> Signature {
        Signature::new(self.isa.default_call_conv())
    }

    pub(crate) fn make_context(&self) -> Context {
        let mut ctx = Context::new();
        ctx.func.signature.call_conv = self.isa.default_call_conv();
        ctx
    }

    pub(crate) fn clear_context(&self, ctx: &mut Context) {
        ctx.clear();
        ctx.func.signature.call_conv = self.isa.default_call_conv();
    }

    pub(crate) fn declare_import(
        &mut self,
        name: &str,
        sig: &Signature,
    ) -> Result<JitFuncId, CodegenError> {
        self.declare_fn(name, sig, true)
    }

    pub(crate) fn declare_defined(
        &mut self,
        name: &str,
        sig: &Signature,
    ) -> Result<JitFuncId, CodegenError> {
        self.declare_fn(name, sig, false)
    }

    fn declare_fn(
        &mut self,
        name: &str,
        sig: &Signature,
        is_import: bool,
    ) -> Result<JitFuncId, CodegenError> {
        if let Some(&existing) = self.name_to_id.get(name) {
            let decl = &mut self.decls[existing.0 as usize];
            if !is_import {
                decl.is_import = false;
            }
            if decl.sig != *sig {
                return Err(CodegenError::Module(format!(
                    "incompatible signature for `{name}`"
                )));
            }
            return Ok(existing);
        }
        let id = JitFuncId(
            u32::try_from(self.decls.len())
                .map_err(|_| CodegenError::Module("too many JIT functions".to_string()))?,
        );
        self.decls.push(JitFuncDecl {
            name: name.to_string(),
            sig: sig.clone(),
            is_import,
        });
        self.compiled.push(None);
        self.name_to_id.insert(name.to_string(), id);
        Ok(id)
    }

    /// Import a declared function into a Cranelift IR function with `colocated: false`.
    ///
    /// Setting `colocated: false` forces Cranelift to emit `RelocDistance::Far` (`Reloc::Abs8`
    /// full 64-bit indirect calls on AArch64 and x86_64) rather than ±128 MiB `BL` instructions.
    pub(crate) fn declare_func_in_func(
        &self,
        id: JitFuncId,
        func: &mut cranelift_codegen::ir::Function,
    ) -> FuncRef {
        let decl = &self.decls[id.0 as usize];
        let sig_ref = func.import_signature(decl.sig.clone());
        let uref = func.declare_imported_user_function(UserExternalName::new(0, id.0));
        func.import_function(ExtFuncData {
            name: ExternalName::user(uref),
            signature: sig_ref,
            colocated: false,
        })
    }

    fn resolve_host_symbol(&self, name: &str) -> Result<usize, CodegenError> {
        if let Some(&addr) = self.host_symbols.get(name) {
            return Ok(addr);
        }
        if let Some(addr) = lookup_host_symbol(name) {
            return Ok(addr);
        }
        Err(CodegenError::Module(format!(
            "unresolved JIT symbol `{name}`"
        )))
    }

    pub(crate) fn define_function(
        &mut self,
        id: JitFuncId,
        ctx: &mut Context,
    ) -> Result<(), CodegenError> {
        let idx = id.0 as usize;
        if self.decls[idx].is_import {
            return Err(CodegenError::Module(format!(
                "cannot define imported function `{}`",
                self.decls[idx].name
            )));
        }
        if self.compiled[idx].is_some() {
            return Err(CodegenError::Module(format!(
                "duplicate JIT definition of `{}`",
                self.decls[idx].name
            )));
        }

        // Defense in depth: guarantee every external call & symbol inside this function is
        // non-colocated (`RelocDistance::Far` -> `Reloc::Abs8` with `is_pic = false`).
        for ext in ctx.func.dfg.ext_funcs.values_mut() {
            ext.colocated = false;
        }
        for gv in ctx.func.global_values.values_mut() {
            if let GlobalValueData::Symbol { colocated, .. } = gv {
                *colocated = false;
            }
        }

        let res = ctx
            .compile(self.isa.as_ref(), &mut ControlPlane::default())
            .map_err(|e| {
                CodegenError::Module(format!("in `{}`: {}", self.decls[idx].name, e.inner))
            })?;
        let align = (res.buffer.alignment as usize)
            .max(self.isa.function_alignment().minimum as usize)
            .max(self.isa.symbol_alignment() as usize)
            .max(16);
        let compiled_code = ctx
            .compiled_code()
            .ok_or_else(|| CodegenError::Module("missing compiled code buffer".to_string()))?;

        let mut relocs = Vec::with_capacity(compiled_code.buffer.relocs().len());
        for r in compiled_code.buffer.relocs() {
            let target = match &r.target {
                FinalizedRelocTarget::ExternalName(ExternalName::User(uref)) => {
                    let uname = &ctx.func.params.user_named_funcs()[*uref];
                    if uname.namespace != 0 {
                        return Err(CodegenError::Module(format!(
                            "unexpected user reloc namespace {} in `{}`",
                            uname.namespace, self.decls[idx].name
                        )));
                    }
                    JitRelocTarget::Func(JitFuncId(uname.index))
                }
                FinalizedRelocTarget::ExternalName(ExternalName::LibCall(lc)) => {
                    let sym = libcall_symbol_name(*lc);
                    let addr = self.resolve_host_symbol(sym)?;
                    JitRelocTarget::AbsAddr(addr)
                }
                FinalizedRelocTarget::Func(target_off) => JitRelocTarget::SelfOffset(*target_off),
                other => {
                    return Err(CodegenError::Module(format!(
                        "unsupported JIT relocation target `{other:?}` in `{}`",
                        self.decls[idx].name
                    )));
                }
            };
            relocs.push(JitReloc {
                offset: r.offset,
                kind: r.kind,
                target,
                addend: r.addend,
            });
        }

        self.compiled[idx] = Some(CompiledFunc {
            code: compiled_code.code_buffer().to_vec(),
            align,
            relocs,
        });
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn all_reloc_kinds(&self) -> Vec<Reloc> {
        let mut out = Vec::new();
        for cf in self.compiled.iter().flatten() {
            for r in &cf.relocs {
                out.push(r.kind);
            }
        }
        out
    }

    /// Lay out all compiled functions in one contiguous executable slab, apply all relocations
    /// (emitting in-slab veneers if any PC-relative call is ever out of range), transition to
    /// Read+Execute (W^X), and flush the instruction cache.
    pub(crate) fn finalize(self) -> Result<FinalizedJit, CodegenError> {
        let mut cursor = 0usize;
        let mut id_offsets: Vec<Option<usize>> = vec![None; self.decls.len()];
        let mut func_offsets: BTreeMap<String, usize> = BTreeMap::new();
        let mut max_veneers = 0usize;

        for (idx, compiled) in self.compiled.iter().enumerate() {
            if let Some(cf) = compiled {
                let align = cf.align.next_power_of_two();
                cursor = align_up(cursor, align);
                id_offsets[idx] = Some(cursor);
                func_offsets.insert(self.decls[idx].name.clone(), cursor);
                cursor += cf.code.len();
                for r in &cf.relocs {
                    if matches!(r.kind, Reloc::Arm64Call | Reloc::X86CallPCRel4) {
                        max_veneers += 1;
                    }
                }
            }
        }

        // Pre-resolve every declared function's target address (either offset in slab or host addr).
        let mut id_host_addrs: Vec<Option<usize>> = vec![None; self.decls.len()];
        for (idx, decl) in self.decls.iter().enumerate() {
            if id_offsets[idx].is_none() && decl.is_import {
                id_host_addrs[idx] = Some(self.resolve_host_symbol(&decl.name)?);
            }
        }

        let veneer_start = align_up(cursor, 16);
        let total_size = (veneer_start + max_veneers * 16).max(1);

        let populate_and_relocate = |buf: &mut [u8],
                                     base_ptr: *const u8|
         -> Result<(), CodegenError> {
            let mut veneer_cursor = veneer_start;

            // 1. Copy all compiled function code bytes into the single contiguous slab.
            for (idx, compiled) in self.compiled.iter().enumerate() {
                if let (Some(cf), Some(off)) = (compiled, id_offsets[idx]) {
                    buf[off..off + cf.code.len()].copy_from_slice(&cf.code);
                }
            }

            // 2. Patch every relocation.
            for (idx, compiled) in self.compiled.iter().enumerate() {
                let (Some(cf), Some(fn_off)) = (compiled, id_offsets[idx]) else {
                    continue;
                };
                for r in &cf.relocs {
                    let patch_off = fn_off + r.offset as usize;
                    let target_addr = match r.target {
                        JitRelocTarget::Func(fid) => {
                            let tidx = fid.0 as usize;
                            if let Some(toff) = id_offsets.get(tidx).copied().flatten() {
                                (base_ptr as usize).wrapping_add(toff)
                            } else if let Some(haddr) = id_host_addrs.get(tidx).copied().flatten() {
                                haddr
                            } else {
                                return Err(CodegenError::Module(format!(
                                    "JIT function `{}` referenced undefined function `{}`",
                                    self.decls[idx].name, self.decls[tidx].name
                                )));
                            }
                        }
                        JitRelocTarget::AbsAddr(addr) => addr,
                        JitRelocTarget::SelfOffset(off) => {
                            (base_ptr as usize).wrapping_add(fn_off + off as usize)
                        }
                    };
                    apply_relocation(
                        buf,
                        base_ptr as usize,
                        patch_off,
                        r.kind,
                        target_addr,
                        r.addend,
                        &mut veneer_cursor,
                    )?;
                }
            }
            Ok(())
        };

        // Primary W^X path: anonymous RW mmap -> populate & relocate -> mprotect/VirtualProtect RX.
        let mut rw = MmapMut::map_anon(total_size)?;
        let rw_base = rw.as_ptr();
        populate_and_relocate(&mut rw[..], rw_base)?;

        let slab = match rw.make_exec() {
            Ok(exec) => ExecutableSlab::Mmap(exec),
            #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
            Err(_e) => finalize_map_jit_macos(total_size, &populate_and_relocate)?,
            #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
            Err(e) => {
                return Err(CodegenError::Module(format!(
                    "failed to mark JIT code slab executable: {e}"
                )));
            }
        };

        // Flush D-cache/I-cache and pipeline before any JIT function pointer can be invoked.
        flush_icache(slab.as_ptr(), slab.len());

        Ok(FinalizedJit {
            slab,
            func_offsets,
            id_offsets,
        })
    }
}

#[inline]
fn align_up(val: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (val + align - 1) & !(align - 1)
}

/// Exact signed 26-bit instruction-word offset range for AArch64 `BL imm26` (`[-128 MiB, +128 MiB - 4]`).
pub(crate) const ARM64_BL_MIN_WORD_DIFF: isize = -(1isize << 25);
pub(crate) const ARM64_BL_MAX_WORD_DIFF: isize = (1isize << 25) - 1;

/// Patch a single JIT relocation in `buf` (mapped at runtime base `base_addr`).
///
/// Exposed as `pub(crate)` so unit tests can exhaustively verify AArch64 signed 26-bit
/// boundary checks and 16-byte veneer generation on any host architecture.
pub(crate) fn apply_relocation(
    buf: &mut [u8],
    base_addr: usize,
    patch_off: usize,
    kind: Reloc,
    target_addr: usize,
    addend: i64,
    veneer_cursor: &mut usize,
) -> Result<(), CodegenError> {
    let at_addr = base_addr.wrapping_add(patch_off);
    let what_addr = (target_addr as isize).wrapping_add(addend as isize) as usize;

    match kind {
        Reloc::Abs8 => {
            if patch_off + 8 > buf.len() {
                return Err(CodegenError::Module("Abs8 relocation out of bounds".into()));
            }
            buf[patch_off..patch_off + 8].copy_from_slice(&(what_addr as u64).to_ne_bytes());
        }
        Reloc::Abs4 => {
            if patch_off + 4 > buf.len() {
                return Err(CodegenError::Module("Abs4 relocation out of bounds".into()));
            }
            let val = u32::try_from(what_addr)
                .map_err(|_| CodegenError::Module("Abs4 target exceeds 32-bit range".into()))?;
            buf[patch_off..patch_off + 4].copy_from_slice(&val.to_ne_bytes());
        }
        Reloc::Arm64Call => {
            if patch_off + 4 > buf.len() {
                return Err(CodegenError::Module(
                    "Arm64Call relocation out of bounds".into(),
                ));
            }
            let mut dest = what_addr;
            let byte_diff = (dest as isize).wrapping_sub(at_addr as isize);
            let word_diff = byte_diff >> 2;
            let in_range = (byte_diff & 3) == 0
                && (ARM64_BL_MIN_WORD_DIFF..=ARM64_BL_MAX_WORD_DIFF).contains(&word_diff);

            if !in_range {
                // Target is > ±128 MiB away: emit a 16-byte AArch64 veneer inside this same slab:
                //   ldr x16, #8    (0x5800_0050)
                //   br  x16        (0xD61F_0200)
                //   .quad target_addr
                let voff = *veneer_cursor;
                if voff + 16 > buf.len() {
                    return Err(CodegenError::Module(
                        "AArch64 JIT veneer pool exhausted".into(),
                    ));
                }
                buf[voff..voff + 4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
                buf[voff + 4..voff + 8].copy_from_slice(&0xD61F_0200u32.to_le_bytes());
                buf[voff + 8..voff + 16].copy_from_slice(&(dest as u64).to_le_bytes());
                *veneer_cursor = voff + 16;
                dest = base_addr.wrapping_add(voff);
            }

            let final_byte_diff = (dest as isize).wrapping_sub(at_addr as isize);
            let final_word_diff = final_byte_diff >> 2;
            if (final_byte_diff & 3) != 0
                || !(ARM64_BL_MIN_WORD_DIFF..=ARM64_BL_MAX_WORD_DIFF).contains(&final_word_diff)
            {
                return Err(CodegenError::Module(format!(
                    "Arm64Call target {dest:#x} unreachable from {at_addr:#x} (word diff {final_word_diff})"
                )));
            }

            let orig = u32::from_le_bytes(buf[patch_off..patch_off + 4].try_into().unwrap());
            let imm26 = (final_word_diff as u32) & 0x03FF_FFFF;
            let patched = (orig & 0xFC00_0000) | imm26;
            buf[patch_off..patch_off + 4].copy_from_slice(&patched.to_le_bytes());
        }
        Reloc::X86PCRel4 | Reloc::X86CallPCRel4 => {
            if patch_off + 4 > buf.len() {
                return Err(CodegenError::Module(
                    "X86PCRel4 relocation out of bounds".into(),
                ));
            }
            let delta = (what_addr as isize).wrapping_sub(at_addr as isize);
            if let Ok(rel32) = i32::try_from(delta) {
                buf[patch_off..patch_off + 4].copy_from_slice(&rel32.to_le_bytes());
            } else if kind == Reloc::X86CallPCRel4 {
                // Target is > ±2 GiB away: emit a 16-byte x86_64 veneer inside this same slab:
                //   jmp QWORD PTR [rip + 0]   (FF 25 00 00 00 00)
                //   .quad target_addr
                //   int3; int3                (CC CC)
                let voff = *veneer_cursor;
                if voff + 16 > buf.len() {
                    return Err(CodegenError::Module(
                        "x86_64 JIT veneer pool exhausted".into(),
                    ));
                }
                buf[voff..voff + 6].copy_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
                buf[voff + 6..voff + 14].copy_from_slice(&(target_addr as u64).to_le_bytes());
                buf[voff + 14..voff + 16].copy_from_slice(&[0xCC, 0xCC]);
                *veneer_cursor = voff + 16;

                let veneer_addr = base_addr.wrapping_add(voff);
                let veneer_what = (veneer_addr as isize).wrapping_add(addend as isize) as usize;
                let veneer_delta = (veneer_what as isize).wrapping_sub(at_addr as isize);
                let rel32 = i32::try_from(veneer_delta).map_err(|_| {
                    CodegenError::Module(format!(
                        "X86CallPCRel4 veneer {veneer_addr:#x} unreachable from {at_addr:#x}"
                    ))
                })?;
                buf[patch_off..patch_off + 4].copy_from_slice(&rel32.to_le_bytes());
            } else {
                return Err(CodegenError::Module(format!(
                    "X86PCRel4 target {what_addr:#x} exceeds ±2 GiB from {at_addr:#x}"
                )));
            }
        }
        other => {
            return Err(CodegenError::Module(format!(
                "unsupported JIT relocation kind `{other:?}`"
            )));
        }
    }

    Ok(())
}

/// macOS ARM64 Hardened Runtime fallback: allocate a `MAP_JIT` slab and toggle
/// `pthread_jit_write_protect_np(0)` during code write + relocation, restoring `(1)` via RAII.
#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
fn finalize_map_jit_macos<F>(
    total_size: usize,
    populate_and_relocate: F,
) -> Result<ExecutableSlab, CodegenError>
where
    F: Fn(&mut [u8], *const u8) -> Result<(), CodegenError>,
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

    struct JitWriteGuard {
        supported: bool,
    }
    impl JitWriteGuard {
        fn enter() -> Self {
            // SAFETY: macOS libSystem APIs for Apple Silicon MAP_JIT W^X thread protection.
            let supported = unsafe { pthread_jit_write_protect_supported_np() != 0 };
            if supported {
                unsafe { pthread_jit_write_protect_np(0) };
            }
            Self { supported }
        }
    }
    impl Drop for JitWriteGuard {
        fn drop(&mut self) {
            if self.supported {
                // SAFETY: Re-enable execute / disable write on MAP_JIT pages before returning.
                unsafe { pthread_jit_write_protect_np(1) };
            }
        }
    }

    // `_SC_PAGESIZE` is 29 on Darwin.
    let page_size = (unsafe { sysconf(29) } as usize).max(16384);
    let len = align_up(total_size, page_size);
    // SAFETY: Requesting a fresh anonymous MAP_JIT mapping from the macOS kernel.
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
        return Err(CodegenError::Module(format!(
            "macOS MAP_JIT mmap failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let ptr = raw as *mut u8;
    let res = {
        let _guard = JitWriteGuard::enter();
        // SAFETY: `ptr..ptr+len` is exclusively owned and writable while `_guard` is active.
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        populate_and_relocate(slice, ptr as *const u8)
    };
    if let Err(e) = res {
        // SAFETY: Unmap the failed allocation before propagating the error.
        unsafe {
            let _ = munmap(raw, len);
        }
        return Err(e);
    }
    Ok(ExecutableSlab::MapJit { ptr, len })
}

/// Ensure instruction cache and CPU pipeline coherency for `[ptr, ptr + len)` before execution.
fn flush_icache(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        unsafe extern "C" {
            fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
        }
        // SAFETY: `[ptr, ptr + len)` is a valid mapped executable code slab.
        unsafe {
            sys_icache_invalidate(ptr as *mut std::ffi::c_void, len);
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        // Clean D-cache to Point of Unification and invalidate I-cache using ARMv8-A EL0
        // cache maintenance instructions (identical to compiler-builtins/libgcc `__clear_cache`).
        // SAFETY: `CTR_EL0`, `DC CVAU`, `IC IVAU`, `DSB ISH`, and `ISB` are architectural EL0
        // instructions valid on all readable memory addresses in `[ptr, ptr + len)`.
        unsafe {
            let ctr_el0: u64;
            core::arch::asm!(
                "mrs {}, ctr_el0",
                out(reg) ctr_el0,
                options(nomem, nostack, preserves_flags)
            );
            let dline = 4usize << ((ctr_el0 >> 16) & 0xf);
            let iline = 4usize << (ctr_el0 & 0xf);
            let idc = (ctr_el0 >> 28) & 1 != 0;
            let dic = (ctr_el0 >> 29) & 1 != 0;

            let start = ptr as usize;
            let end = start.saturating_add(len);

            if !idc {
                let mut addr = start & !(dline - 1);
                while addr < end {
                    core::arch::asm!(
                        "dc cvau, {}",
                        in(reg) addr,
                        options(nostack, preserves_flags)
                    );
                    addr = addr.saturating_add(dline);
                }
            }
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));

            if !dic {
                let mut addr = start & !(iline - 1);
                while addr < end {
                    core::arch::asm!(
                        "ic ivau, {}",
                        in(reg) addr,
                        options(nostack, preserves_flags)
                    );
                    addr = addr.saturating_add(iline);
                }
                core::arch::asm!("dsb ish", options(nostack, preserves_flags));
            }
            core::arch::asm!("isb", options(nostack, preserves_flags));
        }

        // Broadcast a core-syncing pipeline flush across worker threads (Linux 4.16+).
        // Ignore ENOSYS/EINVAL/EPERM gracefully on older kernels, seccomp sandboxes, or QEMU.
        const SYS_MEMBARRIER_AARCH64: isize = 283;
        const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 32;
        const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 64;
        unsafe extern "C" {
            fn syscall(num: isize, ...) -> isize;
        }
        // SAFETY: Standard Linux `membarrier(cmd, flags)` syscall with two integer args.
        unsafe {
            if syscall(
                SYS_MEMBARRIER_AARCH64,
                MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
                0i32,
            ) != 0
            {
                let _ = syscall(
                    SYS_MEMBARRIER_AARCH64,
                    MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
                    0i32,
                );
                let _ = syscall(
                    SYS_MEMBARRIER_AARCH64,
                    MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
                    0i32,
                );
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn FlushInstructionCache(
                h_process: *mut std::ffi::c_void,
                lp_base_address: *const std::ffi::c_void,
                dw_size: usize,
            ) -> i32;
        }
        // SAFETY: Valid process handle and mapped JIT code range.
        unsafe {
            let _ = FlushInstructionCache(GetCurrentProcess(), ptr as *const std::ffi::c_void, len);
        }
    }

    #[cfg(not(any(
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "linux"),
        target_os = "windows",
    )))]
    {
        let _ = (ptr, len);
    }
}

fn libcall_symbol_name(libcall: LibCall) -> &'static str {
    match libcall {
        LibCall::Probestack => "__cranelift_probestack",
        LibCall::CeilF32 => "ceilf",
        LibCall::CeilF64 => "ceil",
        LibCall::FloorF32 => "floorf",
        LibCall::FloorF64 => "floor",
        LibCall::TruncF32 => "truncf",
        LibCall::TruncF64 => "trunc",
        LibCall::NearestF32 => "nearbyintf",
        LibCall::NearestF64 => "nearbyint",
        LibCall::FmaF32 => "fmaf",
        LibCall::FmaF64 => "fma",
        LibCall::Memcpy => "memcpy",
        LibCall::Memset => "memset",
        LibCall::Memmove => "memmove",
        LibCall::Memcmp => "memcmp",
        LibCall::ElfTlsGetAddr => "__tls_get_addr",
        LibCall::ElfTlsGetOffset => "__tls_get_offset",
        LibCall::X86Pshufb => "__cranelift_x86_pshufb",
    }
}

#[cfg(unix)]
fn lookup_host_symbol(name: &str) -> Option<usize> {
    use std::ffi::{CString, c_char, c_void};
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }
    #[cfg(target_vendor = "apple")]
    const RTLD_DEFAULT: *mut c_void = -2isize as *mut c_void;
    #[cfg(not(target_vendor = "apple"))]
    const RTLD_DEFAULT: *mut c_void = std::ptr::null_mut();

    let c_name = CString::new(name).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated string passed to POSIX `dlsym`.
    let sym = unsafe { dlsym(RTLD_DEFAULT, c_name.as_ptr()) };
    if sym.is_null() {
        None
    } else {
        Some(sym as usize)
    }
}

#[cfg(not(unix))]
fn lookup_host_symbol(_name: &str) -> Option<usize> {
    None
}

// Self-contained C ABI libcall shims (guarantees resolution in static musl binaries too).
unsafe extern "C" fn tk_jit_memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if n == 0 {
        return dst;
    }
    // SAFETY: Caller obeys C `memcpy` contract (non-overlapping valid ranges of length `n`).
    unsafe { std::ptr::copy_nonoverlapping(src, dst, n) };
    dst
}

unsafe extern "C" fn tk_jit_memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if n == 0 {
        return dst;
    }
    // SAFETY: Caller obeys C `memmove` contract (valid ranges of length `n`).
    unsafe { std::ptr::copy(src, dst, n) };
    dst
}

unsafe extern "C" fn tk_jit_memset(dst: *mut u8, val: i32, n: usize) -> *mut u8 {
    if n == 0 {
        return dst;
    }
    // SAFETY: Caller obeys C `memset` contract (valid writable range of length `n`).
    unsafe { std::ptr::write_bytes(dst, val as u8, n) };
    dst
}

unsafe extern "C" fn tk_jit_memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    // SAFETY: Caller obeys C `memcmp` contract (valid readable ranges of length `n`).
    let sa = unsafe { std::slice::from_raw_parts(a, n) };
    let sb = unsafe { std::slice::from_raw_parts(b, n) };
    match sa.cmp(sb) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

extern "C" fn tk_jit_ceilf(x: f32) -> f32 {
    x.ceil()
}
extern "C" fn tk_jit_ceil(x: f64) -> f64 {
    x.ceil()
}
extern "C" fn tk_jit_floorf(x: f32) -> f32 {
    x.floor()
}
extern "C" fn tk_jit_floor(x: f64) -> f64 {
    x.floor()
}
extern "C" fn tk_jit_truncf(x: f32) -> f32 {
    x.trunc()
}
extern "C" fn tk_jit_trunc(x: f64) -> f64 {
    x.trunc()
}
extern "C" fn tk_jit_nearbyintf(x: f32) -> f32 {
    x.round_ties_even()
}
extern "C" fn tk_jit_nearbyint(x: f64) -> f64 {
    x.round_ties_even()
}
extern "C" fn tk_jit_fmaf(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}
extern "C" fn tk_jit_fma(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}
