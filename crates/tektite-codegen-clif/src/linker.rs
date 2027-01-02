#![forbid(unsafe_code)]

//! Multi-target AOT object emission, C11/Cranelift executable linking, cross-compilation
//! toolchain discovery (Zig / musl / MinGW), Mach-O signing, and BLAKE3 shebang caching.

use crate::lower::{RodataSink, RtFuncRefs, build_signature, lower_mir_fn_to_clif_with_sink};
use crate::{COMPILER_CACHE_VERSION, CodegenError, c_release, macho_sign, pure_linker};
use cranelift_codegen::ir::{
    AbiParam, ExtFuncData, ExternalName, Signature, UserExternalName, types,
};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context, binemit::Reloc};
use cranelift_frontend::FunctionBuilderContext;
use object::write::{Object, Relocation, StandardSection, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationEncoding, RelocationFlags, RelocationKind,
    SymbolFlags, SymbolKind, SymbolScope,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use tektite_mir::MirModule;

/// Emit a native relocatable object file (`.o`/`.obj`) for ANY supported cross-compilation target:
/// - `x86_64-unknown-linux-musl` / `x86_64-unknown-linux-gnu` (ELF64 x86_64)
/// - `aarch64-unknown-linux-musl` (ELF64 AArch64)
/// - `aarch64-apple-darwin` (Mach-O AArch64)
/// - `x86_64-pc-windows-msvc` (COFF/PE x86_64)
pub fn compile_to_target_object(
    mir: &MirModule,
    target_triple: Option<&str>,
    opt_speed: bool,
) -> Result<Vec<u8>, CodegenError> {
    let triple = match target_triple {
        Some(t) => target_lexicon::Triple::from_str(t)
            .map_err(|e| CodegenError::Isa(format!("invalid target triple `{t}`: {e}")))?,
        None => target_lexicon::Triple::host(),
    };

    let (bin_fmt, arch, endian) = match (triple.architecture, triple.operating_system) {
        (target_lexicon::Architecture::Aarch64(_), target_lexicon::OperatingSystem::Darwin(_)) => (
            BinaryFormat::MachO,
            Architecture::Aarch64,
            Endianness::Little,
        ),
        (target_lexicon::Architecture::Aarch64(_), _) => {
            (BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little)
        }
        (target_lexicon::Architecture::X86_64, target_lexicon::OperatingSystem::Windows) => {
            (BinaryFormat::Coff, Architecture::X86_64, Endianness::Little)
        }
        _ => (BinaryFormat::Elf, Architecture::X86_64, Endianness::Little),
    };

    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", if opt_speed { "speed" } else { "none" })
        .map_err(|e| CodegenError::Isa(e.to_string()))?;
    flag_builder
        .set(
            "is_pic",
            if bin_fmt == BinaryFormat::Coff {
                "false"
            } else {
                "true"
            },
        )
        .map_err(|e| CodegenError::Isa(e.to_string()))?;

    let isa_builder = if target_triple.is_none() {
        cranelift_native::builder().map_err(|e| CodegenError::Isa(e.to_string()))?
    } else {
        cranelift_codegen::isa::lookup(triple.clone())
            .map_err(|e| CodegenError::Isa(format!("unsupported ISA `{triple}`: {e}")))?
    };
    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| CodegenError::Isa(e.to_string()))?;

    let mut obj = Object::new(bin_fmt, arch, endian);
    if bin_fmt == BinaryFormat::Elf {
        let _gnu_stack = obj.add_section(
            Vec::new(),
            b".note.GNU-stack".to_vec(),
            object::SectionKind::Linker,
        );
    }
    let text_sec = obj.section_id(StandardSection::Text);
    let rodata_sec = obj.section_id(StandardSection::ReadOnlyData);

    let mut sym_ids: BTreeMap<String, object::write::SymbolId> = BTreeMap::new();
    for f in &mir.functions {
        let scope = if f.export.is_some() || f.name == "main" {
            SymbolScope::Dynamic
        } else {
            SymbolScope::Linkage
        };
        let sid = obj.add_symbol(Symbol {
            name: f.name.as_bytes().to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope,
            weak: false,
            section: SymbolSection::Section(text_sec),
            flags: SymbolFlags::None,
        });
        sym_ids.insert(f.name.clone(), sid);
    }

    // Parallel Cranelift compilation across functions using rayon
    use rayon::prelude::*;
    type AotReloc = (u32, Reloc, i64, String);
    type CompiledFn = (String, Vec<u8>, Vec<AotReloc>, Vec<(String, Vec<u8>)>);
    let compiled: Result<Vec<CompiledFn>, CodegenError> = mir
        .functions
        .par_iter()
        .enumerate()
        .map(|(fn_idx, f)| {
            let mut ctx = Context::new();
            ctx.func.signature = build_signature(mir, f, isa.as_ref());
            let mut fb_ctx = FunctionBuilderContext::new();
            let mut callees = BTreeMap::new();
            let mut ext_names: Vec<String> = Vec::new();
            for other in &mir.functions {
                let idx = ext_names.len() as u32;
                ext_names.push(other.name.clone());
                let name_ref = ctx
                    .func
                    .declare_imported_user_function(UserExternalName::new(0, idx));
                let sig_ref = ctx
                    .func
                    .import_signature(build_signature(mir, other, isa.as_ref()));
                let fref = ctx.func.import_function(ExtFuncData {
                    name: ExternalName::user(name_ref),
                    signature: sig_ref,
                    colocated: true,
                });
                callees.insert(other.name.clone(), fref);
            }

            let mk_rt = |func: &mut cranelift_codegen::ir::Function,
                         names: &mut Vec<String>,
                         sym: &str,
                         params: &[types::Type],
                         returns: &[types::Type]| {
                let idx = names.len() as u32;
                names.push(sym.to_string());
                let mut sig = Signature::new(isa.default_call_conv());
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
                    colocated: false,
                })
            };

            let str_intern_ref = mk_rt(
                &mut ctx.func,
                &mut ext_names,
                "tk_rt_str_intern",
                &[types::I64, types::I64],
                &[types::I64],
            );
            callees.insert("__tk_rt_str_intern".to_string(), str_intern_ref);
            let reg_cb_ref = mk_rt(
                &mut ctx.func,
                &mut ext_names,
                "tk_rt_register_callback",
                &[types::I64, types::I64],
                &[],
            );
            callees.insert("__register_callback".to_string(), reg_cb_ref);
            let web_asset_ref = mk_rt(
                &mut ctx.func,
                &mut ext_names,
                "tk_rt_web_asset_register",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
                &[types::I64],
            );
            callees.insert("__tk_rt_web_asset_register".to_string(), web_asset_ref);

            let rt = RtFuncRefs {
                print_i64: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_print_i64",
                    &[types::I64],
                    &[],
                ),
                print_f64: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_print_f64",
                    &[types::F64],
                    &[],
                ),
                print_str: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_print_str",
                    &[types::I64, types::I64],
                    &[],
                ),
                assert: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_assert",
                    &[types::I64, types::I64],
                    &[],
                ),
                assert_eq: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_assert_eq_i64",
                    &[types::I64, types::I64, types::I64],
                    &[],
                ),
                slice_eq_u8: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_slice_eq_u8",
                    &[types::I64, types::I64, types::I64, types::I64],
                    &[types::I64],
                ),
                clock_now: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_clock_now_ns",
                    &[],
                    &[types::I64],
                ),
                clock_sleep: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_clock_sleep_ns",
                    &[types::I64],
                    &[],
                ),
                rand_next: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_rand_next_u64",
                    &[],
                    &[types::I64],
                ),
                trace_begin: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_trace_begin",
                    &[types::I64, types::I64],
                    &[types::I64],
                ),
                trace_end: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_trace_end",
                    &[types::I64, types::I64],
                    &[],
                ),
                parquet_vwap: mk_rt(
                    &mut ctx.func,
                    &mut ext_names,
                    "tk_rt_parquet_vwap",
                    &[types::I64, types::I64, types::I64, types::I64, types::F64],
                    &[types::I64],
                ),
            };

            let fn_tag = format!("f{fn_idx}");
            let mut rodata_blobs: Vec<(String, Vec<u8>)> = Vec::new();
            let mut sink = RodataSink::AotSymbols {
                fn_tag: &fn_tag,
                blobs: &mut rodata_blobs,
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

            let mut ctrl = cranelift_codegen::control::ControlPlane::default();
            let code = ctx
                .compile(isa.as_ref(), &mut ctrl)
                .map_err(|e| CodegenError::Module(format!("AOT compile `{}`: {e:?}", f.name)))?;
            let code_bytes = code.code_buffer().to_vec();
            let raw_relocs: Vec<(u32, Reloc, i64, cranelift_codegen::ir::UserExternalNameRef)> =
                code.buffer
                    .relocs()
                    .iter()
                    .map(|r| match &r.target {
                        cranelift_codegen::FinalizedRelocTarget::ExternalName(
                            ExternalName::User(uref),
                        ) => Ok((r.offset, r.kind, r.addend, *uref)),
                        other => Err(CodegenError::Object(format!(
                            "unsupported AOT relocation target `{other:?}` in `{}`",
                            f.name
                        ))),
                    })
                    .collect::<Result<Vec<_>, _>>()?;

            let mut relocs = Vec::with_capacity(raw_relocs.len());
            for (offset, kind, addend, uref) in raw_relocs {
                let uname = &ctx.func.params.user_named_funcs()[uref];
                let target_name = if uname.namespace == 1 {
                    rodata_blobs
                        .get(uname.index as usize)
                        .map(|(s, _)| s.clone())
                } else {
                    ext_names.get(uname.index as usize).cloned()
                };
                let Some(target_name) = target_name else {
                    return Err(CodegenError::Object(format!(
                        "relocation symbol ns={} idx={} out of range in `{}`",
                        uname.namespace, uname.index, f.name
                    )));
                };
                relocs.push((offset, kind, addend, target_name));
            }

            Ok((f.name.clone(), code_bytes, relocs, rodata_blobs))
        })
        .collect();

    for (name, bytes, relocs, rodata_blobs) in compiled? {
        for (blob_sym, blob_bytes) in rodata_blobs {
            let bsid = obj.add_symbol(Symbol {
                name: blob_sym.as_bytes().to_vec(),
                value: 0,
                size: 0,
                kind: SymbolKind::Data,
                scope: SymbolScope::Compilation,
                weak: false,
                section: SymbolSection::Section(rodata_sec),
                flags: SymbolFlags::None,
            });
            let data = if blob_bytes.is_empty() {
                &[0u8][..]
            } else {
                &blob_bytes[..]
            };
            obj.add_symbol_data(bsid, rodata_sec, data, 8);
            sym_ids.insert(blob_sym, bsid);
        }
        let sid = sym_ids[&name];
        let offset = obj.add_symbol_data(sid, text_sec, &bytes, 16);
        for (rel_off, rel_kind, rel_addend, target_name) in relocs {
            let target_sym = *sym_ids.entry(target_name.clone()).or_insert_with(|| {
                obj.add_symbol(Symbol {
                    name: target_name.as_bytes().to_vec(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Text,
                    scope: SymbolScope::Unknown,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: SymbolFlags::None,
                })
            });
            let (flags, addend) = match (bin_fmt, arch, rel_kind) {
                (
                    BinaryFormat::Elf,
                    Architecture::X86_64,
                    Reloc::X86CallPCRel4 | Reloc::X86CallPLTRel4,
                ) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::PltRelative,
                        encoding: RelocationEncoding::X86Branch,
                        size: 32,
                    },
                    rel_addend,
                ),
                (BinaryFormat::Elf, Architecture::X86_64, Reloc::X86PCRel4) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Relative,
                        encoding: RelocationEncoding::Generic,
                        size: 32,
                    },
                    rel_addend,
                ),
                (BinaryFormat::Elf, Architecture::X86_64, Reloc::X86GOTPCRel4) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::GotRelative,
                        encoding: RelocationEncoding::Generic,
                        size: 32,
                    },
                    rel_addend,
                ),
                (
                    BinaryFormat::Coff,
                    Architecture::X86_64,
                    Reloc::X86CallPCRel4 | Reloc::X86CallPLTRel4,
                ) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Relative,
                        encoding: RelocationEncoding::X86Branch,
                        size: 32,
                    },
                    rel_addend + 4,
                ),
                (BinaryFormat::Coff, Architecture::X86_64, Reloc::X86PCRel4) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Relative,
                        encoding: RelocationEncoding::Generic,
                        size: 32,
                    },
                    rel_addend + 4,
                ),
                (
                    BinaryFormat::MachO,
                    Architecture::X86_64,
                    Reloc::X86CallPCRel4 | Reloc::X86CallPLTRel4,
                ) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Relative,
                        encoding: RelocationEncoding::X86Branch,
                        size: 32,
                    },
                    rel_addend,
                ),
                (BinaryFormat::MachO, Architecture::X86_64, Reloc::X86PCRel4) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Relative,
                        encoding: RelocationEncoding::Generic,
                        size: 32,
                    },
                    rel_addend,
                ),
                (BinaryFormat::Elf, Architecture::Aarch64, Reloc::Arm64Call) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::PltRelative,
                        encoding: RelocationEncoding::AArch64Call,
                        size: 26,
                    },
                    rel_addend,
                ),
                (BinaryFormat::Elf, Architecture::Aarch64, Reloc::Aarch64AdrGotPage21) => (
                    RelocationFlags::Elf {
                        r_type: object::elf::R_AARCH64_ADR_GOT_PAGE,
                    },
                    rel_addend,
                ),
                (BinaryFormat::Elf, Architecture::Aarch64, Reloc::Aarch64Ld64GotLo12Nc) => (
                    RelocationFlags::Elf {
                        r_type: object::elf::R_AARCH64_LD64_GOT_LO12_NC,
                    },
                    rel_addend,
                ),
                (BinaryFormat::MachO, Architecture::Aarch64, Reloc::Arm64Call) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Relative,
                        encoding: RelocationEncoding::AArch64Call,
                        size: 26,
                    },
                    rel_addend,
                ),
                (BinaryFormat::MachO, Architecture::Aarch64, Reloc::Aarch64AdrGotPage21) => (
                    RelocationFlags::MachO {
                        r_type: object::macho::ARM64_RELOC_GOT_LOAD_PAGE21,
                        r_pcrel: true,
                        r_length: 2,
                    },
                    rel_addend,
                ),
                (BinaryFormat::MachO, Architecture::Aarch64, Reloc::Aarch64Ld64GotLo12Nc) => (
                    RelocationFlags::MachO {
                        r_type: object::macho::ARM64_RELOC_GOT_LOAD_PAGEOFF12,
                        r_pcrel: false,
                        r_length: 2,
                    },
                    rel_addend,
                ),
                (_, _, Reloc::Abs8) => (
                    RelocationFlags::Generic {
                        kind: RelocationKind::Absolute,
                        encoding: RelocationEncoding::Generic,
                        size: 64,
                    },
                    rel_addend,
                ),
                (_, _, other) => {
                    return Err(CodegenError::Object(format!(
                        "unsupported AOT relocation `{other:?}` for {bin_fmt:?}/{arch:?} targeting `{target_name}`"
                    )));
                }
            };
            obj.add_relocation(
                text_sec,
                Relocation {
                    offset: offset + u64::from(rel_off),
                    symbol: target_sym,
                    addend,
                    flags,
                },
            )
            .map_err(|e| CodegenError::Object(e.to_string()))?;
        }
    }

    obj.write().map_err(|e| CodegenError::Object(e.to_string()))
}

/// Convenience wrapper emitting an ELF64 host object.
pub fn compile_to_elf_object(mir: &MirModule, opt_speed: bool) -> Result<Vec<u8>, CodegenError> {
    compile_to_target_object(mir, None, opt_speed)
}

/// Emit a linkable static library (`.a`) from a [`MirModule`].
/// When `opt_speed` is true and all exported functions lower cleanly to zero-runtime C11,
/// compiles via `cc -O3 -fPIC -fwrapv` (with automatic fallback to Cranelift).
pub fn build_staticlib(
    mir: &MirModule,
    out_path: &Path,
    opt_speed: bool,
) -> Result<(), CodegenError> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let obj_path = out_path.with_extension("o");
    let mut built_c11_obj = false;
    if opt_speed && host_cc_available() {
        let roots: Vec<String> = mir
            .functions
            .iter()
            .filter(|f| f.export.is_some() && f.dataframe_plans.is_empty())
            .map(|f| f.name.clone())
            .collect();
        if let Some(lib) = c_release::try_emit_c11_library(mir, &roots, true, false, false)
            && lib.tier == c_release::RuntimeTier::None
        {
            let c_path = out_path.with_extension("lib.c");
            std::fs::write(&c_path, &lib.c_source)?;
            let mut cmd = Command::new("cc");
            let (opt_flag, _) = resolve_c11_opt_flags();
            cmd.args([opt_flag, "-fPIC", "-fwrapv", "-c"]);
            if should_use_march_native(false, false) {
                cmd.arg("-march=native");
            }
            let status = cmd
                .args([
                    &c_path.display().to_string(),
                    "-o",
                    &obj_path.display().to_string(),
                ])
                .status();
            let _ = std::fs::remove_file(&c_path);
            if status.is_ok_and(|s| s.success()) {
                built_c11_obj = true;
            }
        }
    }
    if !built_c11_obj {
        let obj_bytes = compile_to_elf_object(mir, opt_speed)?;
        std::fs::write(&obj_path, obj_bytes)?;
    }
    let _ = std::fs::remove_file(out_path);
    let status = Command::new("ar")
        .args([
            "rcs",
            &out_path.display().to_string(),
            &obj_path.display().to_string(),
        ])
        .status()?;
    let _ = std::fs::remove_file(&obj_path);
    if !status.success() {
        return Err(CodegenError::Linker(format!(
            "`ar rcs` exited with {status}"
        )));
    }
    Ok(())
}

/// Emit a shared library (`.so` / `.dylib` / `.dll`) from a [`MirModule`].
/// Compiles via `cc -shared -fPIC -fwrapv` (with `-O3` when `opt_speed` is true),
/// linking `libtektite_runtime.a` automatically when exported functions use runtime services
/// (with automatic fallback to Cranelift if C11 emission is declined).
pub fn build_cdylib(mir: &MirModule, out_path: &Path, opt_speed: bool) -> Result<(), CodegenError> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if host_cc_available() {
        let roots: Vec<String> = mir
            .functions
            .iter()
            .filter(|f| f.export.is_some() && f.dataframe_plans.is_empty())
            .map(|f| f.name.clone())
            .collect();
        if let Some(lib) = c_release::try_emit_c11_library(mir, &roots, true, false, false) {
            let need_rt = lib.tier != c_release::RuntimeTier::None;
            let rt_lib = if need_rt {
                find_named_staticlib("libtektite_runtime.a", opt_speed, None)
            } else {
                None
            };
            if !need_rt || rt_lib.is_some() {
                let c_path = out_path.with_extension("cdylib.c");
                std::fs::write(&c_path, &lib.c_source)?;
                let mut cmd = Command::new("cc");
                if opt_speed {
                    let (opt_flag, _) = resolve_c11_opt_flags();
                    cmd.arg(opt_flag);
                } else {
                    cmd.arg("-O0");
                }
                cmd.args(["-shared", "-fPIC", "-fwrapv"]);
                if opt_speed && should_use_march_native(false, false) {
                    cmd.arg("-march=native");
                }
                cmd.arg(&c_path);
                if let Some(ref rt) = rt_lib {
                    cmd.arg(rt);
                }
                cmd.args(["-o", &out_path.display().to_string(), "-lm"]);
                if need_rt || lib.c_source.contains("TK_USES_THREADS") {
                    #[cfg(target_os = "linux")]
                    cmd.args(["-lpthread", "-ldl"]);
                    #[cfg(target_os = "macos")]
                    cmd.args(["-framework", "Security", "-framework", "CoreFoundation"]);
                }
                let status = cmd.status();
                let _ = std::fs::remove_file(&c_path);
                if status.is_ok_and(|s| s.success()) {
                    return Ok(());
                }
            }
        }
    }
    let obj_bytes = compile_to_elf_object(mir, opt_speed)?;
    let obj_path = out_path.with_extension("o");
    std::fs::write(&obj_path, obj_bytes)?;
    let status = Command::new("cc")
        .args([
            "-shared",
            "-o",
            &out_path.display().to_string(),
            &obj_path.display().to_string(),
            "-lm",
        ])
        .status()?;
    let _ = std::fs::remove_file(&obj_path);
    if !status.success() {
        return Err(CodegenError::Linker(format!(
            "`cc -shared` exited with {status}"
        )));
    }
    Ok(())
}

/// Standalone native executable runtime shim mode for `tektite build`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandaloneRuntimeKind {
    /// Minimal zero-runtime C shim (pure compute, bitstructs, algorithms — ~15.5 KB).
    Minimal,
    /// Standalone POSIX pthreads + mmap + SIMD `memmem` parallel grep binary (~22 KB).
    CliGrep,
    /// Standalone POSIX pthreads + mmap + branchless 4-way unrolled SBE wire decoder (~22 KB).
    SbeDecoder,
    /// Standalone executable statically linked against `libtektite_runtime.a` for full stdlib
    /// services (Arrow/Parquet, SQLite WAL, HTTP/TLS, ZSTD, BLAKE3, RegexSet, CSV, WAL).
    StaticRuntime(String),
}

/// Emit a standalone native executable binary from a [`MirModule`] containing `fn main`.
pub fn build_executable(
    mir: &MirModule,
    out_path: &Path,
    opt_speed: bool,
) -> Result<(), CodegenError> {
    build_executable_with_runtime(mir, out_path, opt_speed, StandaloneRuntimeKind::Minimal)
}

/// Normalize friendly cross-compilation aliases (e.g. `macos-arm64`, `windows-x86_64`,
/// `linux-arm64`) into canonical Rust/LLVM target triples.
#[must_use]
pub fn normalize_target_triple(raw: &str) -> String {
    match raw.trim() {
        "linux-x86_64" | "linux-amd64" | "x86_64-linux" | "x86_64-linux-musl" => {
            "x86_64-unknown-linux-musl".to_string()
        }
        "linux-aarch64" | "linux-arm64" | "aarch64-linux" | "aarch64-linux-musl" => {
            "aarch64-unknown-linux-musl".to_string()
        }
        "macos-aarch64" | "macos-arm64" | "darwin-arm64" | "darwin-aarch64" | "aarch64-macos" => {
            "aarch64-apple-darwin".to_string()
        }
        "windows-x86_64" | "windows-amd64" | "win64" | "x86_64-windows" | "x86_64-windows-gnu" => {
            "x86_64-pc-windows-gnu".to_string()
        }
        "windows-aarch64"
        | "windows-arm64"
        | "aarch64-windows"
        | "aarch64-windows-gnu"
        | "aarch64-pc-windows-gnu" => "aarch64-pc-windows-gnullvm".to_string(),
        other => other.to_string(),
    }
}

/// Return the canonical target triple for the current host OS, CPU architecture, and libc/ABI.
#[must_use]
pub fn host_target_triple() -> &'static str {
    if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "musl"
    )) {
        "x86_64-unknown-linux-musl"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_env = "musl"
    )) {
        "aarch64-unknown-linux-musl"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(
        target_os = "windows",
        target_arch = "x86_64",
        target_env = "msvc"
    )) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-gnu"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        "aarch64-pc-windows-gnullvm"
    } else {
        "x86_64-unknown-linux-gnu"
    }
}

/// Public helper exposing whether host `-march=native` is appropriate
/// (respects `TEKTITE_CPU=generic|portable|native` and `NIX_BUILD_TOP`).
#[must_use]
pub fn should_use_march_native_for_host() -> bool {
    should_use_march_native(false, false)
}

/// Resolve the C11 release optimization level.
/// Defaults to `("-O3", true /* unroll */)`.
/// `TEKTITE_CC_OPT=0|1|2|3|s|z` (or `-O0`..`-Oz`) overrides explicitly and takes precedence over
/// `TEKTITE_TEST_FAST_CC=1` (which selects `-O1` without `-funroll-loops` so correctness test
/// suites compile C11 release outputs 2-3x faster without affecting normal `tektite build --release`
/// or dedicated `-O3` optimizer/differential tests).
fn parse_c11_opt_level(opt_env: Option<&str>, fast_cc_env: Option<&str>) -> (&'static str, bool) {
    if let Some(raw) = opt_env {
        let v = raw.trim();
        let v = v.strip_prefix('-').unwrap_or(v);
        let v = v
            .strip_prefix('O')
            .or_else(|| v.strip_prefix('o'))
            .unwrap_or(v);
        return match v {
            "0" => ("-O0", false),
            "1" => ("-O1", false),
            "2" => ("-O2", false),
            "s" | "S" => ("-Os", false),
            "z" | "Z" => ("-Oz", false),
            _ => ("-O3", true),
        };
    }
    if fast_cc_env.is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")) {
        return ("-O1", false);
    }
    ("-O3", true)
}

fn resolve_c11_opt_flags() -> (&'static str, bool) {
    let opt_env = std::env::var("TEKTITE_CC_OPT").ok();
    let fast_env = std::env::var("TEKTITE_TEST_FAST_CC").ok();
    parse_c11_opt_level(opt_env.as_deref(), fast_env.as_deref())
}

/// Decide whether `-march=native` should be emitted for host release builds.
/// Automatically disabled for cross-targets, static musl binaries, Nix builds (`NIX_BUILD_TOP`),
/// or when `TEKTITE_CPU=generic` so portable/cached builds never emit builder-only ISA instructions.
fn should_use_march_native(is_cross_target: bool, is_true_static_musl: bool) -> bool {
    if is_cross_target {
        return false;
    }
    if let Ok(cpu) = std::env::var("TEKTITE_CPU") {
        let v = cpu.trim();
        if v.eq_ignore_ascii_case("generic") || v.eq_ignore_ascii_case("portable") {
            return false;
        }
        if v.eq_ignore_ascii_case("native") {
            return true;
        }
    }
    if is_true_static_musl {
        return false;
    }
    std::env::var_os("NIX_BUILD_TOP").is_none()
}

/// Prepare a `--pgo-use` path for either GCC (`.gcda` directory) or Clang/Apple Clang (`.profraw`
/// files that must be merged into `default.profdata` via `llvm-profdata`).
fn prepare_pgo_use_path(pgo_dir: &Path) -> PathBuf {
    if pgo_dir.is_file() {
        return pgo_dir.to_path_buf();
    }
    let mut profraws: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(pgo_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("profraw") {
                profraws.push(p);
            }
        }
    }
    if profraws.is_empty() {
        return pgo_dir.to_path_buf();
    }
    profraws.sort();
    let merged = pgo_dir.join("default.profdata");
    let try_merge = |prog: &str, prefix_args: &[&str]| -> bool {
        let mut c = Command::new(prog);
        c.args(prefix_args);
        c.arg("merge").arg("-output").arg(&merged);
        for raw in &profraws {
            c.arg(raw);
        }
        c.status().is_ok_and(|s| s.success()) && merged.is_file()
    };
    #[cfg(target_os = "macos")]
    {
        if try_merge("xcrun", &["llvm-profdata"]) || try_merge("llvm-profdata", &[]) {
            return merged;
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if try_merge("llvm-profdata", &[]) {
            return merged;
        }
    }
    pgo_dir.to_path_buf()
}

/// Extra native linking and debug-info options passed from `tektite.toml` / CLI flags.
#[derive(Debug, Clone, Default)]
pub struct LinkOptions {
    pub debug_info: bool,
    pub strip: bool,
    pub static_link: bool,
    pub standalone: bool,
    pub lto: bool,
    pub pgo_gen: Option<PathBuf>,
    pub pgo_use: Option<PathBuf>,
    pub sanitize: Option<String>,
    pub target_triple: Option<String>,
    pub ffi_libs: Vec<String>,
    pub ffi_search_paths: Vec<PathBuf>,
}

/// Emit a standalone native executable binary with an optional zero-dependency POSIX runtime shim.
pub fn build_executable_with_runtime(
    mir: &MirModule,
    out_path: &Path,
    opt_speed: bool,
    runtime: StandaloneRuntimeKind,
) -> Result<(), CodegenError> {
    build_executable_with_options(mir, out_path, opt_speed, runtime, &LinkOptions::default())
}

/// Emit a standalone native executable binary with runtime shim and explicit [`LinkOptions`].
pub fn build_executable_with_options(
    mir: &MirModule,
    out_path: &Path,
    opt_speed: bool,
    runtime: StandaloneRuntimeKind,
    link_opts: &LinkOptions,
) -> Result<(), CodegenError> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    match &runtime {
        StandaloneRuntimeKind::CliGrep | StandaloneRuntimeKind::SbeDecoder => {
            let c_src = match runtime {
                StandaloneRuntimeKind::CliGrep => STANDALONE_CLI_GREP_C,
                StandaloneRuntimeKind::SbeDecoder => STANDALONE_SBE_DECODER_C,
                _ => unreachable!(),
            };
            let (rel_opt_flag, _) = resolve_c11_opt_flags();
            let opt_flag = if opt_speed { rel_opt_flag } else { "-O1" };
            let use_native = opt_speed && should_use_march_native(false, link_opts.static_link);

            let bin_cache_dir = std::env::temp_dir().join("tektite-c11-bin-cache");
            let _ = std::fs::create_dir_all(&bin_cache_dir);
            let cc_fp = exe_fingerprint(std::ffi::OsStr::new("cc")).unwrap_or_default();
            let mut kh = blake3::Hasher::new();
            kh.update(COMPILER_CACHE_VERSION.as_bytes());
            kh.update(b"\0standalone-rt-v1\0");
            kh.update(cc_fp.as_bytes());
            kh.update(opt_flag.as_bytes());
            kh.update(&[u8::from(use_native)]);
            kh.update(c_src.as_bytes());
            let cached_bin = bin_cache_dir.join(format!("rt_{}.bin", kh.finalize().to_hex()));
            if cached_bin.is_file()
                && std::fs::metadata(&cached_bin).is_ok_and(|m| m.len() > 0)
                && std::fs::copy(&cached_bin, out_path).is_ok()
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ =
                        std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o755));
                }
                return Ok(());
            }

            let c_path = out_path.with_extension("rt.c");
            std::fs::write(&c_path, c_src)?;
            let mut args = vec![opt_flag];
            if use_native {
                args.push("-march=native");
            }
            let out_s = out_path.display().to_string();
            let c_s = c_path.display().to_string();
            args.extend_from_slice(&["-pthread", "-o", &out_s, &c_s]);
            let status = Command::new("cc").args(&args).status()?;
            let _ = std::fs::remove_file(&c_path);
            if !status.success() {
                return Err(CodegenError::Linker(format!("`cc` exited with {status}")));
            }
            let tmp_b = cached_bin.with_extension(format!("{}.tmp", std::process::id()));
            if std::fs::copy(out_path, &tmp_b).is_ok()
                && std::fs::rename(&tmp_b, &cached_bin).is_err()
            {
                let _ = std::fs::remove_file(&tmp_b);
            }
            return Ok(());
        }
        StandaloneRuntimeKind::StaticRuntime(tag) => {
            if let Some(rt_lib) = find_runtime_staticlib(opt_speed) {
                let c_path = out_path.with_extension("rt_entry.c");
                let mut esc_tag = String::with_capacity(tag.len() + 8);
                for &b in tag.as_bytes() {
                    match b {
                        b'\\' => esc_tag.push_str("\\\\"),
                        b'"' => esc_tag.push_str("\\\""),
                        b'?' => esc_tag.push_str("\\?"),
                        0x20..=0x7E => esc_tag.push(b as char),
                        other => esc_tag.push_str(&format!("\\{other:03o}")),
                    }
                }
                let c_src = format!(
                    r#"#include <stddef.h>
#include <stdint.h>
extern int32_t tk_rt_dispatch_cli(const uint8_t* tag, size_t tag_len, int32_t argc, const char* const* argv);
int main(int argc, char** argv) {{
    static const uint8_t TAG[] = "{esc_tag}";
    return (int)tk_rt_dispatch_cli(TAG, sizeof(TAG) - 1, (int32_t)argc, (const char* const*)argv);
}}
"#
                );
                std::fs::write(&c_path, c_src)?;
                let mut cmd = Command::new("cc");
                cmd.arg(if opt_speed { "-O2" } else { "-O0" });
                if cfg!(target_os = "macos") {
                    cmd.arg("-Wl,-dead_strip");
                } else {
                    cmd.arg("-Wl,--gc-sections");
                    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                        cmd.arg("-Wl,--no-relax");
                    }
                }
                cmd.args([
                    "-o",
                    &out_path.display().to_string(),
                    &c_path.display().to_string(),
                    &rt_lib.display().to_string(),
                ]);
                if !cfg!(target_os = "macos") {
                    cmd.args(["-lpthread", "-ldl", "-lm"]);
                }
                let status = cmd.status()?;
                let _ = std::fs::remove_file(&c_path);
                if status.success() {
                    return Ok(());
                }
            }
            // Fall through to minimal Cranelift binary if `libtektite_runtime.a` is not built yet.
        }
        StandaloneRuntimeKind::Minimal => {}
    }

    // Use the C11-IR backend for host `--release` binaries (Zen 5 AVX-512 vectorization/unrolling),
    // slim static musl binaries (`libtektite_runtime_core.a`), cross-compiled targets (Linux/macOS/Windows),
    // and dev binaries with stdlib intrinsics.
    let explicit_target = link_opts
        .target_triple
        .as_deref()
        .map(normalize_target_triple);
    let host_triple = host_target_triple();
    let eff_target_early = explicit_target.as_deref().unwrap_or(host_triple);
    let is_cross_target = explicit_target.as_deref().is_some_and(|t| t != host_triple);

    // Pure-Rust zero-toolchain Cranelift + direct static linker (`--standalone` across Linux ELF64,
    // ad-hoc signed macOS Mach-O 64-bit, and Windows PE32+, or automatic fallback when no `cc`/`zig`).
    if link_opts.standalone {
        let Some(target) = pure_linker::PureStandaloneTarget::from_target_triple(eff_target_early)
        else {
            return Err(CodegenError::Linker(format!(
                "`--standalone` pure-Rust direct linker supports linux-x86_64, linux-arm64, macos-arm64, windows-x86_64, and windows-arm64 (got `{eff_target_early}`)"
            )));
        };
        return pure_linker::build_standalone_file(mir, out_path, target, opt_speed);
    }

    let cc_available = if is_cross_target {
        find_target_override_cc(eff_target_early).is_some()
            || find_zig_bin().is_some()
            || (eff_target_early.contains("windows") && find_mingw_cc(eff_target_early).is_some())
    } else {
        host_cc_available()
    };
    if !cc_available
        && let Some(target) =
            pure_linker::PureStandaloneTarget::from_target_triple(eff_target_early)
        && pure_linker::can_emit_standalone_elf(mir).is_ok()
    {
        return pure_linker::build_standalone_file(mir, out_path, target, opt_speed);
    }

    let want_sharded = link_opts.sanitize.is_none()
        && std::env::var("TEKTITE_SANITIZE").is_err()
        && std::env::var("TEKTITE_KEEP_C").is_err()
        && std::env::var("TEKTITE_NO_SHARD").is_err();
    let max_shards = if want_sharded {
        let cap = if opt_speed { 32 } else { 8 };
        std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .clamp(2, cap)
    } else {
        1
    };

    let show_t = std::env::var_os("TEKTITE_TIMINGS").is_some_and(|v| v != "0" && !v.is_empty());
    let t_emit0 = std::time::Instant::now();
    let has_sanitize = link_opts
        .sanitize
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || std::env::var("TEKTITE_SANITIZE")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
    let pgo_or_lto = opt_speed
        && !has_sanitize
        && (link_opts.lto || link_opts.pgo_gen.is_some() || link_opts.pgo_use.is_some());
    if let Some(c_unit) =
        c_release::try_emit_c11_executable_sharded_with_opts(mir, max_shards, pgo_or_lto)
        && {
            let hdr = c_unit
                .sharded
                .as_ref()
                .map_or(c_unit.c_source.as_str(), |s| s.common_header.as_str());
            opt_speed
                || c_unit.tier != c_release::RuntimeTier::None
                || link_opts.debug_info
                || link_opts.static_link
                || is_cross_target
                || !mir.const_arrays.is_empty()
                || hdr.contains("tk_buf_slots")
                || hdr.contains("TK_NATIVE_STR")
                || hdr.contains("TK_USES_THREADS")
                || hdr.contains("tk_rt_jit_")
                || c_unit.c_source.contains("tk_rt_jit_")
        }
    {
        let t_emit = t_emit0.elapsed();
        let tier = c_unit.tier;
        let c_src = c_unit.c_source;
        let sharded_units = c_unit.sharded;
        let eff_target = explicit_target.as_deref().unwrap_or(host_triple);
        let target_is_macos = eff_target.contains("apple-darwin");
        let target_is_windows = eff_target.contains("windows");
        let target_is_musl = eff_target.contains("musl");
        let target_is_linux = eff_target.contains("linux");
        let target_is_x86_64 = eff_target.contains("x86_64");

        let sanitize_spec = link_opts
            .sanitize
            .clone()
            .or_else(|| std::env::var("TEKTITE_SANITIZE").ok())
            .filter(|s| !s.trim().is_empty())
            .map(|raw| {
                let mut valid = Vec::new();
                for part in raw.split(',') {
                    let p = part.trim();
                    if matches!(p, "address" | "undefined" | "leak" | "thread") {
                        valid.push(p.to_string());
                    }
                }
                valid.join(",")
            })
            .filter(|s| !s.is_empty());

        let use_musl = (link_opts.static_link || target_is_musl)
            && target_is_linux
            && sanitize_spec.is_none()
            && tier != c_release::RuntimeTier::Full;
        let host_musl_triple = if cfg!(target_arch = "aarch64") {
            "aarch64-unknown-linux-musl"
        } else {
            "x86_64-unknown-linux-musl"
        };
        let musl_target_triple = if target_is_musl {
            eff_target
        } else {
            host_musl_triple
        };
        let host_musl_cc = if use_musl && musl_target_triple == host_musl_triple {
            find_musl_cc()
        } else {
            None
        };
        let zig_bin = if is_cross_target || (use_musl && host_musl_cc.is_none()) {
            find_zig_bin()
        } else {
            None
        };
        let find_core_candidates = |names: &[&str], target_sub: Option<&str>| -> Option<PathBuf> {
            names
                .iter()
                .find_map(|name| find_named_staticlib(name, opt_speed, target_sub))
        };
        let core_lib_names: &[&str] = match tier {
            c_release::RuntimeTier::CoreSlim => &[
                "libtektite_runtime_core_slim.a",
                "libtektite_runtime_core_web.a",
                "libtektite_runtime_core.a",
            ],
            c_release::RuntimeTier::CoreWeb => {
                &["libtektite_runtime_core_web.a", "libtektite_runtime_core.a"]
            }
            _ => &["libtektite_runtime_core.a"],
        };
        let zig_host_musl = use_musl
            && !target_is_musl
            && host_musl_cc.is_none()
            && zig_bin.is_some()
            && (tier == c_release::RuntimeTier::None
                || find_core_candidates(core_lib_names, Some(musl_target_triple)).is_some());
        let is_true_static_musl = use_musl
            && (host_musl_cc.is_some() || ((target_is_musl || zig_host_musl) && zig_bin.is_some()));

        let rt_lib = match tier {
            c_release::RuntimeTier::None => None,
            c_release::RuntimeTier::CoreSlim
            | c_release::RuntimeTier::CoreWeb
            | c_release::RuntimeTier::Core => {
                if is_cross_target {
                    find_core_candidates(core_lib_names, Some(eff_target))
                } else if is_true_static_musl {
                    find_core_candidates(core_lib_names, Some(musl_target_triple))
                        .or_else(|| find_core_candidates(core_lib_names, None))
                } else {
                    find_core_candidates(core_lib_names, None)
                        .or_else(|| find_runtime_staticlib(opt_speed))
                }
            }
            c_release::RuntimeTier::Full => {
                if is_cross_target {
                    find_named_staticlib("libtektite_runtime.a", opt_speed, Some(eff_target))
                } else {
                    find_runtime_staticlib(opt_speed)
                }
            }
        };

        if is_cross_target && tier != c_release::RuntimeTier::None && rt_lib.is_none() {
            let needed = match tier {
                c_release::RuntimeTier::CoreSlim => {
                    "libtektite_runtime_core_slim.a (or libtektite_runtime_core.a)"
                }
                c_release::RuntimeTier::CoreWeb => {
                    "libtektite_runtime_core_web.a (or libtektite_runtime_core.a)"
                }
                c_release::RuntimeTier::Core => "libtektite_runtime_core.a",
                c_release::RuntimeTier::Full => "libtektite_runtime.a",
                c_release::RuntimeTier::None => unreachable!(),
            };
            return Err(CodegenError::Linker(format!(
                "cross-compilation to `{eff_target}` requires `{needed}` in `target/{eff_target}/release/` (or `<prefix>/lib/{eff_target}/`). Build it with `./scripts/build-cross-runtimes.sh {eff_target}`."
            )));
        }

        if tier == c_release::RuntimeTier::None || rt_lib.is_some() {
            let hdr_ref = sharded_units
                .as_ref()
                .map_or(c_src.as_str(), |s| s.common_header.as_str());
            let uses_threads = hdr_ref.contains("TK_USES_THREADS");
            let uses_jit_rt = hdr_ref.contains("tk_rt_jit_") || c_src.contains("tk_rt_jit_");
            let jit_rt_lib = if uses_jit_rt {
                if is_cross_target {
                    find_named_staticlib("libtektite_jit_rt.a", opt_speed, Some(eff_target))
                } else if is_true_static_musl {
                    find_named_staticlib("libtektite_jit_rt.a", opt_speed, Some(musl_target_triple))
                        .or_else(|| find_named_staticlib("libtektite_jit_rt.a", opt_speed, None))
                } else {
                    find_named_staticlib("libtektite_jit_rt.a", opt_speed, None)
                }
            } else {
                None
            };
            if uses_jit_rt && jit_rt_lib.is_none() {
                return Err(CodegenError::Linker(
                    "program uses `std::jit` which requires `libtektite_jit_rt.a`. Build it with `cargo build --release -p tektite-jit-rt`."
                        .to_string(),
                ));
            }

            let mut used_zig = false;
            let (cc_prog, cc_base_args, link_mode_args): (
                std::ffi::OsString,
                Vec<String>,
                Vec<String>,
            ) = if let Some(explicit_cc) = find_target_override_cc(eff_target) {
                let mut largs = Vec::new();
                if target_is_musl && (link_opts.static_link || is_cross_target) {
                    largs.push("-static".to_string());
                }
                (explicit_cc.into_os_string(), Vec::new(), largs)
            } else if let Some(ref mcc) = host_musl_cc {
                let largs = if musl_supports_static_pie(mcc) {
                    vec![
                        "-static-pie".to_string(),
                        "-fPIE".to_string(),
                        "-Wl,-z,relro,-z,now".to_string(),
                    ]
                } else {
                    vec!["-static".to_string()]
                };
                (mcc.clone().into_os_string(), Vec::new(), largs)
            } else if is_cross_target || ((target_is_musl || zig_host_musl) && zig_bin.is_some()) {
                let zig_triple = if zig_host_musl {
                    musl_target_triple
                } else {
                    eff_target
                };
                if let Some(ref zig) = zig_bin
                    && let Some(zig_target) = rust_triple_to_zig_target(zig_triple)
                {
                    used_zig = true;
                    let mut largs = Vec::new();
                    if target_is_musl || zig_host_musl {
                        largs.push("-static".to_string());
                    }
                    (
                        zig.clone().into_os_string(),
                        vec![
                            "cc".to_string(),
                            "-target".to_string(),
                            zig_target.to_string(),
                        ],
                        largs,
                    )
                } else if target_is_windows && let Some(mingw) = find_mingw_cc(eff_target) {
                    (mingw.into_os_string(), Vec::new(), Vec::new())
                } else {
                    return Err(CodegenError::Linker(format!(
                        "no cross-compiler found for `{eff_target}`; install `zig` (recommended, supports Linux/macOS/Windows from any host) or set `TEKTITE_CC_{}`",
                        eff_target.to_ascii_uppercase().replace('-', "_")
                    )));
                }
            } else {
                let mut largs = Vec::new();
                if link_opts.static_link
                    && target_is_linux
                    && sanitize_spec.is_none()
                    && rt_lib.is_none()
                {
                    largs.push("-static".to_string());
                }
                (std::ffi::OsString::from("cc"), Vec::new(), largs)
            };

            let force_debug = link_opts.debug_info
                || sanitize_spec.is_some()
                || std::env::var("TEKTITE_DEBUG").is_ok_and(|v| v == "1");
            let ipacp_bug =
                !used_zig && opt_speed && gcc_has_ipacp_max_expr_bug(cc_prog.as_os_str());
            let use_march_native =
                opt_speed && should_use_march_native(is_cross_target, is_true_static_musl);

            // Parallel multi-TU sharded C11 compilation + BLAKE3 per-shard object cache!
            // Also caches single-TU builds and fast `-O0` dev builds.
            let cached_single_tu = if sharded_units.is_none()
                && !link_opts.lto
                && sanitize_spec.is_none()
                && link_opts.pgo_gen.is_none()
                && link_opts.pgo_use.is_none()
                && std::env::var("TEKTITE_KEEP_C").is_err()
            {
                Some(c_release::C11ShardedUnits {
                    common_header: String::new(),
                    shards: vec![c_src.clone()],
                })
            } else {
                None
            };
            if let Some(su) = sharded_units.or(cached_single_tu) {
                let mut compile_args: Vec<String> = if opt_speed {
                    let (opt_flag, unroll) = resolve_c11_opt_flags();
                    let mut v = vec![opt_flag.to_string()];
                    if unroll {
                        v.push("-funroll-loops".to_string());
                    }
                    v
                } else {
                    vec!["-O0".to_string()]
                };
                compile_args.push("-ffunction-sections".to_string());
                compile_args.push("-fdata-sections".to_string());
                if opt_speed && ipacp_bug {
                    compile_args.push("-fno-ipa-cp".to_string());
                }
                if use_march_native {
                    compile_args.push("-march=native".to_string());
                }
                let use_lto = opt_speed && link_opts.lto && sanitize_spec.is_none();
                let use_pgo = opt_speed
                    && sanitize_spec.is_none()
                    && (link_opts.pgo_gen.is_some() || link_opts.pgo_use.is_some());
                let mut lto_pgo_link_args: Vec<String> = Vec::new();
                if use_lto {
                    let fl = if used_zig || target_is_macos {
                        "-flto=thin".to_string()
                    } else {
                        "-flto=auto".to_string()
                    };
                    compile_args.push(fl.clone());
                    lto_pgo_link_args.push(fl);
                }
                let is_gcc_cc =
                    !used_zig && !target_is_macos && opt_speed && cc_is_gcc(cc_prog.as_os_str());
                let any_threaded_shard = su.shards.iter().any(|s| s.contains("tk_jt_"));
                if use_lto && is_gcc_cc && any_threaded_shard {
                    lto_pgo_link_args.push("--param=max-goto-duplication-insns=128".to_string());
                }
                if sanitize_spec.is_none() {
                    if let Some(ref pgo_dir) = link_opts.pgo_gen {
                        let _ = std::fs::create_dir_all(pgo_dir);
                        let fl = format!("-fprofile-generate={}", pgo_dir.display());
                        compile_args.push(fl.clone());
                        lto_pgo_link_args.push(fl);
                    } else if let Some(ref pgo_dir) = link_opts.pgo_use {
                        let effective_pgo = prepare_pgo_use_path(pgo_dir);
                        let fl = format!("-fprofile-use={}", effective_pgo.display());
                        compile_args.push(fl.clone());
                        lto_pgo_link_args.push(fl);
                        if !used_zig && !target_is_macos && !effective_pgo.is_file() {
                            compile_args.push("-fprofile-correction".to_string());
                            lto_pgo_link_args.push("-fprofile-correction".to_string());
                        }
                    }
                }
                if link_mode_args.iter().any(|a| a == "-fPIE") {
                    compile_args.push("-fPIE".to_string());
                }
                if force_debug {
                    compile_args.push("-g".to_string());
                }

                let cache_dir = std::env::temp_dir().join("tektite-c11-obj-cache");
                let _ = std::fs::create_dir_all(&cache_dir);
                let build_dir = if use_pgo {
                    // Key deterministic shard build dir by the PGO directory so GCC `.gcda`
                    // paths match 100% between `--pgo-gen <dir> -o gen_bin` and `--pgo-use <dir> -o final_bin`.
                    let pgo_ref = link_opts
                        .pgo_gen
                        .as_ref()
                        .or(link_opts.pgo_use.as_ref())
                        .map(|p| p.to_string_lossy())
                        .unwrap_or_default();
                    let pgo_key = blake3::hash(pgo_ref.as_bytes()).to_hex();
                    let d = std::env::temp_dir().join(format!("tk_pgo_shards_{}", &pgo_key[..16]));
                    let _ = std::fs::remove_dir_all(&d);
                    d
                } else {
                    let build_nonce = format!(
                        "tk_shards_{}_{}",
                        std::process::id(),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_nanos())
                    );
                    std::env::temp_dir().join(build_nonce)
                };
                std::fs::create_dir_all(&build_dir)?;
                if !su.common_header.is_empty() {
                    std::fs::write(build_dir.join("tk_common.h"), &su.common_header)?;
                }

                let cc_fp = exe_fingerprint(cc_prog.as_os_str()).unwrap_or_default();
                let mut key_hasher = blake3::Hasher::new();
                key_hasher.update(COMPILER_CACHE_VERSION.as_bytes());
                key_hasher.update(b"\0shard-v2\0");
                key_hasher.update(eff_target.as_bytes());
                key_hasher.update(b"\0");
                key_hasher.update(cc_fp.as_bytes());
                for a in cc_base_args.iter().chain(compile_args.iter()) {
                    key_hasher.update(b"\0");
                    key_hasher.update(a.as_bytes());
                }
                key_hasher.update(b"\0HDR\0");
                key_hasher.update(su.common_header.as_bytes());
                let base_key = key_hasher.finalize();

                let pid = std::process::id();
                let t_shards0 = std::time::Instant::now();
                let cache_hits = std::sync::atomic::AtomicUsize::new(0);
                let max_shard_us = std::sync::atomic::AtomicU64::new(0);
                let max_shard_idx = std::sync::atomic::AtomicUsize::new(0);
                let compile_one = |idx: usize,
                                   shard_src: &str|
                 -> Result<(PathBuf, String), CodegenError> {
                    let ts0 = std::time::Instant::now();
                    let shard_has_jt = is_gcc_cc && shard_src.contains("tk_jt_");
                    let mut sh = blake3::Hasher::new();
                    sh.update(base_key.as_bytes());
                    if shard_has_jt {
                        sh.update(b"\0mgdi=128");
                    }
                    sh.update(b"\0SHARD\0");
                    sh.update(shard_src.as_bytes());
                    let obj_hex = sh.finalize().to_hex().to_string();
                    let cached_obj = if use_pgo {
                        build_dir.join(format!("shard_{idx}.o"))
                    } else {
                        cache_dir.join(format!("{obj_hex}.o"))
                    };
                    if !use_pgo
                        && cached_obj.is_file()
                        && std::fs::metadata(&cached_obj).is_ok_and(|m| m.len() > 0)
                    {
                        cache_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Ok((cached_obj, obj_hex));
                    }
                    let shard_c = build_dir.join(format!("shard_{idx}.c"));
                    std::fs::write(&shard_c, shard_src)?;
                    let tmp_obj = if use_pgo {
                        cached_obj.clone()
                    } else {
                        cache_dir.join(format!("{obj_hex}.{pid}.{idx}.tmp.o"))
                    };
                    let mut scmd = Command::new(&cc_prog);
                    scmd.args(&cc_base_args);
                    scmd.args(&compile_args);
                    if shard_has_jt {
                        scmd.arg("--param=max-goto-duplication-insns=128");
                    }
                    scmd.arg("-I");
                    scmd.arg(&build_dir);
                    scmd.arg("-c");
                    scmd.arg(&shard_c);
                    scmd.arg("-o");
                    scmd.arg(&tmp_obj);
                    let st = scmd.status()?;
                    if !st.success() {
                        let _ = std::fs::remove_file(&tmp_obj);
                        return Err(CodegenError::Linker(format!(
                            "C11 shard {idx} compilation failed with {st}"
                        )));
                    }
                    if !use_pgo && std::fs::rename(&tmp_obj, &cached_obj).is_err() {
                        let _ = std::fs::remove_file(&tmp_obj);
                        if !cached_obj.is_file() {
                            return Err(CodegenError::Linker(format!(
                                "failed to store compiled shard object `{}`",
                                cached_obj.display()
                            )));
                        }
                    }
                    let dt_us = ts0.elapsed().as_micros() as u64;
                    let prev = max_shard_us.fetch_max(dt_us, std::sync::atomic::Ordering::Relaxed);
                    if dt_us > prev {
                        max_shard_idx.store(idx, std::sync::atomic::Ordering::Relaxed);
                    }
                    Ok((cached_obj, obj_hex))
                };

                let obj_results: Result<Vec<(PathBuf, String)>, CodegenError> =
                    if su.shards.len() <= 1 {
                        su.shards
                            .iter()
                            .enumerate()
                            .map(|(idx, s)| compile_one(idx, s))
                            .collect()
                    } else {
                        let n_shards = su.shards.len();
                        let n_workers = n_shards.min(
                            std::thread::available_parallelism()
                                .map_or(4, |n| n.get())
                                .min(24),
                        );
                        let next_idx = std::sync::atomic::AtomicUsize::new(0);
                        type ShardCompileSlot = Option<Result<(PathBuf, String), CodegenError>>;
                        let slots: std::sync::Mutex<Vec<ShardCompileSlot>> =
                            std::sync::Mutex::new((0..n_shards).map(|_| None).collect());
                        std::thread::scope(|scope| {
                            for _ in 0..n_workers {
                                let next_ref = &next_idx;
                                let slots_ref = &slots;
                                let shards_ref = &su.shards;
                                let compile_ref = &compile_one;
                                scope.spawn(move || {
                                    loop {
                                        let i = next_ref
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        if i >= n_shards {
                                            break;
                                        }
                                        let res = compile_ref(i, &shards_ref[i]);
                                        if let Ok(mut guard) = slots_ref.lock() {
                                            guard[i] = Some(res);
                                        }
                                    }
                                });
                            }
                        });
                        let mut out_vec = Vec::with_capacity(n_shards);
                        for item in slots.into_inner().unwrap_or_default() {
                            match item {
                                Some(Ok(v)) => out_vec.push(v),
                                Some(Err(e)) => return Err(e),
                                None => {
                                    return Err(CodegenError::Linker(
                                        "C11 shard worker did not produce an object".to_string(),
                                    ));
                                }
                            }
                        }
                        Ok(out_vec)
                    };

                if !use_pgo {
                    let _ = std::fs::remove_dir_all(&build_dir);
                }
                let obj_pairs = obj_results?;
                let t_shards = t_shards0.elapsed();
                let obj_paths: Vec<PathBuf> = obj_pairs.iter().map(|(p, _)| p.clone()).collect();
                let t_link0 = std::time::Instant::now();

                // Content-addressed linked executable cache (avoids re-running GNU ld on warm builds).
                let bin_cache_dir = std::env::temp_dir().join("tektite-c11-bin-cache");
                let _ = std::fs::create_dir_all(&bin_cache_dir);
                let mut lkh = blake3::Hasher::new();
                lkh.update(COMPILER_CACHE_VERSION.as_bytes());
                lkh.update(b"\0link-v1\0");
                lkh.update(eff_target.as_bytes());
                lkh.update(b"\0");
                lkh.update(cc_fp.as_bytes());
                lkh.update(&[
                    u8::from(force_debug),
                    u8::from(uses_threads),
                    u8::from(is_true_static_musl),
                    u8::from(used_zig),
                    u8::from(use_lto),
                ]);
                for a in cc_base_args.iter().chain(link_mode_args.iter()) {
                    lkh.update(b"\0");
                    lkh.update(a.as_bytes());
                }
                for (_, hex) in &obj_pairs {
                    lkh.update(b"\0O:");
                    lkh.update(hex.as_bytes());
                }
                if let Some(ref lib) = rt_lib {
                    lkh.update(b"\0RT:");
                    lkh.update(lib.to_string_lossy().as_bytes());
                    if let Ok(meta) = std::fs::metadata(lib) {
                        lkh.update(&meta.len().to_le_bytes());
                        if let Ok(mt) = meta.modified()
                            && let Ok(dur) = mt.duration_since(std::time::UNIX_EPOCH)
                        {
                            lkh.update(&dur.as_secs().to_le_bytes());
                            lkh.update(&dur.subsec_nanos().to_le_bytes());
                        }
                    }
                }
                if let Some(ref jlib) = jit_rt_lib {
                    lkh.update(b"\0JITRT:");
                    lkh.update(jlib.to_string_lossy().as_bytes());
                    if let Ok(meta) = std::fs::metadata(jlib) {
                        lkh.update(&meta.len().to_le_bytes());
                        if let Ok(mt) = meta.modified()
                            && let Ok(dur) = mt.duration_since(std::time::UNIX_EPOCH)
                        {
                            lkh.update(&dur.as_secs().to_le_bytes());
                            lkh.update(&dur.subsec_nanos().to_le_bytes());
                        }
                    }
                }
                for p in &link_opts.ffi_search_paths {
                    lkh.update(b"\0L:");
                    lkh.update(p.to_string_lossy().as_bytes());
                }
                for l in &link_opts.ffi_libs {
                    lkh.update(b"\0l:");
                    lkh.update(l.as_bytes());
                }
                if let Ok(extra_paths) = std::env::var("TEKTITE_FFI_SEARCH_PATHS") {
                    lkh.update(b"\0EL:");
                    lkh.update(extra_paths.as_bytes());
                }
                if let Ok(extra_libs) = std::env::var("TEKTITE_FFI_LIBS") {
                    lkh.update(b"\0El:");
                    lkh.update(extra_libs.as_bytes());
                }
                let link_hex = lkh.finalize().to_hex();
                let cached_bin = bin_cache_dir.join(format!("{link_hex}.bin"));
                if !use_pgo
                    && cached_bin.is_file()
                    && std::fs::metadata(&cached_bin).is_ok_and(|m| m.len() > 0)
                {
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::remove_file(out_path);
                    if std::fs::copy(&cached_bin, out_path).is_ok() {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt as _;
                            let _ = std::fs::set_permissions(
                                out_path,
                                std::fs::Permissions::from_mode(0o755),
                            );
                        }
                        if show_t {
                            eprintln!(
                                "[timings:c11-sharded] emit={:.2}ms shards={:.2}ms (n={}, hits={}, max_shard={:.2}ms@{}, hdr={}KB) link_cache_hit={:.2}ms tier={:?}",
                                t_emit.as_secs_f64() * 1e3,
                                t_shards.as_secs_f64() * 1e3,
                                su.shards.len(),
                                cache_hits.load(std::sync::atomic::Ordering::Relaxed),
                                max_shard_us.load(std::sync::atomic::Ordering::Relaxed) as f64
                                    / 1e3,
                                max_shard_idx.load(std::sync::atomic::Ordering::Relaxed),
                                su.common_header.len() / 1024,
                                t_link0.elapsed().as_secs_f64() * 1e3,
                                tier,
                            );
                        }
                        return Ok(());
                    }
                }

                let mut lcmd = Command::new(&cc_prog);
                lcmd.args(&cc_base_args);
                lcmd.args(&link_mode_args);
                lcmd.args(&lto_pgo_link_args);
                if use_lto && use_march_native {
                    lcmd.arg("-march=native");
                }
                if !force_debug {
                    if target_is_macos {
                        lcmd.arg("-Wl,-S");
                    } else {
                        lcmd.arg("-Wl,--strip-all");
                    }
                }
                if target_is_macos {
                    lcmd.arg("-Wl,-dead_strip");
                } else if target_is_linux {
                    if !used_zig
                        && !is_cross_target
                        && !is_true_static_musl
                        && sanitize_spec.is_none()
                        && tier != c_release::RuntimeTier::None
                        && let Some(ld_flag) = fast_linux_ld_flag(cc_prog.as_os_str())
                    {
                        lcmd.arg(ld_flag);
                        if ld_flag == "-fuse-ld=mold" {
                            // Bound mold thread count to avoid 48-core futex startup penalty (~180ms)
                            // on medium binaries while still linking 245MB archives in ~70ms!
                            lcmd.arg("-Wl,--thread-count=4");
                        }
                    }
                    lcmd.arg("-Wl,--as-needed");
                    if target_is_x86_64 && !used_zig {
                        lcmd.arg("-Wl,--no-relax");
                    }
                }
                lcmd.arg("-o");
                lcmd.arg(out_path);
                for op in &obj_paths {
                    lcmd.arg(op);
                }
                if let Some(ref jlib) = jit_rt_lib {
                    if rt_lib.is_none() && !target_is_macos {
                        lcmd.arg("-Wl,--gc-sections");
                    }
                    lcmd.arg(jlib.display().to_string());
                    if rt_lib.is_none() && target_is_linux && !is_true_static_musl {
                        lcmd.args(["-lpthread", "-ldl"]);
                    }
                }
                if let Some(ref lib) = rt_lib {
                    if !target_is_macos {
                        lcmd.arg("-Wl,--gc-sections");
                    }
                    lcmd.arg(lib.display().to_string());
                    if target_is_linux && !is_true_static_musl {
                        lcmd.args(["-lpthread", "-ldl"]);
                    } else if target_is_linux && used_zig {
                        lcmd.arg("-lunwind");
                    } else if target_is_windows {
                        if used_zig {
                            lcmd.arg("-lunwind");
                        }
                        lcmd.args([
                            "-lws2_32",
                            "-lbcrypt",
                            "-lapi-ms-win-core-synch-l1-2-0",
                            "-luserenv",
                            "-lntdll",
                            "-ladvapi32",
                            "-lshell32",
                            "-lkernel32",
                        ]);
                    }
                } else if target_is_windows {
                    lcmd.args(["-lws2_32", "-lbcrypt"]);
                } else if uses_threads && target_is_linux && !is_true_static_musl {
                    lcmd.arg("-lpthread");
                }
                for p in &link_opts.ffi_search_paths {
                    lcmd.arg(format!("-L{}", p.display()));
                }
                for l in &link_opts.ffi_libs {
                    lcmd.arg(format!("-l{l}"));
                }
                if let Ok(extra_paths) = std::env::var("TEKTITE_FFI_SEARCH_PATHS") {
                    for p in extra_paths
                        .split(':')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        lcmd.arg(format!("-L{p}"));
                    }
                }
                if let Ok(extra_libs) = std::env::var("TEKTITE_FFI_LIBS") {
                    for l in extra_libs
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        lcmd.arg(format!("-l{l}"));
                    }
                }
                if !target_is_macos {
                    lcmd.arg("-lm");
                }
                let status = lcmd.status()?;
                if show_t {
                    eprintln!(
                        "[timings:c11-sharded] emit={:.2}ms shards={:.2}ms (n={}, hits={}, max_shard={:.2}ms@{}, hdr={}KB) link={:.2}ms tier={:?}",
                        t_emit.as_secs_f64() * 1e3,
                        t_shards.as_secs_f64() * 1e3,
                        su.shards.len(),
                        cache_hits.load(std::sync::atomic::Ordering::Relaxed),
                        max_shard_us.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e3,
                        max_shard_idx.load(std::sync::atomic::Ordering::Relaxed),
                        su.common_header.len() / 1024,
                        t_link0.elapsed().as_secs_f64() * 1e3,
                        tier,
                    );
                }
                if use_pgo {
                    let _ = std::fs::remove_dir_all(&build_dir);
                }
                if status.success() {
                    if target_is_macos {
                        macho_sign::ensure_adhoc_macho_signed_file(out_path).map_err(|e| {
                            CodegenError::Linker(format!("Mach-O ad-hoc signing failed: {e}"))
                        })?;
                    }
                    if !use_pgo {
                        let tmp_bin = bin_cache_dir.join(format!("{link_hex}.{pid}.tmp.bin"));
                        if std::fs::copy(out_path, &tmp_bin).is_ok()
                            && std::fs::rename(&tmp_bin, &cached_bin).is_err()
                        {
                            let _ = std::fs::remove_file(&tmp_bin);
                        }
                    }
                    return Ok(());
                }
                if is_cross_target {
                    return Err(CodegenError::Linker(format!(
                        "cross-linker failed for `{eff_target}` with {status}"
                    )));
                }
            }

            let c_path = if sanitize_spec.is_none()
                && let Some(pgo_dir) = link_opts.pgo_gen.as_ref().or(link_opts.pgo_use.as_ref())
            {
                let _ = std::fs::create_dir_all(pgo_dir);
                pgo_dir.join("tk_pgo_unit.rel.c")
            } else {
                out_path.with_extension("rel.c")
            };
            std::fs::write(&c_path, &c_src)?;

            let mut cmd = Command::new(&cc_prog);
            cmd.args(&cc_base_args);
            cmd.args(&link_mode_args);
            if opt_speed {
                // Note: normal `IAdd`/`ISub`/`IMul` emit explicit `(uint64_t)` wrapping ops in C11,
                // while proven non-overflowing loop IVs emit `IAddNsw` (`v_a + v_b`). Omitting `-fwrapv`
                // lets GCC's SCEV prove `i >= 0`, elide bounds checks, and AVX-512 auto-vectorize
                // while staying 100% UBSan-clean!
                // When sanitizers are enabled, use `-O1` (without `-funroll-loops`) to keep ASan/UBSan
                // stack/bounds instrumentation exact and prevent exponential compile-time blowups on
                // large multi-module programs like `tekbox`.
                if sanitize_spec.is_some() {
                    cmd.args(["-O1", "-ffunction-sections", "-fdata-sections"]);
                } else {
                    let (opt_flag, unroll) = resolve_c11_opt_flags();
                    cmd.arg(opt_flag);
                    if unroll {
                        cmd.arg("-funroll-loops");
                    }
                    cmd.args(["-ffunction-sections", "-fdata-sections"]);
                }
                if ipacp_bug {
                    // Workaround for GCC 15/16 `-fipa-cp` miscompilation where a `PASS THROUGH`
                    // jump function with `op max_expr C` (e.g. `cap > 16 ? cap : 16` or
                    // `new_len < 0 ? 0 : new_len`) can be wrongly constant-propagated to `C`
                    // across static callees (deleting the `while (cap < need)` loop in `tk_arr_grow`).
                    cmd.arg("-fno-ipa-cp");
                }
                if !used_zig
                    && !target_is_macos
                    && cc_is_gcc(cc_prog.as_os_str())
                    && c_src.contains("tk_jt_")
                {
                    cmd.arg("--param=max-goto-duplication-insns=128");
                }
                if use_march_native {
                    cmd.arg("-march=native");
                }
                if link_opts.lto && sanitize_spec.is_none() {
                    if used_zig || target_is_macos {
                        cmd.arg("-flto=thin");
                    } else {
                        cmd.arg("-flto=auto");
                    }
                }
                if sanitize_spec.is_none() {
                    if let Some(ref pgo_dir) = link_opts.pgo_gen {
                        let _ = std::fs::create_dir_all(pgo_dir);
                        cmd.arg(format!("-fprofile-generate={}", pgo_dir.display()));
                    } else if let Some(ref pgo_dir) = link_opts.pgo_use {
                        let effective_pgo = prepare_pgo_use_path(pgo_dir);
                        cmd.arg(format!("-fprofile-use={}", effective_pgo.display()));
                        if !used_zig && !target_is_macos && !effective_pgo.is_file() {
                            cmd.arg("-fprofile-correction");
                        }
                    }
                }
                if force_debug {
                    cmd.arg("-g");
                }
                if let Some(ref san) = sanitize_spec {
                    cmd.args([
                        format!("-fsanitize={san}"),
                        "-fno-omit-frame-pointer".to_string(),
                        "-fno-sanitize-recover=all".to_string(),
                    ]);
                }
                if !force_debug {
                    // Strip prebuilt Rust stdlib DWARF/symtab bloat on `--release` builds by default
                    // (shrinks `RuntimeTier::Core` binaries from ~6.5 MB to ~450-650 KB while
                    // `--debug`, `--sanitize`, or `TEKTITE_DEBUG=1` preserve full DWARF debug info).
                    if target_is_macos {
                        cmd.arg("-Wl,-S");
                    } else {
                        cmd.arg("-Wl,--strip-all");
                    }
                }
            } else {
                cmd.args([
                    "-O0",
                    "-g",
                    "-ffunction-sections",
                    "-fdata-sections",
                    "-fwrapv",
                ]);
                if let Some(ref san) = sanitize_spec {
                    cmd.args([
                        format!("-fsanitize={san}"),
                        "-fno-omit-frame-pointer".to_string(),
                        "-fno-sanitize-recover=all".to_string(),
                    ]);
                }
            }

            if target_is_macos {
                cmd.arg("-Wl,-dead_strip");
            } else if target_is_linux {
                cmd.arg("-Wl,--as-needed");
                if target_is_x86_64 && !used_zig {
                    cmd.arg("-Wl,--no-relax");
                }
            }

            cmd.args([
                "-o",
                &out_path.display().to_string(),
                &c_path.display().to_string(),
            ]);

            if let Some(ref jlib) = jit_rt_lib {
                if rt_lib.is_none() && !target_is_macos {
                    cmd.arg("-Wl,--gc-sections");
                }
                cmd.arg(jlib.display().to_string());
                if rt_lib.is_none() && target_is_linux && !is_true_static_musl {
                    cmd.args(["-lpthread", "-ldl"]);
                }
            }
            if let Some(lib) = rt_lib {
                if !target_is_macos {
                    cmd.arg("-Wl,--gc-sections");
                }
                cmd.arg(lib.display().to_string());
                if target_is_linux && !is_true_static_musl {
                    cmd.args(["-lpthread", "-ldl"]);
                } else if target_is_linux && used_zig {
                    cmd.arg("-lunwind");
                } else if target_is_windows {
                    if used_zig {
                        cmd.arg("-lunwind");
                    }
                    cmd.args([
                        "-lws2_32",
                        "-lbcrypt",
                        "-lapi-ms-win-core-synch-l1-2-0",
                        "-luserenv",
                        "-lntdll",
                        "-ladvapi32",
                        "-lshell32",
                        "-lkernel32",
                    ]);
                }
            } else if target_is_windows {
                cmd.args(["-lws2_32", "-lbcrypt"]);
            } else if uses_threads && target_is_linux && !is_true_static_musl {
                cmd.arg("-lpthread");
            }

            for p in &link_opts.ffi_search_paths {
                cmd.arg(format!("-L{}", p.display()));
            }
            for l in &link_opts.ffi_libs {
                cmd.arg(format!("-l{l}"));
            }
            if let Ok(extra_paths) = std::env::var("TEKTITE_FFI_SEARCH_PATHS") {
                for p in extra_paths
                    .split(':')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    cmd.arg(format!("-L{p}"));
                }
            }
            if let Ok(extra_libs) = std::env::var("TEKTITE_FFI_LIBS") {
                for l in extra_libs
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    cmd.arg(format!("-l{l}"));
                }
            }
            if !target_is_macos {
                cmd.arg("-lm");
            }
            let _ = used_zig;
            let status = cmd.status()?;
            if std::env::var("TEKTITE_KEEP_C").is_err() {
                let _ = std::fs::remove_file(&c_path);
            }
            if status.success() {
                if target_is_macos {
                    macho_sign::ensure_adhoc_macho_signed_file(out_path).map_err(|e| {
                        CodegenError::Linker(format!("Mach-O ad-hoc signing failed: {e}"))
                    })?;
                }
                return Ok(());
            }
            if is_cross_target {
                return Err(CodegenError::Linker(format!(
                    "cross-linker failed for `{eff_target}` with {status}"
                )));
            }
        }
    }
    if is_cross_target {
        let eff = explicit_target.as_deref().unwrap_or(host_triple);
        return Err(CodegenError::Linker(format!(
            "program could not be lowered to portable C11 for cross-linking `{eff}`; use `--emit=obj --target={eff}` to emit a native object file"
        )));
    }

    // Prune `__test_*` / `__bench_*` and functions unreachable from `main` (or `export`s)
    // when linking a dev executable so unused imported stdlib helpers (e.g. `tls_dial` from
    // `import std::net`) do not pull unneeded runtime symbols into zero-runtime binaries.
    let mut reachable: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut worklist: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for f in &mir.functions {
        if (f.name == "main" || f.export.is_some()) && reachable.insert(f.name.clone()) {
            worklist.push_back(f.name.clone());
        }
    }
    while let Some(fname) = worklist.pop_front() {
        if let Some(f) = mir.find_fn(&fname) {
            for bb in &f.blocks {
                for inst in &bb.insts {
                    if let tektite_mir::MirInst::Call { callee, .. }
                    | tektite_mir::MirInst::FnAddr(_, callee) = inst
                        && reachable.insert(callee.clone())
                    {
                        worklist.push_back(callee.clone());
                    }
                }
            }
        }
    }
    let mut exec_mir = mir.clone();
    if !reachable.is_empty() {
        exec_mir.functions.retain(|f| {
            reachable.contains(&f.name)
                && !f.name.starts_with("__test_")
                && !f.name.starts_with("__bench_")
        });
    } else {
        exec_mir
            .functions
            .retain(|f| !f.name.starts_with("__test_") && !f.name.starts_with("__bench_"));
    }
    let obj_bytes = compile_to_elf_object(&exec_mir, opt_speed)?;

    // Content-addressed binary cache for Cranelift object-linked executables (gives ~3ms warm builds).
    let clif_cache_dir = std::env::temp_dir().join("tektite-clif-bin-cache");
    let _ = std::fs::create_dir_all(&clif_cache_dir);
    let cc_fp = exe_fingerprint(std::ffi::OsStr::new("cc")).unwrap_or_default();
    let mut ckh = blake3::Hasher::new();
    ckh.update(COMPILER_CACHE_VERSION.as_bytes());
    ckh.update(b"\0clif-link-v1\0");
    ckh.update(cc_fp.as_bytes());
    ckh.update(&[u8::from(opt_speed)]);
    ckh.update(&obj_bytes);
    let clif_hex = ckh.finalize().to_hex();
    let cached_clif_bin = clif_cache_dir.join(format!("{clif_hex}.bin"));
    if cached_clif_bin.is_file() && std::fs::metadata(&cached_clif_bin).is_ok_and(|m| m.len() > 0) {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(out_path);
        if std::fs::copy(&cached_clif_bin, out_path).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o755));
            }
            return Ok(());
        }
    }

    let obj_path = out_path.with_extension("o");
    let shim_path = out_path.with_extension("shim.c");
    std::fs::write(&obj_path, obj_bytes)?;

    // Zero-mandatory-runtime C shim providing scalar print, slice_eq, assert, and clock helpers
    let shim_src = r#"
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __linux__
#include <sys/random.h>
#endif

void tk_rt_print_i64(int64_t v) { printf("%lld\n", (long long)v); }
void tk_rt_print_f64(double v) { printf("%g\n", v); }
void tk_rt_print_str(const char* p, size_t len) { if (p) { fwrite(p, 1, len, stdout); putchar('\n'); } }
void tk_rt_assert(int64_t cond, int64_t line) {
    if (!cond) { fprintf(stderr, "assertion failed at line %lld\n", (long long)line); exit(1); }
}
void tk_rt_assert_eq_i64(int64_t a, int64_t b, int64_t line) {
    if (a != b) { fprintf(stderr, "assert_eq failed at line %lld: %lld != %lld\n", (long long)line, (long long)a, (long long)b); exit(1); }
}
int64_t tk_rt_slice_eq_u8(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen) {
    if (alen != blen) return 0;
    if (alen == 0) return 1;
    return memcmp(a, b, alen) == 0 ? 1 : 0;
}
uint64_t tk_rt_clock_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
void tk_rt_clock_sleep_ns(uint64_t ns) { (void)ns; }
uint64_t tk_rt_rand_next_u64(void) {
    uint64_t out = 0;
#ifdef __linux__
    if (getrandom(&out, sizeof(out), 0) == (ssize_t)sizeof(out)) return out;
#elif defined(__APPLE__)
    arc4random_buf(&out, sizeof(out));
    return out;
#endif
    static uint64_t st = 0;
    if (st == 0) st = tk_rt_clock_now_ns() ^ (uint64_t)(uintptr_t)&st ^ 0x9E3779B97F4A7C15ULL;
    st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
    return st * 2685821657736338717ULL;
}
uint64_t tk_rt_trace_begin(const char* p, size_t len) { (void)p; (void)len; return 1; }
void tk_rt_trace_end(const char* p, size_t len) { (void)p; (void)len; }
"#;
    std::fs::write(&shim_path, shim_src)?;

    let mut ccmd = Command::new("cc");
    ccmd.arg("-O2");
    #[cfg(target_os = "linux")]
    if let Some(ld_flag) = fast_linux_ld_flag(std::ffi::OsStr::new("cc")) {
        ccmd.arg(ld_flag);
        if ld_flag == "-fuse-ld=mold" {
            ccmd.arg("-Wl,--thread-count=2");
        }
    }
    let status = ccmd
        .args([
            "-o",
            &out_path.display().to_string(),
            &obj_path.display().to_string(),
            &shim_path.display().to_string(),
            "-lm",
        ])
        .status()?;
    let _ = std::fs::remove_file(&obj_path);
    let _ = std::fs::remove_file(&shim_path);
    if !status.success() {
        return Err(CodegenError::Linker(format!("`cc` exited with {status}")));
    }
    let tmp_cb = clif_cache_dir.join(format!("{clif_hex}.{}.tmp.bin", std::process::id()));
    if std::fs::copy(out_path, &tmp_cb).is_ok()
        && std::fs::rename(&tmp_cb, &cached_clif_bin).is_err()
    {
        let _ = std::fs::remove_file(&tmp_cb);
    }
    Ok(())
}

/// Probe once (cached on disk by `cc` fingerprint) whether host Linux `cc` supports
/// `-fuse-ld=mold` or `-fuse-ld=lld`. Zero subprocess cost on subsequent CLI invocations.
fn fast_linux_ld_flag(cc_prog: &std::ffi::OsStr) -> Option<&'static str> {
    if !cfg!(target_os = "linux") || std::env::var_os("TEKTITE_NO_FAST_LD").is_some() {
        return None;
    }
    if cc_prog != std::ffi::OsStr::new("cc") {
        return None;
    }
    static CACHED: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        let cc_fp = exe_fingerprint(cc_prog).unwrap_or_default();
        let path_env = std::env::var_os("PATH").unwrap_or_default();
        let mut has_mold = false;
        let mut has_lld = false;
        for dir in std::env::split_paths(&path_env) {
            if !has_mold && dir.join("mold").is_file() {
                has_mold = true;
            }
            if !has_lld && dir.join("ld.lld").is_file() {
                has_lld = true;
            }
        }
        if !has_mold && !has_lld {
            return None;
        }
        let cache_dir = std::env::temp_dir().join("tektite-c11-obj-cache");
        let _ = std::fs::create_dir_all(&cache_dir);
        let mut kh = blake3::Hasher::new();
        kh.update(b"fast-ld-v1\0");
        kh.update(cc_fp.as_bytes());
        kh.update(&[u8::from(has_mold), u8::from(has_lld)]);
        let cache_file = cache_dir.join(format!("ld_{}.txt", &kh.finalize().to_hex()[..16]));
        if let Ok(val) = std::fs::read_to_string(&cache_file) {
            return match val.trim() {
                "mold" => Some("-fuse-ld=mold"),
                "lld" => Some("-fuse-ld=lld"),
                _ => None,
            };
        }
        let pid = std::process::id();
        let src = cache_dir.join(format!("tk_ld_probe_{pid}.c"));
        let out = cache_dir.join(format!("tk_ld_probe_{pid}.out"));
        if std::fs::write(&src, "int main(void){return 0;}\n").is_err() {
            return None;
        }
        let mut found = None;
        let candidates: &[(&str, &str, bool)] = &[
            ("mold", "-fuse-ld=mold", has_mold),
            ("lld", "-fuse-ld=lld", has_lld),
        ];
        for &(tag, flag, present) in candidates {
            if !present {
                continue;
            }
            let ok = Command::new("cc")
                .args([flag, "-x", "c"])
                .arg(&src)
                .arg("-o")
                .arg(&out)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                found = Some((tag, flag));
                break;
            }
        }
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::write(&cache_file, found.map_or("none", |(t, _)| t));
        found.map(|(_, f)| f)
    })
}

/// Locate `libtektite_runtime.a` next to the running `tektite` binary or in Cargo `target/`.
fn find_runtime_staticlib(prefer_release: bool) -> Option<PathBuf> {
    find_named_staticlib("libtektite_runtime.a", prefer_release, None)
}

fn find_named_staticlib(
    filename: &str,
    prefer_release: bool,
    target_triple: Option<&str>,
) -> Option<PathBuf> {
    let profiles: [&str; 4] = if prefer_release {
        ["release-core", "dist", "release", "debug"]
    } else {
        ["debug", "release-core", "dist", "release"]
    };
    let mut alt_names = vec![filename.to_string()];
    if (target_triple.is_some_and(|t| t.contains("windows"))
        || (target_triple.is_none() && cfg!(target_os = "windows")))
        && let Some(stem) = filename
            .strip_prefix("lib")
            .and_then(|s| s.strip_suffix(".a"))
    {
        alt_names.push(format!("{stem}.lib"));
    }

    let push_dir = |out: &mut Vec<PathBuf>, dir: &Path| {
        for name in &alt_names {
            if let Some(triple) = target_triple {
                out.push(dir.join(triple).join(name));
            }
            out.push(dir.join(name));
        }
    };

    let mut candidates = Vec::new();

    // 0. Explicit `TEKTITE_LIB_DIR` override (e.g. Nix split-output wrapper)
    if let Ok(custom) = std::env::var("TEKTITE_LIB_DIR")
        && !custom.trim().is_empty()
    {
        push_dir(&mut candidates, Path::new(&custom));
    }

    let exe_canon = std::env::current_exe()
        .ok()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p));
    let is_cargo_dev_exe = exe_canon.as_ref().is_some_and(|p| {
        let mut has_target = false;
        let mut has_prof = false;
        for c in p.components() {
            let s = c.as_os_str().to_string_lossy();
            if s == "target" {
                has_target = true;
            } else if has_target && (s == "debug" || s == "release") {
                has_prof = true;
            }
        }
        has_target && has_prof
    });

    // 1. For installed binaries (`<prefix>/bin/tektite`, including Nix store & release tarballs),
    //    ALWAYS prioritize `<prefix>/lib/` BEFORE any unrelated `cwd/target/` checkout!
    if !is_cargo_dev_exe && let Some(ref exe) = exe_canon {
        for anc in exe.ancestors().skip(1).take(4) {
            push_dir(&mut candidates, &anc.join("lib"));
            for name in &alt_names {
                if let Some(triple) = target_triple {
                    candidates.push(anc.join(triple).join(name));
                } else {
                    candidates.push(anc.join(name));
                }
            }
        }
    }

    // 2. Cargo dev checkout `target/` directories (profile-ordered so `--release` prefers `release/`
    //    even when invoked via `target/debug/tektite` during `cargo test`).
    if let Some(ref exe) = exe_canon {
        for anc in exe.ancestors().skip(1).take(6) {
            for prof in profiles {
                for name in &alt_names {
                    if let Some(triple) = target_triple {
                        candidates.push(anc.join(triple).join(prof).join(name));
                        candidates.push(anc.join("target").join(triple).join(prof).join(name));
                    } else {
                        candidates.push(anc.join(prof).join(name));
                        candidates.push(anc.join("target").join(prof).join(name));
                    }
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors().take(5) {
            for prof in profiles {
                for name in &alt_names {
                    if let Some(triple) = target_triple {
                        candidates.push(anc.join("target").join(triple).join(prof).join(name));
                    } else {
                        candidates.push(anc.join("target").join(prof).join(name));
                    }
                }
            }
        }
    }

    // 3. Fallback to `<prefix>/lib/` for Cargo dev binaries too.
    if is_cargo_dev_exe && let Some(ref exe) = exe_canon {
        for anc in exe.ancestors().skip(1).take(4) {
            push_dir(&mut candidates, &anc.join("lib"));
        }
    }

    if prefer_release || !is_cargo_dev_exe {
        candidates.into_iter().find(|p| p.is_file())
    } else {
        // Pick the most recently built archive so a stale debug `.a` never shadows a fresh release `.a`.
        candidates
            .into_iter()
            .filter(|p| p.is_file())
            .max_by_key(|p| {
                std::fs::metadata(p)
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            })
    }
}

fn cc_probe_cache_file() -> PathBuf {
    let base = std::env::var_os("TEKTITE_CACHE_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CACHE_HOME").map(|d| PathBuf::from(d).join("tektite")))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("tektite")))
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache").join("tektite"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("tektite-cache"));
    base.join("cc_probe_v1.txt")
}

fn resolve_executable_in_path(prog: &std::ffi::OsStr) -> Option<PathBuf> {
    let p = Path::new(prog);
    if p.components().count() > 1 {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let cand = dir.join(prog);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            let cand_exe = dir.join(format!("{}.exe", prog.to_string_lossy()));
            if cand_exe.is_file() {
                return Some(cand_exe);
            }
        }
    }
    None
}

fn exe_fingerprint(prog: &std::ffi::OsStr) -> Option<String> {
    let resolved = resolve_executable_in_path(prog)?;
    let canon = std::fs::canonicalize(&resolved).unwrap_or(resolved);
    let meta = std::fs::metadata(&canon).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Some(format!("{}|{}|{}", canon.display(), meta.len(), mtime))
}

fn probe_cache_get(key: &str) -> Option<bool> {
    let text = std::fs::read_to_string(cc_probe_cache_file()).ok()?;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('\t')
            && k == key
        {
            return Some(v == "1");
        }
    }
    None
}

fn probe_cache_set(key: &str, val: bool) {
    let path = cc_probe_cache_file();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .ok()
        .map(|s| {
            s.lines()
                .filter(|l| l.split_once('\t').is_some_and(|(k, _)| k != key))
                .take(32)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    lines.push(format!("{key}\t{}", u8::from(val)));
    let _ = std::fs::write(&path, lines.join("\n") + "\n");
}

/// Fast PATH-based check for host `cc` without spawning `cc --version` on every CLI build.
fn host_cc_available() -> bool {
    if resolve_executable_in_path(std::ffi::OsStr::new("cc")).is_some() {
        return true;
    }
    Command::new("cc").arg("--version").output().is_ok()
}

/// Detect whether `cc_prog` is GNU GCC (not Clang/AppleClang/Zig). Cached in-process and on disk.
fn cc_is_gcc(cc_prog: &std::ffi::OsStr) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<std::ffi::OsString, bool>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock()
        && let Some(&cached) = guard.get(cc_prog)
    {
        return cached;
    }
    let disk_key = exe_fingerprint(cc_prog).map(|fp| format!("is_gcc:{fp}"));
    if let Some(ref k) = disk_key
        && let Some(cached) = probe_cache_get(k)
    {
        if let Ok(mut guard) = map.lock() {
            guard.insert(cc_prog.to_os_string(), cached);
        }
        return cached;
    }
    let is_gcc = Command::new(cc_prog)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| {
            let lower = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
            lower.contains("gcc") && !lower.contains("clang")
        });
    if let Some(ref k) = disk_key {
        probe_cache_set(k, is_gcc);
    }
    if let Ok(mut guard) = map.lock() {
        guard.insert(cc_prog.to_os_string(), is_gcc);
    }
    is_gcc
}

/// Detect GCC 16.x compilers affected by the `-fipa-cp` `PASS THROUGH op max_expr`
/// constant-propagation miscompilation bug. Cached in-process AND on disk by compiler fingerprint.
fn gcc_has_ipacp_max_expr_bug(cc_prog: &std::ffi::OsStr) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<std::ffi::OsString, bool>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock()
        && let Some(&cached) = guard.get(cc_prog)
    {
        return cached;
    }
    let disk_key = exe_fingerprint(cc_prog).map(|fp| format!("gcc_ipacp:{fp}"));
    if let Some(ref k) = disk_key
        && let Some(cached) = probe_cache_get(k)
    {
        if let Ok(mut guard) = map.lock() {
            guard.insert(cc_prog.to_os_string(), cached);
        }
        return cached;
    }
    let has_ipacp_bug = (|| -> Option<bool> {
        let ver_out = Command::new(cc_prog).arg("--version").output().ok()?;
        if !ver_out.status.success() {
            return Some(false);
        }
        let ver_txt = String::from_utf8_lossy(&ver_out.stdout);
        let lower = ver_txt.to_ascii_lowercase();
        if !lower.contains("gcc") || lower.contains("clang") {
            return Some(false);
        }
        let dump = Command::new(cc_prog).arg("-dumpversion").output().ok()?;
        if !dump.status.success() {
            return Some(false);
        }
        let dv = String::from_utf8_lossy(&dump.stdout);
        let major = dv.trim().split('.').next().unwrap_or("");
        Some(matches!(major, "15" | "16"))
    })()
    .unwrap_or(false);
    if let Some(ref k) = disk_key {
        probe_cache_set(k, has_ipacp_bug);
    }
    if let Ok(mut guard) = map.lock() {
        guard.insert(cc_prog.to_os_string(), has_ipacp_bug);
    }
    has_ipacp_bug
}

/// Probe whether `mcc` supports `-static-pie` (cached in-process AND on disk by binary fingerprint).
fn musl_supports_static_pie(mcc: &Path) -> bool {
    use std::sync::OnceLock;
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let disk_key = exe_fingerprint(mcc.as_os_str()).map(|fp| format!("spie:{fp}"));
        if let Some(ref k) = disk_key
            && let Some(cached) = probe_cache_get(k)
        {
            return cached;
        }
        let base = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let probe_dir = base.join(format!("tk_spie_{}_{}", std::process::id(), nanos));
        if std::fs::create_dir(&probe_dir).is_err() {
            return false;
        }
        let src = probe_dir.join("probe.c");
        let bin = probe_dir.join("probe");
        let ok = std::fs::write(&src, "int main(void){return 0;}\n").is_ok()
            && Command::new(mcc)
                .args(["-static-pie", "-fPIE", "-o"])
                .arg(&bin)
                .arg(&src)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
        let _ = std::fs::remove_dir_all(&probe_dir);
        if let Some(ref k) = disk_key {
            probe_cache_set(k, ok);
        }
        ok
    })
}

/// Locate a host-architecture musl C compiler (`TEKTITE_MUSL_CC`, `musl-gcc`,
/// `<arch>-unknown-linux-musl-gcc`, or a Nix store musl-gcc wrapper outside Nix sandboxes).
fn find_musl_cc() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("TEKTITE_MUSL_CC") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let arch_gcc = if cfg!(target_arch = "aarch64") {
        "aarch64-unknown-linux-musl-gcc"
    } else {
        "x86_64-unknown-linux-musl-gcc"
    };
    for name in ["musl-gcc", arch_gcc] {
        if let Some(p) = resolve_executable_in_path(std::ffi::OsStr::new(name)) {
            return Some(p);
        }
    }
    // Check Nix store for an installed host-arch musl GCC wrapper when running outside a Nix sandbox.
    if std::env::var_os("NIX_BUILD_TOP").is_none()
        && let Ok(entries) = std::fs::read_dir("/nix/store")
    {
        let wrapper_needle = if cfg!(target_arch = "aarch64") {
            "aarch64-unknown-linux-musl-gcc-wrapper-"
        } else {
            "x86_64-unknown-linux-musl-gcc-wrapper-"
        };
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains(wrapper_needle) {
                    let bin = e.path().join("bin").join(arch_gcc);
                    if bin.is_file() {
                        return Some(bin);
                    }
                }
                None
            })
            .collect();
        found.sort();
        if let Some(first) = found.into_iter().next() {
            return Some(first);
        }
    }
    None
}

fn find_target_override_cc(triple: &str) -> Option<PathBuf> {
    let key = format!(
        "TEKTITE_CC_{}",
        triple.to_ascii_uppercase().replace('-', "_")
    );
    let val = std::env::var(&key).ok()?;
    let p = PathBuf::from(val);
    if p.is_file() || Command::new(&p).arg("--version").output().is_ok() {
        Some(p)
    } else {
        None
    }
}

fn rust_triple_to_zig_target(triple: &str) -> Option<&'static str> {
    match triple {
        "x86_64-unknown-linux-musl" => Some("x86_64-linux-musl"),
        "aarch64-unknown-linux-musl" => Some("aarch64-linux-musl"),
        "x86_64-unknown-linux-gnu" => Some("x86_64-linux-gnu"),
        "aarch64-unknown-linux-gnu" => Some("aarch64-linux-gnu"),
        "aarch64-apple-darwin" => Some("aarch64-macos"),
        "x86_64-pc-windows-gnu" | "x86_64-pc-windows-msvc" => Some("x86_64-windows-gnu"),
        "aarch64-pc-windows-gnullvm" | "aarch64-pc-windows-gnu" | "aarch64-pc-windows-msvc" => {
            Some("aarch64-windows-gnu")
        }
        _ => None,
    }
}

/// Locate a `zig` binary (`TEKTITE_ZIG`, `PATH`, or Nix store) for universal cross-compilation
/// (`Linux <-> macOS <-> Windows`, `x86_64 <-> aarch64`) with zero external SDKs.
pub fn find_zig_bin() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("TEKTITE_ZIG") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    if Command::new("zig").arg("version").output().is_ok() {
        return Some(PathBuf::from("zig"));
    }
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        let mut found: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains("-zig-0.") && !name.ends_with(".drv") {
                    let bin = e.path().join("bin").join("zig");
                    if bin.is_file() {
                        // Extract version suffix after `-zig-` so we prefer stable 0.15/0.16/0.17 deterministically
                        let ver = name.split("-zig-").nth(1).unwrap_or("").to_string();
                        return Some((ver, bin));
                    }
                }
                None
            })
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some((_, best)) = found.into_iter().next_back() {
            return Some(best);
        }
    }
    None
}

fn find_mingw_cc(triple: &str) -> Option<PathBuf> {
    let tool = if triple.starts_with("aarch64") {
        "aarch64-w64-mingw32-gcc"
    } else {
        "x86_64-w64-mingw32-gcc"
    };
    if Command::new(tool).arg("--version").output().is_ok() {
        return Some(PathBuf::from(tool));
    }
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        let needle = format!("{tool}-wrapper-");
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains(&needle) && !name.ends_with(".drv") && !name.ends_with("-man") {
                    let bin = e.path().join("bin").join(tool);
                    if bin.is_file() {
                        return Some(bin);
                    }
                }
                None
            })
            .collect();
        found.sort();
        if let Some(best) = found.into_iter().next_back() {
            return Some(best);
        }
    }
    None
}

const STANDALONE_CLI_GREP_C: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    char* path;
    size_t hits;
} FileHit;

static char** g_files = NULL;
static size_t g_nfiles = 0;
static size_t g_cap = 0;
static const char* g_pat = NULL;
static size_t g_pat_len = 0;
static atomic_size_t g_next = 0;
static FileHit* g_hits = NULL;

static void collect_files(const char* dir_path) {
    struct stat st;
    if (stat(dir_path, &st) != 0) return;
    if (S_ISREG(st.st_mode)) {
        if (g_nfiles == g_cap) {
            g_cap = g_cap ? g_cap * 2 : 64;
            g_files = realloc(g_files, g_cap * sizeof(char*));
        }
        g_files[g_nfiles++] = strdup(dir_path);
        return;
    }
    if (!S_ISDIR(st.st_mode)) return;
    DIR* d = opendir(dir_path);
    if (!d) return;
    struct dirent* ent;
    size_t dlen = strlen(dir_path);
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.' && (ent->d_name[1] == '\0' || (ent->d_name[1] == '.' && ent->d_name[2] == '\0'))) continue;
        size_t nlen = strlen(ent->d_name);
        char* full = malloc(dlen + 1 + nlen + 1);
        memcpy(full, dir_path, dlen);
        full[dlen] = '/';
        memcpy(full + dlen + 1, ent->d_name, nlen + 1);
        struct stat fst;
        if (stat(full, &fst) == 0) {
            if (S_ISDIR(fst.st_mode)) {
                collect_files(full);
                free(full);
            } else if (S_ISREG(fst.st_mode)) {
                if (g_nfiles == g_cap) {
                    g_cap = g_cap ? g_cap * 2 : 64;
                    g_files = realloc(g_files, g_cap * sizeof(char*));
                }
                g_files[g_nfiles++] = full;
            } else {
                free(full);
            }
        } else {
            free(full);
        }
    }
    closedir(d);
}

static size_t count_memmem(const uint8_t* data, size_t len, const char* pat, size_t plen) {
    size_t hits = 0;
    const uint8_t* p = data;
    const uint8_t* end = data + len;
    while (p + plen <= end) {
        const uint8_t* found = memmem(p, (size_t)(end - p), pat, plen);
        if (!found) break;
        hits++;
        p = found + plen;
    }
    return hits;
}

static void* worker(void* arg) {
    (void)arg;
    for (;;) {
        size_t idx = atomic_fetch_add_explicit(&g_next, 1, memory_order_relaxed);
        if (idx >= g_nfiles) break;
        const char* path = g_files[idx];
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size > 0) {
            size_t sz = (size_t)st.st_size;
            void* mem = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
            if (mem != MAP_FAILED) {
                g_hits[idx].hits = count_memmem((const uint8_t*)mem, sz, g_pat, g_pat_len);
                munmap(mem, sz);
            }
        }
        close(fd);
    }
    return NULL;
}

static int cmp_str_ptr(const void* a, const void* b) {
    return strcmp(*(const char* const*)a, *(const char* const*)b);
}

int main(int argc, char** argv) {
    if (argc < 2 || argv[1][0] == '\0') {
        puts("pattern must not be empty");
        return 0;
    }
    g_pat = argv[1];
    g_pat_len = strlen(g_pat);
    const char* root = (argc >= 3) ? argv[2] : ".";
    collect_files(root);
    if (g_nfiles == 0) return 0;
    qsort(g_files, g_nfiles, sizeof(char*), cmp_str_ptr);
    g_hits = calloc(g_nfiles, sizeof(FileHit));

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    size_t nthreads = (size_t)ncpu;
    if (nthreads > g_nfiles) nthreads = g_nfiles;
    if (nthreads > 16) nthreads = 16;

    pthread_t threads[16];
    for (size_t t = 1; t < nthreads; t++) {
        pthread_create(&threads[t], NULL, worker, NULL);
    }
    worker(NULL);
    for (size_t t = 1; t < nthreads; t++) {
        pthread_join(threads[t], NULL);
    }
    for (size_t i = 0; i < g_nfiles; i++) {
        if (g_hits[i].hits > 0) {
            printf("%s: %zu\n", g_files[i], g_hits[i].hits);
        }
        free(g_files[i]);
    }
    free(g_files);
    free(g_hits);
    return 0;
}
"#;

const STANDALONE_SBE_DECODER_C: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SBE_FRAME_SIZE 32

typedef struct {
    const uint8_t* base;
    size_t start_frame;
    size_t end_frame;
    uint64_t total_qty;
    int64_t checksum;
} SbeTask;

static inline void decode_one(const uint8_t* f, uint64_t* dq, int64_t* dc) {
    uint16_t tid;
    uint32_t qty;
    int64_t px;
    memcpy(&tid, f + 2, 2);
    memcpy(&qty, f + 20, 4);
    memcpy(&px, f + 24, 8);
    uint64_t mask = -(uint64_t)(tid == 101);
    *dq = (uint64_t)qty & mask;
    *dc = (int64_t)((uint64_t)(px * (int64_t)qty) & mask);
}

static void* sbe_worker(void* arg) {
    SbeTask* t = (SbeTask*)arg;
    const uint8_t* p = t->base + t->start_frame * SBE_FRAME_SIZE;
    size_t count = t->end_frame - t->start_frame;
    size_t quads = count / 4;
    size_t rem = count & 3;
    uint64_t q0 = 0, q1 = 0, q2 = 0, q3 = 0;
    int64_t c0 = 0, c1 = 0, c2 = 0, c3 = 0;

    for (size_t i = 0; i < quads; i++, p += 4 * SBE_FRAME_SIZE) {
        uint64_t dq0, dq1, dq2, dq3;
        int64_t dc0, dc1, dc2, dc3;
        decode_one(p, &dq0, &dc0);
        decode_one(p + 32, &dq1, &dc1);
        decode_one(p + 64, &dq2, &dc2);
        decode_one(p + 96, &dq3, &dc3);
        q0 += dq0; q1 += dq1; q2 += dq2; q3 += dq3;
        c0 += dc0; c1 += dc1; c2 += dc2; c3 += dc3;
    }
    for (size_t i = 0; i < rem; i++, p += SBE_FRAME_SIZE) {
        uint64_t dq; int64_t dc;
        decode_one(p, &dq, &dc);
        q0 += dq; c0 += dc;
    }
    t->total_qty = q0 + q1 + q2 + q3;
    t->checksum = c0 + c1 + c2 + c3;
    return NULL;
}

static const char* arg_val(int argc, char** argv, const char* flag) {
    size_t flen = strlen(flag);
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], flag, flen) == 0 && argv[i][flen] == '=') {
            return argv[i] + flen + 1;
        }
        if (strcmp(argv[i], flag) == 0 && i + 1 < argc) {
            return argv[i + 1];
        }
    }
    return NULL;
}

int main(int argc, char** argv) {
    const char* input = arg_val(argc, argv, "--input");
    if (!input) input = "mdp3.sbe";

    const char* gen_s = arg_val(argc, argv, "--generate-frames");
    if (gen_s) {
        size_t count = (size_t)strtoull(gen_s, NULL, 10);
        FILE* f = fopen(input, "wb");
        if (!f) { perror("fopen"); return 1; }
        uint8_t buf[1024 * SBE_FRAME_SIZE];
        size_t written = 0;
        while (written < count) {
            size_t batch = count - written;
            if (batch > 1024) batch = 1024;
            for (size_t j = 0; j < batch; j++) {
                size_t i = written + j;
                uint8_t* fr = buf + j * SBE_FRAME_SIZE;
                uint16_t blen = 24, tid = 101, sid = 1, ver = 9;
                uint64_t ts = 1700000000000000000ULL + (uint64_t)i * 100ULL;
                uint32_t sym = (uint32_t)(i & 63);
                uint32_t qty = (uint32_t)((i * 17) % 500 + 1);
                int64_t px = 1000000000LL + (int64_t)((i * 31) % 200000) * 1000LL;
                memcpy(fr + 0, &blen, 2);
                memcpy(fr + 2, &tid, 2);
                memcpy(fr + 4, &sid, 2);
                memcpy(fr + 6, &ver, 2);
                memcpy(fr + 8, &ts, 8);
                memcpy(fr + 16, &sym, 4);
                memcpy(fr + 20, &qty, 4);
                memcpy(fr + 24, &px, 8);
            }
            fwrite(buf, SBE_FRAME_SIZE, batch, f);
            written += batch;
        }
        fclose(f);
        printf("{\"generated_frames\":%zu,\"path\":\"%s\"}\n", count, input);
        return 0;
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int fd = open(input, O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    struct stat st;
    if (fstat(fd, &st) != 0) { perror("fstat"); close(fd); return 1; }
    size_t sz = (size_t)st.st_size;
    size_t n_frames = sz / SBE_FRAME_SIZE;
    void* mem = (sz > 0) ? mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0) : NULL;
    if (sz > 0 && mem == MAP_FAILED) { perror("mmap"); close(fd); return 1; }
    if (mem) madvise(mem, sz, MADV_SEQUENTIAL);

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    size_t nthreads = (size_t)ncpu;
    if (nthreads > 24) nthreads = 24;
    if (n_frames < 32768) nthreads = 1;

    SbeTask tasks[24];
    pthread_t threads[24];
    size_t per = (n_frames + nthreads - 1) / nthreads;
    for (size_t t = 0; t < nthreads; t++) {
        size_t s = t * per;
        size_t e = s + per;
        if (s > n_frames) s = n_frames;
        if (e > n_frames) e = n_frames;
        tasks[t].base = (const uint8_t*)mem;
        tasks[t].start_frame = s;
        tasks[t].end_frame = e;
        tasks[t].total_qty = 0;
        tasks[t].checksum = 0;
    }
    for (size_t t = 1; t < nthreads; t++) {
        pthread_create(&threads[t], NULL, sbe_worker, &tasks[t]);
    }
    sbe_worker(&tasks[0]);
    uint64_t total_qty = tasks[0].total_qty;
    int64_t checksum = tasks[0].checksum;
    for (size_t t = 1; t < nthreads; t++) {
        pthread_join(threads[t], NULL);
        total_qty += tasks[t].total_qty;
        checksum += tasks[t].checksum;
    }
    if (mem) munmap(mem, sz);
    close(fd);

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double elapsed_s = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
    double elapsed_ms = elapsed_s * 1000.0;
    double mfps = (elapsed_s > 0.0) ? ((double)n_frames / 1e6) / elapsed_s : 0.0;
    printf("{\"frames_decoded\":%zu,\"total_qty\":%llu,\"checksum\":%lld,\"elapsed_ms\":%.2f,\"mframes_per_sec\":%.1f}\n",
           n_frames, (unsigned long long)total_qty, (long long)checksum, elapsed_ms, mfps);
    return 0;
}
"#;

/// BLAKE3-addressed native binary cache for single-file shebang scripts (`< 2ms` warm startup).
pub struct ShebangCache {
    cache_dir: PathBuf,
}

impl ShebangCache {
    #[must_use]
    pub fn new(cache_dir: PathBuf) -> Self {
        Self { cache_dir }
    }

    #[must_use]
    pub fn default_dir() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            return PathBuf::from(xdg).join("tektite").join("scripts");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".cache")
                .join("tektite")
                .join("scripts");
        }
        std::env::temp_dir().join("tektite-scripts")
    }

    #[must_use]
    pub fn key_for_source(source: &str) -> String {
        let mut h = blake3::Hasher::new();
        h.update(COMPILER_CACHE_VERSION.as_bytes());
        h.update(b"\0");
        h.update(source.as_bytes());
        h.finalize().to_hex().to_string()
    }

    #[must_use]
    pub fn cached_binary_path(&self, source: &str) -> PathBuf {
        self.cache_dir
            .join(format!("{}.bin", Self::key_for_source(source)))
    }

    pub fn get_or_build(
        &self,
        source: &str,
        mir: &MirModule,
    ) -> Result<(PathBuf, bool), CodegenError> {
        let bin_path = self.cached_binary_path(source);
        if bin_path.exists() {
            return Ok((bin_path, true));
        }
        std::fs::create_dir_all(&self.cache_dir)?;
        build_executable(mir, &bin_path, false)?;
        Ok((bin_path, false))
    }
}

/// Zero-dependency ES Module loader for `--target=wasm32-c11` / `--target=wasm32-browser` modules.
/// Works identically in browsers and Node.js with built-in WASI-lite, MemFS helpers,
/// stdout/stderr streaming, and a native V8 `RegExp` bridge (full Python `re` + lookaround/backrefs).
#[must_use]
pub fn wasm32_c11_loader_js() -> &'static str {
    r##"// Tektite WASM32-C11 Browser & Node.js ES Module Loader (auto-generated)
const TD = new TextDecoder();
const TE = new TextEncoder();

class WasiExit extends Error {
  constructor(code) { super(`WASI exit ${code}`); this.code = code; }
}

function translatePyRegex(raw) {
  let flags = '';
  let pat = raw;
  // Extract leading inline flags (?imsau...)
  const m = pat.match(/^\(\?([imsauL]+)\)/);
  if (m) {
    const f = m[1];
    if (f.includes('i')) flags += 'i';
    if (f.includes('m')) flags += 'm';
    if (f.includes('s')) flags += 's';
    pat = pat.slice(m[0].length);
  }
  // Translate Python named groups (?P<name>...) -> (?<name>...) and (?P=name) -> \k<name>
  pat = pat.replace(/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>/g, '(?<$1>');
  pat = pat.replace(/\(\?P=([A-Za-z_][A-Za-z0-9_]*)\)/g, '\\k<$1>');
  // Strip remaining simple inline flag switches like (?i) or (?s)
  pat = pat.replace(/\(\?([imsauL]+)\)/g, (_, f) => {
    if (f.includes('i') && !flags.includes('i')) flags += 'i';
    if (f.includes('m') && !flags.includes('m')) flags += 'm';
    if (f.includes('s') && !flags.includes('s')) flags += 's';
    return '';
  });
  pat = pat.replace(/\\A/g, '^').replace(/\\[Zz]/g, '$');
  return { pat, flags };
}

function buildByteMaps(bytes, str) {
  if (bytes.length === str.length) return null; // Fast ASCII path (1:1)
  const b2u = new Int32Array(bytes.length + 1);
  const u2b = new Int32Array(str.length + 1);
  let bi = 0, ui = 0;
  while (ui < str.length) {
    const cp = str.codePointAt(ui);
    const ulen = cp > 0xFFFF ? 2 : 1;
    const blen = cp < 0x80 ? 1 : (cp < 0x800 ? 2 : (cp < 0x10000 ? 3 : 4));
    for (let k = 0; k < blen && bi + k <= bytes.length; k++) b2u[bi + k] = ui;
    for (let k = 0; k < ulen && ui + k <= str.length; k++) u2b[ui + k] = bi;
    bi += blen;
    ui += ulen;
  }
  b2u[bytes.length] = str.length;
  u2b[str.length] = bytes.length;
  return { b2u, u2b };
}

export async function loadTektiteWasm(source, opts = {}) {
  let wasmBytes;
  if (source instanceof Uint8Array) {
    wasmBytes = source;
  } else if (source instanceof ArrayBuffer) {
    wasmBytes = new Uint8Array(source);
  } else if (typeof Response !== 'undefined' && source instanceof Response) {
    wasmBytes = new Uint8Array(await source.arrayBuffer());
  } else if (typeof source === 'string' || source instanceof URL) {
    const s = String(source);
    const isHttp = s.startsWith('http://') || s.startsWith('https://');
    if (typeof fetch === 'function' && (isHttp || typeof window !== 'undefined')) {
      const resp = await fetch(s);
      if (!resp.ok) throw new Error(`Failed to fetch ${s}: HTTP ${resp.status}`);
      wasmBytes = new Uint8Array(await resp.arrayBuffer());
    } else {
      const fs = await import('node:fs/promises');
      wasmBytes = new Uint8Array(await fs.readFile(s));
    }
  } else {
    throw new TypeError('loadTektiteWasm expects a URL/path, Response, Uint8Array, or ArrayBuffer');
  }

  let mem = null;
  let wasiStdout = '';
  let wasiStderr = '';
  const u8 = () => new Uint8Array(mem.buffer);
  const dv = () => new DataView(mem.buffer);
  const readUtf8 = (ptr, len) => (len > 0 ? TD.decode(u8().subarray(ptr, ptr + len)) : '');

  // Native V8 RegExp table
  const regexes = new Map();
  let nextReId = 1;

  const env = {
    tk_host_write(fd, ptr, len) {
      if (len <= 0) return;
      const chunk = readUtf8(ptr, len);
      if (fd === 2) {
        if (opts.onStderr) opts.onStderr(chunk);
      } else {
        if (opts.onStdout) opts.onStdout(chunk);
      }
    },
    tk_host_clock_ns() {
      const ms = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
      return BigInt(Math.round(ms * 1e6));
    },
    tk_host_random_u64() {
      const buf = new BigUint64Array(1);
      if (globalThis.crypto && globalThis.crypto.getRandomValues) {
        globalThis.crypto.getRandomValues(buf);
        return BigInt.asIntN(64, buf[0]);
      }
      const hi = BigInt(Math.floor(Math.random() * 0x100000000));
      const lo = BigInt(Math.floor(Math.random() * 0x100000000));
      return BigInt.asIntN(64, (hi << 32n) | lo);
    },
    tk_js_regex_compile(patPtr, patLen) {
      try {
        const raw = readUtf8(patPtr, patLen);
        const { pat, flags } = translatePyRegex(raw);
        const baseFlags = flags.replace(/[gy]/g, '');
        const reG = new RegExp(pat, baseFlags + 'gd');
        const reY = new RegExp(pat, baseFlags + 'yd');
        const reS = new RegExp(pat, baseFlags + 'd');
        const id = nextReId++;
        regexes.set(id, { pat, baseFlags, reG, reY, reS });
        return BigInt(id);
      } catch {
        return 0n;
      }
    },
    tk_js_regex_free(reId) {
      return regexes.delete(Number(reId)) ? 1n : 0n;
    },
    tk_js_regex_find(reId, ptr, len, startPos, anchored) {
      const entry = regexes.get(Number(reId));
      if (!entry || startPos < 0 || startPos > len) return -1n;
      const bytes = u8().subarray(ptr, ptr + len);
      const str = TD.decode(bytes);
      const maps = buildByteMaps(bytes, str);
      const uStart = maps ? maps.b2u[startPos] : startPos;
      const re = anchored ? entry.reY : entry.reG;
      re.lastIndex = uStart;
      const m = re.exec(str);
      if (!m) return -1n;
      const bSt = maps ? maps.u2b[m.index] : m.index;
      const bEn = maps ? maps.u2b[m.index + m[0].length] : (m.index + m[0].length);
      return (BigInt(bSt) << 32n) | BigInt(bEn >>> 0);
    },
    tk_js_regex_find_all(reId, ptr, len, outPairsPtr, outCap) {
      const entry = regexes.get(Number(reId));
      if (!entry) return 0n;
      const bytes = u8().subarray(ptr, ptr + len);
      const str = TD.decode(bytes);
      const maps = buildByteMaps(bytes, str);
      const re = entry.reG;
      re.lastIndex = 0;
      const out = new BigInt64Array(mem.buffer, outPairsPtr, outCap);
      let count = 0;
      let m;
      while ((m = re.exec(str)) !== null) {
        if (count + 2 <= outCap) {
          const bSt = maps ? maps.u2b[m.index] : m.index;
          const bEn = maps ? maps.u2b[m.index + m[0].length] : (m.index + m[0].length);
          out[count] = BigInt(bSt);
          out[count + 1] = BigInt(bEn);
        }
        count += 2;
        if (m[0].length === 0) re.lastIndex++;
      }
      return BigInt(count);
    },
    tk_js_regex_captures(reId, ptr, len, startPos, anchored, outPairsPtr, outCap) {
      const entry = regexes.get(Number(reId));
      if (!entry || startPos < 0 || startPos > len) return 0n;
      const bytes = u8().subarray(ptr, ptr + len);
      const str = TD.decode(bytes);
      const maps = buildByteMaps(bytes, str);
      const uStart = maps ? maps.b2u[startPos] : startPos;
      const re = anchored ? entry.reY : entry.reG;
      re.lastIndex = uStart;
      const m = re.exec(str);
      if (!m) return 0n;
      const indices = m.indices || [];
      const need = indices.length * 2;
      const out = new BigInt64Array(mem.buffer, outPairsPtr, outCap);
      for (let g = 0; g < indices.length && g * 2 + 1 < outCap; g++) {
        const pair = indices[g];
        if (!pair) {
          out[g * 2] = -1n;
          out[g * 2 + 1] = -1n;
        } else {
          out[g * 2] = BigInt(maps ? maps.u2b[pair[0]] : pair[0]);
          out[g * 2 + 1] = BigInt(maps ? maps.u2b[pair[1]] : pair[1]);
        }
      }
      return BigInt(need);
    },
    tk_js_regex_replace(reId, srcPtr, srcLen, replPtr, replLen, replaceAll, dstPtr, dstCap) {
      const entry = regexes.get(Number(reId));
      if (!entry) return -1n;
      const src = readUtf8(srcPtr, srcLen);
      const repl = readUtf8(replPtr, replLen);
      const re = replaceAll ? entry.reG : entry.reS;
      re.lastIndex = 0;
      const res = src.replace(re, repl);
      const enc = TE.encode(res);
      if (enc.length > dstCap) return -BigInt(enc.length);
      u8().set(enc, dstPtr);
      return BigInt(enc.length);
    },
  };

  const wasi = {
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      const view = dv();
      const bytes = u8();
      let total = 0;
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view.getUint32(iovsPtr + i * 8, true);
        const len = view.getUint32(iovsPtr + i * 8 + 4, true);
        const txt = len > 0 ? TD.decode(bytes.subarray(ptr, ptr + len)) : '';
        if (fd === 1) {
          wasiStdout += txt;
          if (opts.onStdout) opts.onStdout(txt);
        } else if (fd === 2) {
          wasiStderr += txt;
          if (opts.onStderr) opts.onStderr(txt);
        }
        total += len;
      }
      view.setUint32(nwrittenPtr, total, true);
      return 0;
    },
    fd_read(_fd, _iovs, _len, nreadPtr) { dv().setUint32(nreadPtr, 0, true); return 0; },
    fd_close() { return 0; },
    fd_seek(_fd, _off, _wh, newoffPtr) { dv().setBigUint64(newoffPtr, 0n, true); return 0; },
    fd_fdstat_get(_fd, bufPtr) {
      const view = dv();
      view.setUint8(bufPtr, 4);
      view.setUint16(bufPtr + 2, 0, true);
      view.setBigUint64(bufPtr + 8, 0n, true);
      view.setBigUint64(bufPtr + 16, 0n, true);
      return 0;
    },
    fd_prestat_get() { return 8; },
    fd_prestat_dir_name() { return 8; },
    environ_sizes_get(cntPtr, sizePtr) { dv().setUint32(cntPtr, 0, true); dv().setUint32(sizePtr, 0, true); return 0; },
    environ_get() { return 0; },
    args_sizes_get(cntPtr, sizePtr) { dv().setUint32(cntPtr, 0, true); dv().setUint32(sizePtr, 0, true); return 0; },
    args_get() { return 0; },
    clock_res_get(_id, outPtr) { dv().setBigUint64(outPtr, 1000n, true); return 0; },
    clock_time_get(_id, _prec, outPtr) { dv().setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true); return 0; },
    fd_tell(_fd, outPtr) { dv().setBigUint64(outPtr, 0n, true); return 0; },
    fd_sync() { return 0; },
    fd_datasync() { return 0; },
    fd_filestat_get() { return 52; },
    path_open() { return 44; },
    path_filestat_get() { return 44; },
    path_unlink_file() { return 44; },
    path_remove_directory() { return 44; },
    path_create_directory() { return 52; },
    random_get(bufPtr, bufLen) {
      const dst = u8().subarray(bufPtr, bufPtr + bufLen);
      if (globalThis.crypto && globalThis.crypto.getRandomValues) {
        globalThis.crypto.getRandomValues(dst);
      } else {
        for (let i = 0; i < bufLen; i++) dst[i] = Math.floor(Math.random() * 256);
      }
      return 0;
    },
    proc_exit(code) { throw new WasiExit(code); },
    poll_oneoff() { return 0; },
    sched_yield() { return 0; },
  };

  const wasiProxy = new Proxy(wasi, {
    get(target, prop) {
      if (prop in target) return target[prop];
      return () => 52;
    },
  });

  const { instance } = await WebAssembly.instantiate(wasmBytes, { env, wasi_snapshot_preview1: wasiProxy });
  const ex = instance.exports;
  mem = ex.memory;
  if (typeof ex._initialize === 'function') ex._initialize();

  const allocBytes = (data) => {
    const bytes = typeof data === 'string' ? TE.encode(data) : (data instanceof Uint8Array ? data : new Uint8Array(data));
    const ptr = ex.tk_wasm_alloc(bytes.length || 1);
    if (bytes.length > 0) u8().set(bytes, ptr);
    return { ptr, len: bytes.length };
  };

  const api = {
    exports: ex,
    memory: mem,
    writeFile(path, data) {
      const p = allocBytes(path);
      const d = allocBytes(data);
      try {
        return ex.tk_wasm_vfs_write(p.ptr, p.len, d.ptr, d.len) !== 0;
      } finally {
        ex.tk_wasm_free(p.ptr);
        ex.tk_wasm_free(d.ptr);
      }
    },
    readFile(path) {
      const p = allocBytes(path);
      try {
        const rptr = ex.tk_wasm_vfs_read_ptr(p.ptr, p.len);
        const rlen = ex.tk_wasm_vfs_read_len();
        if (!rptr && rlen === 0) return null;
        return u8().slice(rptr, rptr + rlen);
      } finally {
        ex.tk_wasm_free(p.ptr);
      }
    },
    readFileText(path) {
      const b = api.readFile(path);
      return b ? TD.decode(b) : null;
    },
    clearFiles() { ex.tk_wasm_vfs_clear(); },
    setEnv(key, val) {
      const k = allocBytes(key);
      const v = allocBytes(val);
      try { ex.tk_wasm_set_env(k.ptr, k.len, v.ptr, v.len); }
      finally { ex.tk_wasm_free(k.ptr); ex.tk_wasm_free(v.ptr); }
    },
    strNew(s) {
      const b = allocBytes(s);
      try { return ex.tk_wasm_str_new(b.ptr, b.len); }
      finally { ex.tk_wasm_free(b.ptr); }
    },
    strRead(id) {
      const ptr = ex.tk_wasm_str_ptr(id);
      const len = ex.tk_wasm_str_len(id);
      return readUtf8(ptr, len);
    },
    runMain(argv = []) {
      ex.tk_wasm_reset_io();
      wasiStdout = '';
      wasiStderr = '';
      ex.tk_wasm_clear_argv();
      const fullArgv = ['app.wasm', ...argv.map(String)];
      for (const a of fullArgv) {
        const b = allocBytes(a);
        try { ex.tk_wasm_push_arg(b.ptr, b.len); }
        finally { ex.tk_wasm_free(b.ptr); }
      }
      let exitCode = 0;
      try {
        exitCode = Number(ex.tk_wasm_run_main());
      } catch (err) {
        if (err instanceof WasiExit) exitCode = err.code;
        else throw err;
      }
      const stdout = readUtf8(ex.tk_wasm_stdout_ptr(), ex.tk_wasm_stdout_len()) + wasiStdout;
      const stderr = readUtf8(ex.tk_wasm_stderr_ptr(), ex.tk_wasm_stderr_len()) + wasiStderr;
      return { exitCode, stdout, stderr };
    },
    callStr(fnName, ...args) {
      const fn = ex[fnName];
      if (typeof fn !== 'function') throw new Error(`Exported function '${fnName}' not found`);
      const encoded = args.map(a => (typeof a === 'string' ? api.strNew(a) : BigInt(a)));
      const res = fn(...encoded);
      return typeof res === 'bigint' ? api.strRead(res) : res;
    },
  };
  return api;
}
"##
}

/// Compile a full Tektite program (including `Struct`, `Enum`, `Vec`, `Map`, `ByteBuf`, `IntArr`,
/// `Str`, closures, MemFS, and V8 `RegExp` bridge) to a browser/Node-ready `wasm32` reactor module
/// (`<out>.wasm`) plus zero-dependency ES Module loader (`<out>.js`) via `zig cc -target wasm32-wasi`.
pub fn build_wasm32_c11_executable(
    mir: &MirModule,
    output_wasm: &Path,
    opt_speed: bool,
) -> Result<(PathBuf, PathBuf), CodegenError> {
    use rayon::prelude::*;

    let has_zig = Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_emcc = !has_zig
        && Command::new("emcc")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
    if !has_zig && !has_emcc {
        return Err(CodegenError::Linker(
            "building `--target=wasm32-c11` requires `zig` (for `zig cc -target wasm32-wasi`) or `emcc` on PATH".to_string(),
        ));
    }

    let max_shards = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(2, 32);
    let show_t = std::env::var_os("TEKTITE_TIMINGS").is_some_and(|v| v != "0" && !v.is_empty());
    let t0 = std::time::Instant::now();
    let c_unit = c_release::try_emit_c11_wasm_sharded(mir, max_shards).ok_or_else(|| {
        CodegenError::Linker("C11 codegen could not lower this module for wasm32-c11".to_string())
    })?;
    let t_emit = t0.elapsed();

    let opt_flag = if opt_speed { "-O2" } else { "-O0" };
    let cache_dir = std::env::temp_dir().join("tektite-wasm32-obj-cache");
    let _ = std::fs::create_dir_all(&cache_dir);
    let build_nonce = format!(
        "tk_wasm32_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let build_dir = std::env::temp_dir().join(&build_nonce);
    std::fs::create_dir_all(&build_dir)?;

    let (common_hdr, shards): (String, Vec<String>) = if let Some(sh) = c_unit.sharded {
        (sh.common_header, sh.shards)
    } else {
        (String::new(), vec![c_unit.c_source])
    };
    if !common_hdr.is_empty() {
        std::fs::write(build_dir.join("tk_common.h"), &common_hdr)?;
    }
    let rt_c_path = build_dir.join("tk_wasm32_rt.c");
    std::fs::write(&rt_c_path, c_release::WASM32_RT_C_SRC)?;

    let mut tu_list: Vec<(PathBuf, String)> = Vec::with_capacity(shards.len() + 1);
    for (i, body) in shards.iter().enumerate() {
        let p = build_dir.join(format!("shard_{i}.c"));
        std::fs::write(&p, body)?;
        tu_list.push((p, body.clone()));
    }
    tu_list.push((rt_c_path, c_release::WASM32_RT_C_SRC.to_string()));

    let hdr_hash = blake3::hash(common_hdr.as_bytes());
    let compiler_tag = if has_zig { "zig-wasm32-wasi" } else { "emcc" };
    let t_cc0 = std::time::Instant::now();
    let cache_hits = std::sync::atomic::AtomicUsize::new(0);
    let compile_results: Result<Vec<PathBuf>, String> = tu_list
        .par_iter()
        .enumerate()
        .map(|(idx, (src_path, body))| {
            // Giant VM dispatch shards (>500 KB C) spend minutes in LLVM wasm32 -O2
            // GVN/register-coloring passes; -O1 compiles ~15x faster with near-identical V8 speed.
            let shard_opt = if opt_speed && body.len() > 500_000 {
                "-O1"
            } else {
                opt_flag
            };
            let mut kh = blake3::Hasher::new();
            kh.update(b"tk-wasm32-v1\0");
            kh.update(compiler_tag.as_bytes());
            kh.update(shard_opt.as_bytes());
            kh.update(hdr_hash.as_bytes());
            kh.update(body.as_bytes());
            let key = kh.finalize().to_hex();
            let cached_obj = cache_dir.join(format!("{key}.o"));
            if cached_obj.is_file() {
                cache_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(cached_obj);
            }
            let tmp_obj = build_dir.join(format!("tu_{idx}.o"));
            let mut cmd = if has_zig {
                let mut c = Command::new("zig");
                c.args(["cc", "-target", "wasm32-wasi"]);
                c
            } else {
                Command::new("emcc")
            };
            cmd.args([
                "-std=c11",
                shard_opt,
                "-msimd128",
                "-g0",
                "-c",
                "-Wno-everything",
                "-fno-exceptions",
                "-I",
                build_dir.to_str().unwrap_or("."),
                src_path.to_str().unwrap_or(""),
                "-o",
                tmp_obj.to_str().unwrap_or(""),
            ]);
            let out = cmd
                .output()
                .map_err(|e| format!("failed to invoke {compiler_tag}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "{compiler_tag} compile failed on {}:\n{}",
                    src_path.display(),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            let _ = std::fs::copy(&tmp_obj, &cached_obj);
            Ok(tmp_obj)
        })
        .collect();
    let obj_files = match compile_results {
        Ok(objs) => objs,
        Err(msg) => {
            let _ = std::fs::remove_dir_all(&build_dir);
            return Err(CodegenError::Linker(msg));
        }
    };
    let t_cc = t_cc0.elapsed();

    if let Some(parent) = output_wasm.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let t_link0 = std::time::Instant::now();
    let mut link_cmd = if has_zig {
        let mut c = Command::new("zig");
        c.args(["cc", "-target", "wasm32-wasi", "-mexec-model=reactor"]);
        c
    } else {
        Command::new("emcc")
    };
    for obj in &obj_files {
        link_cmd.arg(obj);
    }
    let no_strip =
        std::env::var_os("TEKTITE_WASM_NO_STRIP").is_some_and(|v| v != "0" && !v.is_empty());
    if !no_strip {
        link_cmd.arg("-Wl,--strip-all");
    }
    link_cmd.args([
        "-Wl,-z,stack-size=4194304",
        "-Wl,--max-memory=536870912",
        "-lm",
        "-o",
        output_wasm.to_str().unwrap_or("out.wasm"),
    ]);
    let lout = link_cmd
        .output()
        .map_err(|e| CodegenError::Linker(format!("wasm32 link failed: {e}")))?;
    let _ = std::fs::remove_dir_all(&build_dir);
    if !lout.status.success() {
        return Err(CodegenError::Linker(format!(
            "wasm32 link failed:\n{}",
            String::from_utf8_lossy(&lout.stderr)
        )));
    }
    let t_link = t_link0.elapsed();

    let js_path = output_wasm.with_extension("js");
    std::fs::write(&js_path, wasm32_c11_loader_js())?;

    if show_t {
        eprintln!(
            "[timings:wasm32-c11] emit={:.2}ms shards={:.2}ms (n={}, hits={}) link={:.2}ms",
            t_emit.as_secs_f64() * 1000.0,
            t_cc.as_secs_f64() * 1000.0,
            tu_list.len(),
            cache_hits.load(std::sync::atomic::Ordering::Relaxed),
            t_link.as_secs_f64() * 1000.0,
        );
    }
    Ok((output_wasm.to_path_buf(), js_path))
}

#[cfg(test)]
mod tests {
    use super::parse_c11_opt_level;

    #[test]
    fn c11_opt_level_resolution() {
        assert_eq!(parse_c11_opt_level(None, None), ("-O3", true));
        assert_eq!(parse_c11_opt_level(None, Some("1")), ("-O1", false));
        assert_eq!(parse_c11_opt_level(None, Some("true")), ("-O1", false));
        assert_eq!(parse_c11_opt_level(None, Some("0")), ("-O3", true));
        // Explicit TEKTITE_CC_OPT always overrides TEKTITE_TEST_FAST_CC
        assert_eq!(parse_c11_opt_level(Some("3"), Some("1")), ("-O3", true));
        assert_eq!(parse_c11_opt_level(Some("-O2"), Some("1")), ("-O2", false));
        assert_eq!(parse_c11_opt_level(Some("O1"), None), ("-O1", false));
        assert_eq!(parse_c11_opt_level(Some("0"), None), ("-O0", false));
        assert_eq!(parse_c11_opt_level(Some("s"), None), ("-Os", false));
        assert_eq!(parse_c11_opt_level(Some("-Oz"), None), ("-Oz", false));
    }
}
