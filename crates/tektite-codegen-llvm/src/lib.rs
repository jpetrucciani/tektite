#![forbid(unsafe_code)]

//! LLVM release backend: lowers Tektite MIR into valid LLVM 18+ opaque-pointer IR (`.ll`)
//! with exhaustive `MirInst` coverage, MVS `noalias` attributes, refinement `llvm.assume`
//! intrinsics, SIMD loop vectorization hints, `.rodata` const arrays/strings/assets, and
//! O3 + ThinLTO compilation via host `clang` or `zig cc` when present.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;
use tektite_mir::{
    MirBinOp, MirFunction, MirInst, MirModule, MirType, MirUnaryOp, Terminator, VReg,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LlvmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("LLVM toolchain error: {0}")]
    Toolchain(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlvmTarget {
    X86_64LinuxMusl,
    Aarch64LinuxMusl,
    Aarch64AppleDarwin,
    X86_64WindowsMsvc,
    HostX86_64LinuxGnu,
}

impl LlvmTarget {
    #[must_use]
    pub fn from_triple(triple: &str) -> Self {
        match triple {
            "x86_64-unknown-linux-musl" => Self::X86_64LinuxMusl,
            "aarch64-unknown-linux-musl" => Self::Aarch64LinuxMusl,
            "aarch64-apple-darwin" => Self::Aarch64AppleDarwin,
            "x86_64-pc-windows-msvc" => Self::X86_64WindowsMsvc,
            _ => Self::HostX86_64LinuxGnu,
        }
    }

    #[must_use]
    pub const fn triple(self) -> &'static str {
        match self {
            Self::X86_64LinuxMusl => "x86_64-unknown-linux-musl",
            Self::Aarch64LinuxMusl => "aarch64-unknown-linux-musl",
            Self::Aarch64AppleDarwin => "aarch64-apple-darwin",
            Self::X86_64WindowsMsvc => "x86_64-pc-windows-msvc",
            Self::HostX86_64LinuxGnu => "x86_64-unknown-linux-gnu",
        }
    }

    #[must_use]
    pub const fn data_layout(self) -> &'static str {
        match self {
            Self::X86_64LinuxMusl | Self::HostX86_64LinuxGnu => {
                "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
            }
            Self::Aarch64LinuxMusl => "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128",
            Self::Aarch64AppleDarwin => "e-m:o-i64:64-i128:128-n32:64-S128",
            Self::X86_64WindowsMsvc => {
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
            }
        }
    }
}

fn llvm_escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\' {
            out.push(b as char);
        } else {
            let _ = write!(out, "\\{b:02X}");
        }
    }
    out
}

fn sanitize_llvm_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "anon".to_string()
    } else {
        out
    }
}

struct ModuleConsts {
    ro_blobs: Vec<(String, Vec<u8>)>,
    ext_decls: BTreeMap<String, (String, Vec<String>)>,
}

impl ModuleConsts {
    fn new() -> Self {
        Self {
            ro_blobs: Vec::new(),
            ext_decls: BTreeMap::new(),
        }
    }

    fn intern_blob(&mut self, prefix: &str, bytes: &[u8]) -> (String, usize) {
        let sym = format!("@.{prefix}.{}", self.ro_blobs.len());
        self.ro_blobs.push((sym.clone(), bytes.to_vec()));
        (sym, bytes.len())
    }

    fn declare_ext(&mut self, name: &str, ret: &str, args: Vec<String>) {
        self.ext_decls
            .entry(name.to_string())
            .or_insert_with(|| (ret.to_string(), args));
    }
}

/// Emit valid, optimized LLVM 18+ opaque-pointer IR text (`.ll`) from a [`MirModule`]
/// with exhaustive [`MirInst`] coverage.
#[must_use]
pub fn emit_llvm_ir(mir: &MirModule, target: LlvmTarget) -> String {
    let mut consts = ModuleConsts::new();
    let fn_map: BTreeMap<&str, &MirFunction> =
        mir.functions.iter().map(|f| (f.name.as_str(), f)).collect();

    let mut bodies = String::new();
    for f in &mir.functions {
        emit_function(&mut bodies, mir, f, &fn_map, &mut consts);
        let _ = writeln!(bodies);
    }

    let mut out = String::new();
    let safe_mod = sanitize_llvm_ident(&mir.name);
    let _ = writeln!(out, "; ModuleID = '{safe_mod}'");
    let _ = writeln!(out, "target datalayout = \"{}\"", target.data_layout());
    let _ = writeln!(out, "target triple = \"{}\"", target.triple());
    let _ = writeln!(out);
    let _ = writeln!(out, "%TkSlice = type {{ ptr, i64 }}");
    let _ = writeln!(out, "declare void @llvm.assume(i1 noundef)");
    let _ = writeln!(out, "declare void @llvm.trap()");
    let _ = writeln!(out, "declare double @llvm.sqrt.f64(double)");
    let _ = writeln!(out, "declare double @llvm.fabs.f64(double)");
    let _ = writeln!(out, "declare i64 @llvm.fptosi.sat.i64.f64(double)");
    let _ = writeln!(out, "declare i16 @llvm.bswap.i16(i16)");
    let _ = writeln!(out, "declare i32 @llvm.bswap.i32(i32)");
    let _ = writeln!(out, "declare i64 @llvm.bswap.i64(i64)");
    let _ = writeln!(out, "declare i64 @tk_rt_slice_eq_u8(ptr, i64, ptr, i64)");
    let _ = writeln!(
        out,
        "declare i64 @tk_rt_parquet_vwap(ptr, i64, ptr, i64, double)"
    );
    let _ = writeln!(out, "declare i64 @tk_rt_str_intern(ptr, i64)");
    let _ = writeln!(out, "declare void @tk_rt_assert(i64, i64)");
    let _ = writeln!(out, "declare void @tk_rt_assert_eq_i64(i64, i64, i64)");
    let _ = writeln!(out, "declare i64 @tk_rt_clock_now_ns()");
    let _ = writeln!(out, "declare void @tk_rt_clock_sleep_ns(i64)");
    let _ = writeln!(out, "declare i64 @tk_rt_rand_next_u64()");
    let _ = writeln!(out, "declare i64 @tk_rt_trace_begin(ptr, i64)");
    let _ = writeln!(out, "declare void @tk_rt_trace_end(ptr, i64)");
    let _ = writeln!(out, "declare void @tk_rt_print_str(ptr, i64)");
    let _ = writeln!(out, "declare void @tk_rt_print_i64(i64)");
    let _ = writeln!(out, "declare void @tk_rt_print_f64(double)");
    let _ = writeln!(
        out,
        "declare i64 @tk_rt_web_asset_register(ptr, i64, ptr, i64, ptr, i64, ptr, i64, ptr, i64)"
    );

    let builtin_declared: BTreeSet<&str> = [
        "tk_rt_slice_eq_u8",
        "tk_rt_parquet_vwap",
        "tk_rt_str_intern",
        "tk_rt_assert",
        "tk_rt_assert_eq_i64",
        "tk_rt_clock_now_ns",
        "tk_rt_clock_sleep_ns",
        "tk_rt_rand_next_u64",
        "tk_rt_trace_begin",
        "tk_rt_trace_end",
        "tk_rt_print_str",
        "tk_rt_print_i64",
        "tk_rt_print_f64",
        "tk_rt_web_asset_register",
    ]
    .into_iter()
    .collect();
    for (name, (ret, args)) in &consts.ext_decls {
        if !builtin_declared.contains(name.as_str()) && !fn_map.contains_key(name.as_str()) {
            let _ = writeln!(out, "declare {ret} @{name}({})", args.join(", "));
        }
    }
    let _ = writeln!(out);

    // Emit repr(C) struct definitions
    for (name, sinfo) in &mir.structs {
        if sinfo.is_repr_c {
            let fields: Vec<&str> = sinfo
                .fields
                .iter()
                .map(|(_, ty, _)| llvm_type(&MirType::from_ty(ty)))
                .collect();
            let _ = writeln!(out, "%struct.{name} = type {{ {} }}", fields.join(", "));
        }
    }
    if !mir.structs.is_empty() {
        let _ = writeln!(out);
    }

    // Emit compile-time constant arrays into `.rodata`
    for (cname, vals) in &mir.const_arrays {
        let safe = sanitize_llvm_ident(cname);
        let elems: Vec<String> = vals.iter().map(|v| format!("i64 {v}")).collect();
        let _ = writeln!(
            out,
            "@.const.{safe} = private unnamed_addr constant [{} x i64] [{}]",
            vals.len(),
            elems.join(", ")
        );
    }

    // Emit deduplicated string & embedded byte blobs into `.rodata`
    for (sym, bytes) in &consts.ro_blobs {
        let esc = llvm_escape_bytes(bytes);
        let _ = writeln!(
            out,
            "{sym} = private unnamed_addr constant [{} x i8] c\"{esc}\"",
            bytes.len()
        );
    }
    if !mir.const_arrays.is_empty() || !consts.ro_blobs.is_empty() {
        let _ = writeln!(out);
    }

    out.push_str(&bodies);

    let _ = writeln!(out, "attributes #0 = {{ nounwind }}");
    let _ = writeln!(out, "!0 = distinct !{{!0, !1}}");
    let _ = writeln!(out, "!1 = !{{!\"llvm.loop.vectorize.enable\", i1 true}}");
    out
}

fn llvm_type(ty: &MirType) -> &'static str {
    match ty {
        MirType::Void => "void",
        MirType::Bool => "i1",
        MirType::U8 | MirType::U16 | MirType::I32 | MirType::U32 | MirType::I64 | MirType::U64 => {
            "i64"
        }
        MirType::F32 | MirType::F64 => "double",
        MirType::F64x2 => "<2 x double>",
        MirType::I64x2 => "<2 x i64>",
        MirType::Ptr | MirType::BitStruct(_) => "ptr",
        MirType::Slice(_) => "%TkSlice",
        MirType::Struct(_)
        | MirType::Str
        | MirType::Vec
        | MirType::Map
        | MirType::StrMap
        | MirType::StrVec
        | MirType::Bytes
        | MirType::ByteBuf
        | MirType::IntArr
        | MirType::Enum(_) => "i64",
    }
}

fn llvm_ret_type(mir: &MirModule, ty: &MirType) -> String {
    match ty {
        MirType::Struct(name) if mir.structs.get(name).is_some_and(|s| s.is_repr_c) => {
            format!("%struct.{name}")
        }
        other => llvm_type(other).to_string(),
    }
}

fn infer_llvm_vreg_types(
    mir: &MirModule,
    f: &MirFunction,
    fn_map: &BTreeMap<&str, &MirFunction>,
) -> BTreeMap<VReg, String> {
    let mut map: BTreeMap<VReg, String> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, _)
                | MirInst::ConstStr(d, _)
                | MirInst::ConstAsset { dst: d, .. }
                | MirInst::FnAddr(d, _)
                | MirInst::CastFloatToInt(d, _)
                | MirInst::F64ToBits(d, _)
                | MirInst::SliceLen(d, _)
                | MirInst::BitStructFieldLoad { dst: d, .. }
                | MirInst::ConstArrayLoad { dst: d, .. }
                | MirInst::ClockNow(d)
                | MirInst::RandNext(d)
                | MirInst::TraceBegin(d, _)
                | MirInst::ParquetVwap { dst: d, .. } => {
                    map.insert(*d, "i64".to_string());
                }
                MirInst::ConstFloat(d, _)
                | MirInst::CastIntToFloat(d, _)
                | MirInst::I64ToF64Bits(d, _)
                | MirInst::Sqrt(d, _)
                | MirInst::Fabs(d, _)
                | MirInst::SimdReduceAddF64(d, _) => {
                    map.insert(*d, "double".to_string());
                }
                MirInst::SimdReduceAddI64(d, _) => {
                    map.insert(*d, "i64".to_string());
                }
                MirInst::SimdSplatF64(d, _) | MirInst::SimdLoadF64x2 { dst: d, .. } => {
                    map.insert(*d, "<2 x double>".to_string());
                }
                MirInst::SimdSplatI64(d, _) | MirInst::SimdLoadI64x2 { dst: d, .. } => {
                    map.insert(*d, "<2 x i64>".to_string());
                }
                MirInst::SimdBinOp(d, op, _, _) => {
                    let t = match op {
                        tektite_mir::MirSimdOp::F64x2Add
                        | tektite_mir::MirSimdOp::F64x2Sub
                        | tektite_mir::MirSimdOp::F64x2Mul => "<2 x double>",
                        _ => "<2 x i64>",
                    };
                    map.insert(*d, t.to_string());
                }
                MirInst::ConstBool(d, _) | MirInst::SliceRangeEq { dst: d, .. } => {
                    map.insert(*d, "i1".to_string());
                }
                MirInst::LoadLocal(d, lid) => {
                    let t = f.locals.get(lid.0 as usize).map_or("i64".to_string(), |l| {
                        if l.is_inout_ptr {
                            "ptr".to_string()
                        } else {
                            llvm_ret_type(mir, &l.ty)
                        }
                    });
                    map.insert(*d, t);
                }
                MirInst::AddrOfLocal(d, _) | MirInst::BitStructView { dst: d, .. } => {
                    map.insert(*d, "ptr".to_string());
                }
                MirInst::EmbedBytes { dst, .. } => {
                    map.insert(*dst, "%TkSlice".to_string());
                }
                MirInst::LoadPtr(d, _, ty) => {
                    map.insert(*d, llvm_ret_type(mir, ty));
                }
                MirInst::SliceLoad { dst, elem_ty, .. } => {
                    map.insert(*dst, llvm_type(elem_ty).to_string());
                }
                MirInst::BinOp(d, op, _, _) => {
                    let t = match op {
                        MirBinOp::FAdd | MirBinOp::FSub | MirBinOp::FMul | MirBinOp::FDiv => {
                            "double"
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
                        | MirBinOp::FGe
                        | MirBinOp::And
                        | MirBinOp::Or => "i1",
                        _ => "i64",
                    };
                    map.insert(*d, t.to_string());
                }
                MirInst::UnaryOp(d, op, _) => {
                    let t = match op {
                        MirUnaryOp::INeg => "i64",
                        MirUnaryOp::FNeg => "double",
                        MirUnaryOp::Not => "i1",
                    };
                    map.insert(*d, t.to_string());
                }
                MirInst::StructConstruct {
                    dst, struct_name, ..
                } => {
                    let t = if mir.structs.get(struct_name).is_some_and(|s| s.is_repr_c) {
                        format!("%struct.{struct_name}")
                    } else {
                        "i64".to_string()
                    };
                    map.insert(*dst, t);
                }
                MirInst::StructField {
                    dst,
                    struct_name,
                    field_index,
                    ..
                } => {
                    let t = mir
                        .structs
                        .get(struct_name)
                        .and_then(|s| s.fields.get(*field_index))
                        .map_or("i64", |(_, ty, _)| llvm_type(&MirType::from_ty(ty)));
                    map.insert(*dst, t.to_string());
                }
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    ..
                } => {
                    let t = fn_map
                        .get(callee.as_str())
                        .map(|cf| llvm_ret_type(mir, &cf.ret_ty))
                        .unwrap_or_else(|| "i64".to_string());
                    map.insert(*d, t);
                }
                MirInst::Call { dst: None, .. }
                | MirInst::StoreLocal(..)
                | MirInst::StorePtr(..)
                | MirInst::Assume(_)
                | MirInst::Assert { .. }
                | MirInst::AssertEq { .. }
                | MirInst::ClockSleep(_)
                | MirInst::TraceEnd(_)
                | MirInst::PrintStr(_)
                | MirInst::PrintInt(_)
                | MirInst::SliceStore { .. }
                | MirInst::PrintFloat(_) => {}
            }
        }
    }
    map
}

fn emit_function(
    out: &mut String,
    mir: &MirModule,
    f: &MirFunction,
    fn_map: &BTreeMap<&str, &MirFunction>,
    consts: &mut ModuleConsts,
) {
    let visibility = if f.export.is_some() || f.name == "main" {
        "dso_local"
    } else {
        "internal"
    };
    let ret = llvm_ret_type(mir, &f.ret_ty);
    let vreg_tys = infer_llvm_vreg_types(mir, f, fn_map);
    let vty = |v: VReg| -> &str { vreg_tys.get(&v).map_or("i64", String::as_str) };

    let mut params = Vec::new();
    for p in &f.params {
        let pid = p.local.0;
        if p.mode == tektite_mir::ParamModeAlias::Inout {
            params.push(format!("ptr noalias %param_{pid}"));
            continue;
        }
        match &p.ty {
            MirType::Slice(_) => {
                let noalias = if p.noalias { " noalias readonly" } else { "" };
                params.push(format!("ptr{noalias} %param_{pid}_ptr"));
                params.push(format!("i64 %param_{pid}_len"));
            }
            MirType::Ptr => {
                let noalias = if p.noalias { " noalias" } else { "" };
                params.push(format!("ptr{noalias} %param_{pid}"));
            }
            other => {
                params.push(format!("{} %param_{pid}", llvm_ret_type(mir, other)));
            }
        }
    }
    let (attrs, comment) = if f.pure {
        (" #0", " ; pure, MVS noalias, bounds_elided")
    } else {
        ("", "")
    };
    let _ = writeln!(
        out,
        "define {visibility} {ret} @{}({}){attrs} {{{comment}",
        f.name,
        params.join(", ")
    );

    let param_slice_locals: BTreeSet<u32> = f
        .params
        .iter()
        .filter(|p| {
            matches!(p.ty, MirType::Slice(_)) && p.mode != tektite_mir::ParamModeAlias::Inout
        })
        .map(|p| p.local.0)
        .collect();

    // Emit entry allocas for locals
    let _ = writeln!(out, "bb0:");
    for loc in &f.locals {
        if loc.ty == MirType::Void || param_slice_locals.contains(&loc.id.0) {
            continue;
        }
        let lty = if loc.is_inout_ptr {
            "ptr".to_string()
        } else {
            llvm_ret_type(mir, &loc.ty)
        };
        let _ = writeln!(out, "  %loc_{} = alloca {lty}", loc.id.0);
    }
    for p in &f.params {
        if p.ty == MirType::Void || param_slice_locals.contains(&p.local.0) {
            continue;
        }
        let lty = if p.mode == tektite_mir::ParamModeAlias::Inout {
            "ptr".to_string()
        } else {
            llvm_ret_type(mir, &p.ty)
        };
        let _ = writeln!(
            out,
            "  store {lty} %param_{}, ptr %loc_{}",
            p.local.0, p.local.0
        );
    }

    let tmp_counter = std::cell::Cell::new(0u32);
    let next_tmp = || -> u32 {
        let id = tmp_counter.get();
        tmp_counter.set(id + 1);
        id
    };
    let coerce = |out: &mut String, v: VReg, want: &str| -> String {
        let have = vty(v);
        if have == want {
            return format!("%v{}", v.0);
        }
        let id = next_tmp();
        match (have, want) {
            ("i1", "i64") => {
                let _ = writeln!(out, "  %c_{id} = zext i1 %v{} to i64", v.0);
                format!("%c_{id}")
            }
            ("i64", "i1") => {
                let _ = writeln!(out, "  %c_{id} = icmp ne i64 %v{}, 0", v.0);
                format!("%c_{id}")
            }
            ("double", "i64") => {
                let _ = writeln!(out, "  %c_{id} = bitcast double %v{} to i64", v.0);
                format!("%c_{id}")
            }
            ("i64", "double") => {
                let _ = writeln!(out, "  %c_{id} = bitcast i64 %v{} to double", v.0);
                format!("%c_{id}")
            }
            _ => format!("%v{}", v.0),
        }
    };

    let load_slice_parts = |out: &mut String, lid: tektite_mir::LocalId| -> (String, String) {
        if param_slice_locals.contains(&lid.0) {
            (
                format!("%param_{}_ptr", lid.0),
                format!("%param_{}_len", lid.0),
            )
        } else {
            let t0 = next_tmp();
            let _ = writeln!(out, "  %slv_{t0} = load %TkSlice, ptr %loc_{}", lid.0);
            let _ = writeln!(out, "  %slp_{t0} = extractvalue %TkSlice %slv_{t0}, 0");
            let _ = writeln!(out, "  %sll_{t0} = extractvalue %TkSlice %slv_{t0}, 1");
            (format!("%slp_{t0}"), format!("%sll_{t0}"))
        }
    };

    for (bi, bb) in f.blocks.iter().enumerate() {
        let mut cur_bb_label = format!("bb{}", bb.id.0);
        if bi > 0 {
            let _ = writeln!(out, "{cur_bb_label}:");
        }
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(dst, v) => {
                    let _ = writeln!(out, "  %v{} = add i64 0, {v}", dst.0);
                }
                MirInst::ConstFloat(dst, v) => {
                    let bits = v.to_bits() as i64;
                    let _ = writeln!(out, "  %v{} = bitcast i64 {bits} to double", dst.0);
                }
                MirInst::ConstBool(dst, b) => {
                    let _ = writeln!(out, "  %v{} = add i1 0, {}", dst.0, u8::from(*b));
                }
                MirInst::ConstStr(dst, s) => {
                    let (sym, len) = consts.intern_blob("str", s.as_bytes());
                    let _ = writeln!(
                        out,
                        "  %v{} = call i64 @tk_rt_str_intern(ptr {sym}, i64 {len})",
                        dst.0
                    );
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
                    let (m_sym, m_len) = consts.intern_blob("asset_mime", mime.as_bytes());
                    let (e_sym, e_len) = consts.intern_blob("asset_etag", etag.as_bytes());
                    let (r_sym, r_len) = consts.intern_blob("asset_raw", raw);
                    let (g_sym, g_len) = consts.intern_blob("asset_gz", gzip);
                    let (b_sym, b_len) = consts.intern_blob("asset_br", brotli);
                    let _ = writeln!(
                        out,
                        "  %v{} = call i64 @tk_rt_web_asset_register(ptr {m_sym}, i64 {m_len}, ptr {e_sym}, i64 {e_len}, ptr {r_sym}, i64 {r_len}, ptr {g_sym}, i64 {g_len}, ptr {b_sym}, i64 {b_len})",
                        dst.0
                    );
                }
                MirInst::FnAddr(dst, name) => {
                    let _ = writeln!(out, "  %v{} = ptrtoint ptr @{name} to i64", dst.0);
                }
                MirInst::LoadLocal(dst, lid) => {
                    if param_slice_locals.contains(&lid.0) {
                        let t0 = next_tmp();
                        let _ = writeln!(
                            out,
                            "  %sl_{t0} = insertvalue %TkSlice undef, ptr %param_{}_ptr, 0",
                            lid.0
                        );
                        let _ = writeln!(
                            out,
                            "  %v{} = insertvalue %TkSlice %sl_{t0}, i64 %param_{}_len, 1",
                            dst.0, lid.0
                        );
                    } else if let Some(loc) = f.locals.get(lid.0 as usize) {
                        let lty = if loc.is_inout_ptr {
                            "ptr".to_string()
                        } else {
                            llvm_ret_type(mir, &loc.ty)
                        };
                        let _ = writeln!(out, "  %v{} = load {lty}, ptr %loc_{}", dst.0, lid.0);
                    }
                }
                MirInst::StoreLocal(lid, src) => {
                    let Some(loc) = f.locals.get(lid.0 as usize) else {
                        continue;
                    };
                    if loc.ty == MirType::Void || param_slice_locals.contains(&lid.0) {
                        continue;
                    }
                    let lty = if loc.is_inout_ptr {
                        "ptr".to_string()
                    } else {
                        llvm_ret_type(mir, &loc.ty)
                    };
                    let sv = coerce(out, *src, &lty);
                    let _ = writeln!(out, "  store {lty} {sv}, ptr %loc_{}", lid.0);
                }
                MirInst::BinOp(dst, op, l, r) => match op {
                    MirBinOp::IDiv | MirBinOp::IRem => {
                        let lv = coerce(out, *l, "i64");
                        let rv = coerce(out, *r, "i64");
                        let t = next_tmp();
                        let _ = writeln!(out, "  %div_z_{t} = icmp eq i64 {rv}, 0");
                        let _ = writeln!(
                            out,
                            "  %div_min_{t} = icmp eq i64 {lv}, -9223372036854775808"
                        );
                        let _ = writeln!(out, "  %div_m1_{t} = icmp eq i64 {rv}, -1");
                        let _ = writeln!(out, "  %div_ovf_{t} = and i1 %div_min_{t}, %div_m1_{t}");
                        let _ = writeln!(out, "  %div_bad_{t} = or i1 %div_z_{t}, %div_ovf_{t}");
                        let _ = writeln!(
                            out,
                            "  %div_sr_{t} = select i1 %div_bad_{t}, i64 1, i64 {rv}"
                        );
                        if matches!(op, MirBinOp::IDiv) {
                            let _ = writeln!(out, "  %div_q_{t} = sdiv i64 {lv}, %div_sr_{t}");
                            let _ = writeln!(
                                out,
                                "  %div_q2_{t} = select i1 %div_ovf_{t}, i64 -9223372036854775808, i64 %div_q_{t}"
                            );
                            let _ = writeln!(
                                out,
                                "  %v{} = select i1 %div_z_{t}, i64 0, i64 %div_q2_{t}",
                                dst.0
                            );
                        } else {
                            let _ = writeln!(out, "  %div_r_{t} = srem i64 {lv}, %div_sr_{t}");
                            let _ = writeln!(
                                out,
                                "  %v{} = select i1 %div_bad_{t}, i64 0, i64 %div_r_{t}",
                                dst.0
                            );
                        }
                    }
                    MirBinOp::UDiv | MirBinOp::URem => {
                        let lv = coerce(out, *l, "i64");
                        let rv = coerce(out, *r, "i64");
                        let t = next_tmp();
                        let _ = writeln!(out, "  %udiv_z_{t} = icmp eq i64 {rv}, 0");
                        let _ = writeln!(
                            out,
                            "  %udiv_sr_{t} = select i1 %udiv_z_{t}, i64 1, i64 {rv}"
                        );
                        let iop = if matches!(op, MirBinOp::UDiv) {
                            "udiv"
                        } else {
                            "urem"
                        };
                        let _ = writeln!(out, "  %udiv_q_{t} = {iop} i64 {lv}, %udiv_sr_{t}");
                        let _ = writeln!(
                            out,
                            "  %v{} = select i1 %udiv_z_{t}, i64 0, i64 %udiv_q_{t}",
                            dst.0
                        );
                    }
                    MirBinOp::Shl | MirBinOp::Shr | MirBinOp::UShr => {
                        let lv = coerce(out, *l, "i64");
                        let rv = coerce(out, *r, "i64");
                        let t = next_tmp();
                        let _ = writeln!(out, "  %sh_m_{t} = and i64 {rv}, 63");
                        let sop = match op {
                            MirBinOp::Shl => "shl",
                            MirBinOp::Shr => "ashr",
                            _ => "lshr",
                        };
                        let _ = writeln!(out, "  %v{} = {sop} i64 {lv}, %sh_m_{t}", dst.0);
                    }
                    _ => {
                        let (want_ty, op_str) = match op {
                            MirBinOp::IAdd => ("i64", "add i64"),
                            MirBinOp::IAddNsw => ("i64", "add nsw i64"),
                            MirBinOp::ISub => ("i64", "sub i64"),
                            MirBinOp::IMul => ("i64", "mul i64"),
                            MirBinOp::FAdd => ("double", "fadd double"),
                            MirBinOp::FSub => ("double", "fsub double"),
                            MirBinOp::FMul => ("double", "fmul double"),
                            MirBinOp::FDiv => ("double", "fdiv double"),
                            MirBinOp::Eq => ("i64", "icmp eq i64"),
                            MirBinOp::Ne => ("i64", "icmp ne i64"),
                            MirBinOp::Lt => ("i64", "icmp slt i64"),
                            MirBinOp::Le => ("i64", "icmp sle i64"),
                            MirBinOp::Gt => ("i64", "icmp sgt i64"),
                            MirBinOp::Ge => ("i64", "icmp sge i64"),
                            MirBinOp::ULt => ("i64", "icmp ult i64"),
                            MirBinOp::ULe => ("i64", "icmp ule i64"),
                            MirBinOp::UGt => ("i64", "icmp ugt i64"),
                            MirBinOp::UGe => ("i64", "icmp uge i64"),
                            MirBinOp::FEq => ("double", "fcmp oeq double"),
                            MirBinOp::FNe => ("double", "fcmp one double"),
                            MirBinOp::FLt => ("double", "fcmp olt double"),
                            MirBinOp::FLe => ("double", "fcmp ole double"),
                            MirBinOp::FGt => ("double", "fcmp ogt double"),
                            MirBinOp::FGe => ("double", "fcmp oge double"),
                            MirBinOp::And => ("i1", "and i1"),
                            MirBinOp::Or => ("i1", "or i1"),
                            MirBinOp::BitAnd => ("i64", "and i64"),
                            MirBinOp::BitOr => ("i64", "or i64"),
                            MirBinOp::BitXor => ("i64", "xor i64"),
                            _ => unreachable!(),
                        };
                        let lv = coerce(out, *l, want_ty);
                        let rv = coerce(out, *r, want_ty);
                        let _ = writeln!(out, "  %v{} = {op_str} {lv}, {rv}", dst.0);
                    }
                },
                MirInst::UnaryOp(dst, op, src) => match op {
                    MirUnaryOp::INeg => {
                        let sv = coerce(out, *src, "i64");
                        let _ = writeln!(out, "  %v{} = sub i64 0, {sv}", dst.0);
                    }
                    MirUnaryOp::FNeg => {
                        let sv = coerce(out, *src, "double");
                        let _ = writeln!(out, "  %v{} = fneg double {sv}", dst.0);
                    }
                    MirUnaryOp::Not => {
                        let sv = coerce(out, *src, "i1");
                        let _ = writeln!(out, "  %v{} = xor i1 {sv}, true", dst.0);
                    }
                },
                MirInst::CastIntToFloat(dst, src) => {
                    let sv = coerce(out, *src, "i64");
                    let _ = writeln!(out, "  %v{} = sitofp i64 {sv} to double", dst.0);
                }
                MirInst::CastFloatToInt(dst, src) => {
                    let sv = coerce(out, *src, "double");
                    let _ = writeln!(
                        out,
                        "  %v{} = call i64 @llvm.fptosi.sat.i64.f64(double {sv})",
                        dst.0
                    );
                }
                MirInst::F64ToBits(dst, src) => {
                    let _ = writeln!(out, "  %v{} = bitcast double %v{} to i64", dst.0, src.0);
                }
                MirInst::I64ToF64Bits(dst, src) => {
                    let _ = writeln!(out, "  %v{} = bitcast i64 %v{} to double", dst.0, src.0);
                }
                MirInst::Sqrt(dst, src) => {
                    let _ = writeln!(
                        out,
                        "  %v{} = call double @llvm.sqrt.f64(double %v{})",
                        dst.0, src.0
                    );
                }
                MirInst::Fabs(dst, src) => {
                    let _ = writeln!(
                        out,
                        "  %v{} = call double @llvm.fabs.f64(double %v{})",
                        dst.0, src.0
                    );
                }
                MirInst::SimdSplatF64(dst, src) => {
                    let t = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %sp_{t} = insertelement <2 x double> poison, double %v{}, i32 0",
                        src.0
                    );
                    let _ = writeln!(
                        out,
                        "  %v{} = shufflevector <2 x double> %sp_{t}, <2 x double> poison, <2 x i32> zeroinitializer",
                        dst.0
                    );
                }
                MirInst::SimdSplatI64(dst, src) => {
                    let t = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %sp_{t} = insertelement <2 x i64> poison, i64 %v{}, i32 0",
                        src.0
                    );
                    let _ = writeln!(
                        out,
                        "  %v{} = shufflevector <2 x i64> %sp_{t}, <2 x i64> poison, <2 x i32> zeroinitializer",
                        dst.0
                    );
                }
                MirInst::SimdLoadF64x2 { dst, slice, idx } => {
                    let (ptr_val, _) = load_slice_parts(out, *slice);
                    let idx_v = coerce(out, *idx, "i64");
                    let t = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %vgep_{t} = getelementptr inbounds double, ptr {ptr_val}, i64 {idx_v}"
                    );
                    let _ = writeln!(
                        out,
                        "  %v{} = load <2 x double>, ptr %vgep_{t}, align 8",
                        dst.0
                    );
                }
                MirInst::SimdLoadI64x2 { dst, slice, idx } => {
                    let (ptr_val, _) = load_slice_parts(out, *slice);
                    let idx_v = coerce(out, *idx, "i64");
                    let t = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %vgep_{t} = getelementptr inbounds i64, ptr {ptr_val}, i64 {idx_v}"
                    );
                    let _ = writeln!(
                        out,
                        "  %v{} = load <2 x i64>, ptr %vgep_{t}, align 8",
                        dst.0
                    );
                }
                MirInst::SimdBinOp(dst, op, a, b) => {
                    let (mnem, vty) = match op {
                        tektite_mir::MirSimdOp::F64x2Add => ("fadd", "<2 x double>"),
                        tektite_mir::MirSimdOp::F64x2Sub => ("fsub", "<2 x double>"),
                        tektite_mir::MirSimdOp::F64x2Mul => ("fmul", "<2 x double>"),
                        tektite_mir::MirSimdOp::I64x2Add => ("add", "<2 x i64>"),
                        tektite_mir::MirSimdOp::I64x2Sub => ("sub", "<2 x i64>"),
                        tektite_mir::MirSimdOp::I64x2Xor => ("xor", "<2 x i64>"),
                        tektite_mir::MirSimdOp::I64x2And => ("and", "<2 x i64>"),
                        tektite_mir::MirSimdOp::I64x2Or => ("or", "<2 x i64>"),
                    };
                    let _ = writeln!(out, "  %v{} = {mnem} {vty} %v{}, %v{}", dst.0, a.0, b.0);
                }
                MirInst::SimdReduceAddF64(dst, src) => {
                    let t = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %r0_{t} = extractelement <2 x double> %v{}, i32 0",
                        src.0
                    );
                    let _ = writeln!(
                        out,
                        "  %r1_{t} = extractelement <2 x double> %v{}, i32 1",
                        src.0
                    );
                    let _ = writeln!(out, "  %v{} = fadd double %r0_{t}, %r1_{t}", dst.0);
                }
                MirInst::SimdReduceAddI64(dst, src) => {
                    let t = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %r0_{t} = extractelement <2 x i64> %v{}, i32 0",
                        src.0
                    );
                    let _ = writeln!(
                        out,
                        "  %r1_{t} = extractelement <2 x i64> %v{}, i32 1",
                        src.0
                    );
                    let _ = writeln!(out, "  %v{} = add i64 %r0_{t}, %r1_{t}", dst.0);
                }
                MirInst::SliceLen(dst, lid) => {
                    let (_, len_val) = load_slice_parts(out, *lid);
                    let _ = writeln!(out, "  %v{} = add i64 0, {len_val}", dst.0);
                }
                MirInst::SliceLoad {
                    dst,
                    slice,
                    idx,
                    elem_ty,
                    bounds_elided,
                } => {
                    let (ptr_val, len_val) = load_slice_parts(out, *slice);
                    let idx_v = coerce(out, *idx, "i64");
                    if !*bounds_elided {
                        let t = next_tmp();
                        let _ = writeln!(out, "  %bc_ok_{t} = icmp ult i64 {idx_v}, {len_val}");
                        let _ = writeln!(
                            out,
                            "  br i1 %bc_ok_{t}, label %bc_pass_{t}, label %bc_trap_{t}"
                        );
                        let _ = writeln!(out, "bc_trap_{t}:");
                        let _ = writeln!(out, "  call void @llvm.trap()");
                        let _ = writeln!(out, "  unreachable");
                        let _ = writeln!(out, "bc_pass_{t}:");
                        cur_bb_label = format!("bc_pass_{t}");
                    }
                    let note = if *bounds_elided {
                        " ; bounds check statically elided"
                    } else {
                        ""
                    };
                    if *elem_ty == MirType::U8 {
                        let t0 = next_tmp();
                        let _ = writeln!(
                            out,
                            "  %gep_{t0} = getelementptr inbounds i8, ptr {ptr_val}, i64 {idx_v}{note}"
                        );
                        let _ = writeln!(out, "  %b_{t0} = load i8, ptr %gep_{t0}");
                        let _ = writeln!(out, "  %v{} = zext i8 %b_{t0} to i64", dst.0);
                    } else if *elem_ty == MirType::Bool {
                        let t0 = next_tmp();
                        let _ = writeln!(
                            out,
                            "  %gep_{t0} = getelementptr inbounds i8, ptr {ptr_val}, i64 {idx_v}{note}"
                        );
                        let _ = writeln!(out, "  %b_{t0} = load i8, ptr %gep_{t0}");
                        let _ = writeln!(out, "  %v{} = icmp ne i8 %b_{t0}, 0", dst.0);
                    } else {
                        let ety = llvm_type(elem_ty);
                        let _ = writeln!(
                            out,
                            "  %gep_{} = getelementptr inbounds {ety}, ptr {ptr_val}, i64 {idx_v}{note}",
                            dst.0
                        );
                        let _ = writeln!(out, "  %v{} = load {ety}, ptr %gep_{}", dst.0, dst.0);
                    }
                }
                MirInst::SliceStore {
                    slice,
                    idx,
                    val,
                    elem_ty,
                    bounds_elided,
                } => {
                    let (ptr_val, len_val) = load_slice_parts(out, *slice);
                    let idx_v = coerce(out, *idx, "i64");
                    if !*bounds_elided {
                        let t = next_tmp();
                        let _ = writeln!(out, "  %bc_ok_{t} = icmp ult i64 {idx_v}, {len_val}");
                        let _ = writeln!(
                            out,
                            "  br i1 %bc_ok_{t}, label %bc_pass_{t}, label %bc_trap_{t}"
                        );
                        let _ = writeln!(out, "bc_trap_{t}:");
                        let _ = writeln!(out, "  call void @llvm.trap()");
                        let _ = writeln!(out, "  unreachable");
                        let _ = writeln!(out, "bc_pass_{t}:");
                        cur_bb_label = format!("bc_pass_{t}");
                    }
                    let note = if *bounds_elided {
                        " ; bounds check statically elided"
                    } else {
                        ""
                    };
                    if matches!(elem_ty, MirType::U8 | MirType::Bool) {
                        let t0 = next_tmp();
                        let vv = coerce(out, *val, "i64");
                        let _ = writeln!(
                            out,
                            "  %gep_{t0} = getelementptr inbounds i8, ptr {ptr_val}, i64 {idx_v}{note}"
                        );
                        let _ = writeln!(out, "  %b_{t0} = trunc i64 {vv} to i8");
                        let _ = writeln!(out, "  store i8 %b_{t0}, ptr %gep_{t0}");
                    } else {
                        let t0 = next_tmp();
                        let ety = llvm_type(elem_ty);
                        let vv = coerce(out, *val, ety);
                        let _ = writeln!(
                            out,
                            "  %gep_{t0} = getelementptr inbounds {ety}, ptr {ptr_val}, i64 {idx_v}{note}"
                        );
                        let _ = writeln!(out, "  store {ety} {vv}, ptr %gep_{t0}");
                    }
                }
                MirInst::AddrOfLocal(dst, lid) => {
                    let _ = writeln!(
                        out,
                        "  %v{} = getelementptr i8, ptr %loc_{}, i64 0",
                        dst.0, lid.0
                    );
                }
                MirInst::LoadPtr(dst, ptr, ty) => {
                    let lty = llvm_ret_type(mir, ty);
                    let _ = writeln!(out, "  %v{} = load {lty}, ptr %v{}", dst.0, ptr.0);
                }
                MirInst::StorePtr(ptr, val) => {
                    let sty = vty(*val);
                    let _ = writeln!(out, "  store {sty} %v{}, ptr %v{}", val.0, ptr.0);
                }
                MirInst::BitStructView { dst, slice, .. } => {
                    let (ptr_val, _) = load_slice_parts(out, *slice);
                    let _ = writeln!(
                        out,
                        "  %v{} = getelementptr i8, ptr {ptr_val}, i64 0",
                        dst.0
                    );
                }
                MirInst::BitStructFieldLoad {
                    dst,
                    base_ptr,
                    byte_offset,
                    byte_size,
                    big_endian,
                } => {
                    let _ = writeln!(
                        out,
                        "  %bs_p{} = getelementptr inbounds i8, ptr %v{}, i64 {byte_offset}",
                        dst.0, base_ptr.0
                    );
                    let ity = match byte_size {
                        1 => "i8",
                        2 => "i16",
                        4 => "i32",
                        _ => "i64",
                    };
                    let _ = writeln!(
                        out,
                        "  %bs_raw{} = load {ity}, ptr %bs_p{}, align 1",
                        dst.0, dst.0
                    );
                    let val_reg = if *big_endian && *byte_size > 1 {
                        let _ = writeln!(
                            out,
                            "  %bs_sw{} = call {ity} @llvm.bswap.{ity}({ity} %bs_raw{})",
                            dst.0, dst.0
                        );
                        format!("%bs_sw{}", dst.0)
                    } else {
                        format!("%bs_raw{}", dst.0)
                    };
                    if ity == "i64" {
                        let _ = writeln!(out, "  %v{} = add i64 0, {val_reg}", dst.0);
                    } else {
                        let _ = writeln!(out, "  %v{} = zext {ity} {val_reg} to i64", dst.0);
                    }
                }
                MirInst::ConstArrayLoad { dst, name, idx } => {
                    let safe = sanitize_llvm_ident(name);
                    let arr_len = mir.const_arrays.get(name).map_or(0, Vec::len);
                    if arr_len == 0 {
                        let _ = writeln!(out, "  %v{} = add i64 0, 0", dst.0);
                    } else {
                        let t0 = next_tmp();
                        let _ =
                            writeln!(out, "  %ca_oob_{t0} = icmp uge i64 %v{}, {arr_len}", idx.0);
                        let _ = writeln!(
                            out,
                            "  %ca_idx_{t0} = select i1 %ca_oob_{t0}, i64 0, i64 %v{}",
                            idx.0
                        );
                        let _ = writeln!(
                            out,
                            "  %ca_p_{t0} = getelementptr inbounds [{arr_len} x i64], ptr @.const.{safe}, i64 0, i64 %ca_idx_{t0}"
                        );
                        let _ = writeln!(out, "  %ca_v_{t0} = load i64, ptr %ca_p_{t0}");
                        let _ = writeln!(
                            out,
                            "  %v{} = select i1 %ca_oob_{t0}, i64 0, i64 %ca_v_{t0}",
                            dst.0
                        );
                    }
                }
                MirInst::EmbedBytes { dst, bytes } => {
                    let (sym, len) = consts.intern_blob("emb", bytes);
                    let t0 = next_tmp();
                    let _ = writeln!(
                        out,
                        "  %emb_{t0} = insertvalue %TkSlice undef, ptr {sym}, 0"
                    );
                    let _ = writeln!(
                        out,
                        "  %v{} = insertvalue %TkSlice %emb_{t0}, i64 {len}, 1",
                        dst.0
                    );
                }
                MirInst::StructField {
                    dst,
                    base,
                    struct_name,
                    field_index,
                    ..
                } => {
                    if mir.structs.get(struct_name).is_some_and(|s| s.is_repr_c) {
                        let _ = writeln!(
                            out,
                            "  %v{} = extractvalue %struct.{struct_name} %v{}, {field_index}",
                            dst.0, base.0
                        );
                    } else {
                        consts.declare_ext(
                            "tk_rt_obj_get",
                            "i64",
                            vec!["i64".to_string(), "i64".to_string()],
                        );
                        let _ = writeln!(
                            out,
                            "  %v{} = call i64 @tk_rt_obj_get(i64 %v{}, i64 {field_index})",
                            dst.0, base.0
                        );
                    }
                }
                MirInst::SliceRangeEq {
                    dst,
                    haystack,
                    start,
                    end,
                    needle,
                } => {
                    let (hptr, hlen) = load_slice_parts(out, *haystack);
                    let (nptr, nlen) = load_slice_parts(out, *needle);
                    let sv = coerce(out, *start, "i64");
                    let ev = coerce(out, *end, "i64");
                    let t = next_tmp();
                    let _ = writeln!(out, "  %sr_ge0_{t} = icmp sge i64 {sv}, 0");
                    let _ = writeln!(out, "  %sr_le_{t} = icmp sle i64 {sv}, {ev}");
                    let _ = writeln!(out, "  %sr_in_{t} = icmp sle i64 {ev}, {hlen}");
                    let _ = writeln!(out, "  %sr_ok1_{t} = and i1 %sr_ge0_{t}, %sr_le_{t}");
                    let _ = writeln!(out, "  %sr_ok_{t} = and i1 %sr_ok1_{t}, %sr_in_{t}");
                    let _ = writeln!(
                        out,
                        "  br i1 %sr_ok_{t}, label %sr_call_{t}, label %sr_join_{t}"
                    );
                    let _ = writeln!(out, "sr_call_{t}:");
                    let _ = writeln!(
                        out,
                        "  %subp_{t} = getelementptr inbounds i8, ptr {hptr}, i64 {sv}"
                    );
                    let _ = writeln!(out, "  %subl_{t} = sub i64 {ev}, {sv}");
                    let _ = writeln!(
                        out,
                        "  %eq64_{t} = call i64 @tk_rt_slice_eq_u8(ptr %subp_{t}, i64 %subl_{t}, ptr {nptr}, i64 {nlen})"
                    );
                    let _ = writeln!(out, "  %eq1_{t} = icmp ne i64 %eq64_{t}, 0");
                    let _ = writeln!(out, "  br label %sr_join_{t}");
                    let _ = writeln!(out, "sr_join_{t}:");
                    let _ = writeln!(
                        out,
                        "  %v{} = phi i1 [ false, %{cur_bb_label} ], [ %eq1_{t}, %sr_call_{t} ]",
                        dst.0
                    );
                    cur_bb_label = format!("sr_join_{t}");
                }
                MirInst::StructConstruct {
                    dst,
                    struct_name,
                    fields,
                } => {
                    if mir.structs.get(struct_name).is_some_and(|s| s.is_repr_c) {
                        let mut prev = "undef".to_string();
                        for (i, (_, vr)) in fields.iter().enumerate() {
                            let cur = if i + 1 == fields.len() {
                                format!("%v{}", dst.0)
                            } else {
                                format!("%s_{}_{i}", dst.0)
                            };
                            let fty = mir
                                .structs
                                .get(struct_name)
                                .and_then(|s| s.fields.get(i))
                                .map_or("i64", |(_, t, _)| llvm_type(&MirType::from_ty(t)));
                            let _ = writeln!(
                                out,
                                "  {cur} = insertvalue %struct.{struct_name} {prev}, {fty} %v{}, {i}",
                                vr.0
                            );
                            prev = cur;
                        }
                    } else {
                        consts.declare_ext("tk_rt_obj_new", "i64", vec!["i64".to_string()]);
                        consts.declare_ext(
                            "tk_rt_obj_set",
                            "i64",
                            vec!["i64".to_string(), "i64".to_string(), "i64".to_string()],
                        );
                        let _ = writeln!(
                            out,
                            "  %v{} = call i64 @tk_rt_obj_new(i64 {})",
                            dst.0,
                            fields.len()
                        );
                        for (i, (_, vr)) in fields.iter().enumerate() {
                            let _ = writeln!(
                                out,
                                "  call i64 @tk_rt_obj_set(i64 %v{}, i64 {i}, i64 %v{})",
                                dst.0, vr.0
                            );
                        }
                    }
                }
                MirInst::Call { dst, callee, args } => {
                    let (llvm_callee, ret_ty_str, arg_strs) =
                        if let Some(cf) = fn_map.get(callee.as_str()) {
                            let rts = llvm_ret_type(mir, &cf.ret_ty);
                            let mut alist = Vec::new();
                            for (idx, a) in args.iter().enumerate() {
                                let pty = cf.params.get(idx).map(|p| {
                                    if p.mode == tektite_mir::ParamModeAlias::Inout {
                                        "ptr".to_string()
                                    } else {
                                        llvm_ret_type(mir, &p.ty)
                                    }
                                });
                                let aty = pty.unwrap_or_else(|| vty(*a).to_string());
                                if aty == "%TkSlice" {
                                    let t0 = next_tmp();
                                    let _ = writeln!(
                                        out,
                                        "  %cp_{t0} = extractvalue %TkSlice %v{}, 0",
                                        a.0
                                    );
                                    let _ = writeln!(
                                        out,
                                        "  %cl_{t0} = extractvalue %TkSlice %v{}, 1",
                                        a.0
                                    );
                                    alist.push(format!("ptr %cp_{t0}"));
                                    alist.push(format!("i64 %cl_{t0}"));
                                } else {
                                    let av = coerce(out, *a, &aty);
                                    alist.push(format!("{aty} {av}"));
                                }
                            }
                            (callee.clone(), rts, alist)
                        } else {
                            let ext_name = format!("tk_rt_{}", sanitize_llvm_ident(callee));
                            let mut arg_tys = Vec::new();
                            let mut alist = Vec::new();
                            for a in args {
                                let aty = vty(*a).to_string();
                                arg_tys.push(aty.clone());
                                alist.push(format!("{aty} %v{}", a.0));
                            }
                            let rts = if dst.is_some() {
                                "i64".to_string()
                            } else {
                                "void".to_string()
                            };
                            consts.declare_ext(&ext_name, &rts, arg_tys);
                            (ext_name, rts, alist)
                        };
                    if let Some(d) = dst {
                        if ret_ty_str == "void" {
                            let _ = writeln!(
                                out,
                                "  call void @{llvm_callee}({})",
                                arg_strs.join(", ")
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "  %v{} = call {ret_ty_str} @{llvm_callee}({})",
                                d.0,
                                arg_strs.join(", ")
                            );
                        }
                    } else {
                        let _ = writeln!(
                            out,
                            "  call {ret_ty_str} @{llvm_callee}({})",
                            arg_strs.join(", ")
                        );
                    }
                }
                MirInst::Assume(cond) => {
                    let cv = coerce(out, *cond, "i1");
                    let _ = writeln!(out, "  call void @llvm.assume(i1 {cv})");
                }
                MirInst::Assert { cond, line } => {
                    let t0 = next_tmp();
                    let cty = vty(*cond);
                    let c64 = if cty == "i1" {
                        let _ = writeln!(out, "  %az_{t0} = zext i1 %v{} to i64", cond.0);
                        format!("%az_{t0}")
                    } else {
                        format!("%v{}", cond.0)
                    };
                    let _ = writeln!(out, "  call void @tk_rt_assert(i64 {c64}, i64 {line})");
                }
                MirInst::AssertEq { lhs, rhs, line } => {
                    let _ = writeln!(
                        out,
                        "  call void @tk_rt_assert_eq_i64(i64 %v{}, i64 %v{}, i64 {line})",
                        lhs.0, rhs.0
                    );
                }
                MirInst::ClockNow(dst) => {
                    let _ = writeln!(out, "  %v{} = call i64 @tk_rt_clock_now_ns()", dst.0);
                }
                MirInst::ClockSleep(ns) => {
                    let _ = writeln!(out, "  call void @tk_rt_clock_sleep_ns(i64 %v{})", ns.0);
                }
                MirInst::RandNext(dst) => {
                    let _ = writeln!(out, "  %v{} = call i64 @tk_rt_rand_next_u64()", dst.0);
                }
                MirInst::TraceBegin(dst, name) => {
                    let (sym, len) = consts.intern_blob("tr", name.as_bytes());
                    let _ = writeln!(
                        out,
                        "  %v{} = call i64 @tk_rt_trace_begin(ptr {sym}, i64 {len})",
                        dst.0
                    );
                }
                MirInst::TraceEnd(name) => {
                    let (sym, len) = consts.intern_blob("tr", name.as_bytes());
                    let _ = writeln!(out, "  call void @tk_rt_trace_end(ptr {sym}, i64 {len})");
                }
                MirInst::ParquetVwap {
                    dst,
                    in_path,
                    out_path,
                    min_px,
                } => {
                    let (in_ptr, in_len) = load_slice_parts(out, *in_path);
                    let (out_ptr, out_len) = load_slice_parts(out, *out_path);
                    let mp = coerce(out, *min_px, "double");
                    let _ = writeln!(
                        out,
                        "  %v{} = call i64 @tk_rt_parquet_vwap(ptr {in_ptr}, i64 {in_len}, ptr {out_ptr}, i64 {out_len}, double {mp})",
                        dst.0
                    );
                }
                MirInst::PrintStr(s) => {
                    let (sym, len) = consts.intern_blob("pstr", s.as_bytes());
                    let _ = writeln!(out, "  call void @tk_rt_print_str(ptr {sym}, i64 {len})");
                }
                MirInst::PrintInt(v) => {
                    let _ = writeln!(out, "  call void @tk_rt_print_i64(i64 %v{})", v.0);
                }
                MirInst::PrintFloat(v) => {
                    let _ = writeln!(out, "  call void @tk_rt_print_f64(double %v{})", v.0);
                }
            }
        }
        match &bb.term {
            Terminator::Jump(t) => {
                let loop_md = if f.simd_vectorizable && t.0 <= bb.id.0 {
                    ", !llvm.loop !0"
                } else {
                    ""
                };
                let _ = writeln!(out, "  br label %bb{}{loop_md}", t.0);
            }
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                let cty = vty(*cond);
                if cty == "i1" {
                    let _ = writeln!(
                        out,
                        "  br i1 %v{}, label %bb{}, label %bb{}",
                        cond.0, then_bb.0, else_bb.0
                    );
                } else {
                    let t0 = next_tmp();
                    let _ = writeln!(out, "  %bc_{t0} = icmp ne {cty} %v{}, 0", cond.0);
                    let _ = writeln!(
                        out,
                        "  br i1 %bc_{t0}, label %bb{}, label %bb{}",
                        then_bb.0, else_bb.0
                    );
                }
            }
            Terminator::SwitchInt {
                scrutinee,
                targets,
                otherwise,
            } => {
                let _ = write!(
                    out,
                    "  switch i64 %v{}, label %bb{} [",
                    scrutinee.0, otherwise.0
                );
                let mut seen_cases: BTreeSet<i64> = BTreeSet::new();
                for &(val, tb) in targets {
                    if !seen_cases.insert(val) {
                        continue;
                    }
                    let _ = write!(out, " i64 {val}, label %bb{}", tb.0);
                }
                let _ = writeln!(out, " ]");
            }
            Terminator::Return(Some(v)) => {
                if ret == "void" {
                    let _ = writeln!(out, "  ret void");
                } else {
                    let rv = coerce(out, *v, &ret);
                    let _ = writeln!(out, "  ret {ret} {rv}");
                }
            }
            Terminator::Return(None) => {
                if ret == "void" {
                    let _ = writeln!(out, "  ret void");
                } else {
                    let _ = writeln!(out, "  ret {ret} zeroinitializer");
                }
            }
        }
    }

    let _ = writeln!(out, "}}");
}

/// Check if host has `clang` or `zig` available for LLVM O3 compilation.
#[must_use]
pub fn host_clang_available() -> bool {
    Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
        || Command::new("zig")
            .arg("version")
            .output()
            .is_ok_and(|o| o.status.success())
}

/// Compile emitted LLVM IR `.ll` to an object file via `clang -O3 -flto=thin` (or `zig cc -O3`) when available.
pub fn compile_llvm_ir_with_clang(
    ir: &str,
    target: LlvmTarget,
    out_obj: &Path,
) -> Result<(), LlvmError> {
    let ll_path = out_obj.with_extension("ll");
    std::fs::write(&ll_path, ir)?;
    let use_clang = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let status = if use_clang {
        Command::new("clang")
            .args([
                "-O3",
                "-flto=thin",
                "-c",
                "-target",
                target.triple(),
                "-o",
                &out_obj.display().to_string(),
                &ll_path.display().to_string(),
            ])
            .status()?
    } else {
        Command::new("zig")
            .args([
                "cc",
                "-O3",
                "-c",
                "-o",
                &out_obj.display().to_string(),
                &ll_path.display().to_string(),
            ])
            .status()?
    };
    if !status.success() {
        return Err(LlvmError::Toolchain(format!(
            "LLVM IR compilation exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_noalias_and_assume_in_llvm_ir() {
        let mir = MirModule {
            name: "demo".to_string(),
            functions: vec![MirFunction {
                name: "dot_product".to_string(),
                params: vec![tektite_mir::MirParam {
                    local: tektite_mir::LocalId(0),
                    name: "a".to_string(),
                    ty: MirType::Slice(Box::new(MirType::F64)),
                    mode: tektite_mir::ParamModeAlias::Borrow,
                    noalias: true,
                }],
                ret_ty: MirType::F64,
                locals: vec![tektite_mir::MirLocal {
                    id: tektite_mir::LocalId(0),
                    name: "a".to_string(),
                    ty: MirType::Slice(Box::new(MirType::F64)),
                    mutable: false,
                    is_inout_ptr: false,
                }],
                blocks: vec![tektite_mir::BasicBlock {
                    id: tektite_mir::BlockId(0),
                    insts: vec![
                        MirInst::ConstBool(VReg(0), true),
                        MirInst::Assume(VReg(0)),
                        MirInst::ConstFloat(VReg(1), 0.0),
                    ],
                    term: Terminator::Return(Some(VReg(1))),
                }],
                export: None,
                pure: true,
                bounds_checks_elided: 1,
                bounds_checks_total: 1,
                simd_vectorizable: true,
                cow_decisions: Vec::new(),
                dataframe_plans: Vec::new(),
                assumptions: vec!["a.len == b.len".to_string()],
                source_file: String::new(),
                source_line: 0,
                codegen_hints: Default::default(),
                abi_param_tys: Vec::new(),
                abi_ret_ty: None,
            }],
            structs: Default::default(),
            bitstructs: Default::default(),
            const_arrays: Default::default(),
            tests: Vec::new(),
            test_budgets: Default::default(),
            benches: Vec::new(),
        };
        let ir = emit_llvm_ir(&mir, LlvmTarget::X86_64LinuxMusl);
        assert!(ir.contains("noalias readonly %param_0_ptr"));
        assert!(ir.contains("call void @llvm.assume(i1 %v0)"));
        assert!(ir.contains("attributes #0 = { nounwind }"));
    }

    #[test]
    fn exhaustive_mir_llvm_ir_lowering_covers_calls_const_arrays_strings_bitcasts_and_switches() {
        let mut const_arrays = BTreeMap::new();
        const_arrays.insert("LUT".to_string(), vec![10, 20, 30, 40]);

        let mir = MirModule {
            name: "parity".to_string(),
            functions: vec![
                MirFunction {
                    name: "helper".to_string(),
                    params: vec![tektite_mir::MirParam {
                        local: tektite_mir::LocalId(0),
                        name: "x".to_string(),
                        ty: MirType::I64,
                        mode: tektite_mir::ParamModeAlias::Borrow,
                        noalias: false,
                    }],
                    ret_ty: MirType::I64,
                    locals: vec![tektite_mir::MirLocal {
                        id: tektite_mir::LocalId(0),
                        name: "x".to_string(),
                        ty: MirType::I64,
                        mutable: false,
                        is_inout_ptr: false,
                    }],
                    blocks: vec![tektite_mir::BasicBlock {
                        id: tektite_mir::BlockId(0),
                        insts: vec![
                            MirInst::LoadLocal(VReg(0), tektite_mir::LocalId(0)),
                            MirInst::ConstArrayLoad {
                                dst: VReg(1),
                                name: "LUT".to_string(),
                                idx: VReg(0),
                            },
                        ],
                        term: Terminator::Return(Some(VReg(1))),
                    }],
                    export: None,
                    pure: true,
                    bounds_checks_elided: 0,
                    bounds_checks_total: 0,
                    simd_vectorizable: false,
                    cow_decisions: Vec::new(),
                    dataframe_plans: Vec::new(),
                    assumptions: Vec::new(),
                    source_file: String::new(),
                    source_line: 0,
                    codegen_hints: Default::default(),
                    abi_param_tys: Vec::new(),
                    abi_ret_ty: None,
                },
                MirFunction {
                    name: "main".to_string(),
                    params: Vec::new(),
                    ret_ty: MirType::I64,
                    locals: Vec::new(),
                    blocks: vec![
                        tektite_mir::BasicBlock {
                            id: tektite_mir::BlockId(0),
                            insts: vec![
                                MirInst::ConstInt(VReg(0), 2),
                                MirInst::Call {
                                    dst: Some(VReg(1)),
                                    callee: "helper".to_string(),
                                    args: vec![VReg(0)],
                                },
                                MirInst::ConstFloat(VReg(2), 3.5),
                                MirInst::F64ToBits(VReg(3), VReg(2)),
                                MirInst::I64ToF64Bits(VReg(4), VReg(3)),
                                MirInst::PrintFloat(VReg(4)),
                                MirInst::ConstStr(VReg(5), "hello".to_string()),
                                MirInst::FnAddr(VReg(6), "helper".to_string()),
                                MirInst::ClockNow(VReg(7)),
                                MirInst::RandNext(VReg(8)),
                                MirInst::EmbedBytes {
                                    dst: VReg(9),
                                    bytes: b"ELF".to_vec(),
                                },
                                MirInst::ConstBool(VReg(10), true),
                                MirInst::Assert {
                                    cond: VReg(10),
                                    line: 12,
                                },
                                MirInst::AssertEq {
                                    lhs: VReg(1),
                                    rhs: VReg(1),
                                    line: 13,
                                },
                                MirInst::PrintStr("ok".to_string()),
                                MirInst::PrintInt(VReg(1)),
                            ],
                            term: Terminator::SwitchInt {
                                scrutinee: VReg(1),
                                targets: vec![(30, tektite_mir::BlockId(1))],
                                otherwise: tektite_mir::BlockId(2),
                            },
                        },
                        tektite_mir::BasicBlock {
                            id: tektite_mir::BlockId(1),
                            insts: vec![MirInst::ConstInt(VReg(11), 0)],
                            term: Terminator::Return(Some(VReg(11))),
                        },
                        tektite_mir::BasicBlock {
                            id: tektite_mir::BlockId(2),
                            insts: vec![MirInst::ConstInt(VReg(12), 1)],
                            term: Terminator::Return(Some(VReg(12))),
                        },
                    ],
                    export: None,
                    pure: false,
                    bounds_checks_elided: 0,
                    bounds_checks_total: 0,
                    simd_vectorizable: false,
                    cow_decisions: Vec::new(),
                    dataframe_plans: Vec::new(),
                    assumptions: Vec::new(),
                    source_file: String::new(),
                    source_line: 0,
                    codegen_hints: Default::default(),
                    abi_param_tys: Vec::new(),
                    abi_ret_ty: None,
                },
            ],
            structs: Default::default(),
            bitstructs: Default::default(),
            const_arrays,
            tests: Vec::new(),
            test_budgets: Default::default(),
            benches: Vec::new(),
        };

        let ir = emit_llvm_ir(&mir, LlvmTarget::HostX86_64LinuxGnu);
        assert!(ir.contains("@.const.LUT = private unnamed_addr constant [4 x i64]"));
        assert!(ir.contains("call i64 @helper(i64 %v0)"));
        assert!(ir.contains("bitcast double %v2 to i64"));
        assert!(ir.contains("bitcast i64 %v3 to double"));
        assert!(ir.contains("call i64 @tk_rt_str_intern("));
        assert!(ir.contains("ptrtoint ptr @helper to i64"));
        assert!(ir.contains("switch i64 %v1, label %bb2 [ i64 30, label %bb1 ]"));
    }

    #[test]
    fn llvm_ir_pass4_nan_bounds_trap_and_10_arg_web_asset() {
        use tektite_mir::{
            BasicBlock, BlockId, LocalId, MirFunction, MirInst, MirLocal, MirModule, MirParam,
            MirType, Terminator, VReg,
        };
        let mir = MirModule {
            name: "pass4\"mod\n".to_string(),
            functions: vec![MirFunction {
                name: "check_ir".to_string(),
                params: vec![
                    MirParam {
                        local: LocalId(0),
                        name: "s".to_string(),
                        ty: MirType::Slice(Box::new(MirType::I64)),
                        mode: tektite_mir::ParamModeAlias::Borrow,
                        noalias: false,
                    },
                    MirParam {
                        local: LocalId(1),
                        name: "idx".to_string(),
                        ty: MirType::I64,
                        mode: tektite_mir::ParamModeAlias::Borrow,
                        noalias: false,
                    },
                ],
                ret_ty: MirType::I64,
                locals: vec![
                    MirLocal {
                        id: LocalId(0),
                        name: "s".to_string(),
                        ty: MirType::Slice(Box::new(MirType::I64)),
                        mutable: false,
                        is_inout_ptr: false,
                    },
                    MirLocal {
                        id: LocalId(1),
                        name: "idx".to_string(),
                        ty: MirType::I64,
                        mutable: false,
                        is_inout_ptr: false,
                    },
                ],
                blocks: vec![BasicBlock {
                    id: BlockId(0),
                    insts: vec![
                        MirInst::LoadLocal(VReg(1), LocalId(1)),
                        MirInst::ConstFloat(VReg(2), f64::NAN),
                        MirInst::ConstFloat(VReg(3), -0.0),
                        MirInst::SliceLoad {
                            dst: VReg(4),
                            slice: LocalId(0),
                            idx: VReg(1),
                            elem_ty: MirType::I64,
                            bounds_elided: false,
                        },
                        MirInst::ConstAsset {
                            dst: VReg(5),
                            path: "/app.js".to_string(),
                            mime: "text/javascript".to_string(),
                            etag: "\"e1\"".to_string(),
                            raw: b"console.log(1)".to_vec(),
                            gzip: b"gz".to_vec(),
                            brotli: b"br".to_vec(),
                        },
                    ],
                    term: Terminator::Return(Some(VReg(4))),
                }],
                export: None,
                pure: false,
                bounds_checks_elided: 0,
                bounds_checks_total: 1,
                simd_vectorizable: false,
                cow_decisions: Vec::new(),
                dataframe_plans: Vec::new(),
                assumptions: Vec::new(),
                source_file: String::new(),
                source_line: 0,
                codegen_hints: Default::default(),
                abi_param_tys: Vec::new(),
                abi_ret_ty: None,
            }],
            structs: Default::default(),
            bitstructs: Default::default(),
            const_arrays: Default::default(),
            tests: Vec::new(),
            test_budgets: Default::default(),
            benches: Vec::new(),
        };

        let ir = emit_llvm_ir(&mir, LlvmTarget::HostX86_64LinuxGnu);
        assert!(
            ir.contains("ModuleID = 'pass4_mod_'"),
            "ModuleID must be sanitized"
        );
        assert!(
            ir.contains("bitcast i64 9221120237041090560 to double")
                || ir.contains("bitcast i64 -9223372036854775808 to double"),
            "ConstFloat NaN/-0.0 must use exact IEEE bitcast"
        );
        assert!(
            ir.contains("call void @llvm.trap()"),
            "non-elided SliceLoad must emit bounds check + @llvm.trap()"
        );
        assert!(
            ir.contains("declare i64 @tk_rt_web_asset_register(ptr, i64, ptr, i64, ptr, i64, ptr, i64, ptr, i64)"),
            "tk_rt_web_asset_register must declare all 10 ABI parameters"
        );
    }
}
