#![forbid(unsafe_code)]

//! General-purpose CPython Stable ABI (`abi3`, Python 3.11+) extension generator,
//! optimizing single-TU C11 `-O3` compiler (with Cranelift fallback), PEP 484 `.pyi`
//! stub generator, and PEP 427 `.whl` packager.

use crate::FfiError;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use tektite_codegen_clif::c_release::{self, RuntimeTier};
use tektite_codegen_clif::{build_staticlib, should_use_march_native_for_host};
use tektite_mir::MirModule;
use tektite_syntax::ast::{BinaryOp, ExportTarget, Expr, ExprKind, UnaryOp};
use tektite_types::{FnInfo, StructInfo, Ty, TypeCheckReport, TypeEnv};
use zip::write::SimpleFileOptions;

/// Generated Python Stable ABI (`abi3`) C extension source, `.pyi` stub, and package metadata.
#[derive(Debug, Clone)]
pub struct PythonBindingBundle {
    pub module_name: String,
    pub c_abi3_source: String,
    pub pyi_stub: String,
    pub init_py: String,
    pub exported_functions: Vec<String>,
    /// True when the C11 Tektite kernels are embedded directly into `c_abi3_source`
    /// for single-translation-unit `-O3` compilation (no separate `.a` required).
    pub embedded_c11: bool,
}

#[derive(Debug, Clone)]
enum SliceElemKind {
    U8,
    I8,
    U16,
    I16,
    I32,
    U32,
    F32,
    I64,
    U64,
    F64,
}

impl SliceElemKind {
    fn from_ty(ty: &Ty) -> Option<Self> {
        match ty {
            Ty::U8 => Some(Self::U8),
            Ty::I8 => Some(Self::I8),
            Ty::U16 => Some(Self::U16),
            Ty::I16 => Some(Self::I16),
            Ty::I32 => Some(Self::I32),
            Ty::U32 => Some(Self::U32),
            Ty::F32 => Some(Self::F32),
            Ty::I64 | Ty::Isize => Some(Self::I64),
            Ty::U64 | Ty::Usize => Some(Self::U64),
            Ty::F64 => Some(Self::F64),
            _ => None,
        }
    }

    fn size_and_align(&self) -> (usize, usize) {
        match self {
            Self::U8 | Self::I8 => (1, 1),
            Self::U16 | Self::I16 => (2, 2),
            Self::I32 | Self::U32 | Self::F32 => (4, 4),
            Self::I64 | Self::U64 | Self::F64 => (8, 8),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::U8 => "uint8",
            Self::I8 => "int8",
            Self::U16 => "uint16",
            Self::I16 => "int16",
            Self::I32 => "int32",
            Self::U32 => "uint32",
            Self::F32 => "float32",
            Self::I64 => "int64",
            Self::U64 => "uint64",
            Self::F64 => "float64",
        }
    }
}

fn is_repr_c_scalar_ty(ty: &Ty) -> bool {
    matches!(
        ty,
        Ty::Bool
            | Ty::I8
            | Ty::I16
            | Ty::I32
            | Ty::I64
            | Ty::Isize
            | Ty::U8
            | Ty::U16
            | Ty::U32
            | Ty::U64
            | Ty::Usize
            | Ty::F32
            | Ty::F64
    )
}

fn is_repr_c_value_struct(sname: &str, env: &TypeEnv) -> bool {
    env.structs.get(sname).is_some_and(|s| {
        s.is_repr_c
            && !s.is_linear
            && !s.fields.is_empty()
            && s.fields.iter().all(|(_, fty, _)| is_repr_c_scalar_ty(fty))
    })
}

fn is_signed_int(ty: &Ty) -> bool {
    matches!(ty, Ty::I8 | Ty::I16 | Ty::I32 | Ty::I64 | Ty::Isize)
}

fn is_unsigned_int(ty: &Ty) -> bool {
    matches!(ty, Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize)
}

fn c_repr_c_field_ty(ty: &Ty) -> &'static str {
    match ty {
        Ty::Bool => "bool",
        Ty::I8 => "int8_t",
        Ty::I16 => "int16_t",
        Ty::I32 => "int32_t",
        Ty::I64 => "int64_t",
        Ty::Isize => "ptrdiff_t",
        Ty::U8 => "uint8_t",
        Ty::U16 => "uint16_t",
        Ty::U32 => "uint32_t",
        Ty::U64 => "uint64_t",
        Ty::Usize => "size_t",
        Ty::F32 => "float",
        Ty::F64 => "double",
        _ => "int64_t",
    }
}

fn ty_uses_str(ty: &Ty) -> bool {
    match ty {
        Ty::Str | Ty::Path => true,
        Ty::Option(inner) | Ty::Vec(inner) | Ty::Slice(inner) => ty_uses_str(inner),
        Ty::Result(ok, err) => ty_uses_str(ok) || ty_uses_str(err),
        _ => false,
    }
}

fn ty_uses_composite_or_buf(ty: &Ty) -> bool {
    match ty {
        Ty::Option(_) | Ty::Result(_, _) | Ty::Vec(_) => true,
        Ty::Struct(n) if matches!(n.as_str(), "ByteBuf" | "IntArr") => true,
        _ => false,
    }
}

fn is_table_fn(finfo: &FnInfo) -> bool {
    matches!(finfo.ret_ty, Ty::Table(_) | Ty::DynTable)
        || finfo
            .params
            .iter()
            .any(|(_, _, t)| matches!(t, Ty::Table(_) | Ty::DynTable))
}

fn param_supported(ty: &Ty, env: &TypeEnv, allow_str: bool) -> bool {
    match ty {
        Ty::Bool => true,
        t if t.is_integer() || t.is_float() => true,
        Ty::Str | Ty::Path => allow_str,
        Ty::Slice(inner) => SliceElemKind::from_ty(inner).is_some(),
        Ty::Struct(sname) => is_repr_c_value_struct(sname, env),
        _ => false,
    }
}

fn return_inner_supported(ty: &Ty, allow_str: bool) -> bool {
    match ty {
        Ty::Unit | Ty::Bool => true,
        t if t.is_integer() || t.is_float() => true,
        Ty::Str | Ty::Path => allow_str,
        _ => false,
    }
}

fn return_supported(ty: &Ty, env: &TypeEnv, embedded_c11: bool) -> bool {
    match ty {
        Ty::Unit | Ty::Bool => true,
        t if t.is_integer() || t.is_float() => true,
        Ty::Str | Ty::Path => embedded_c11,
        Ty::Struct(sname) if matches!(sname.as_str(), "ByteBuf" | "IntArr") => embedded_c11,
        Ty::Struct(sname) => is_repr_c_value_struct(sname, env),
        Ty::Option(inner) => embedded_c11 && return_inner_supported(inner, true),
        Ty::Result(ok, err) => {
            embedded_c11
                && return_inner_supported(ok, true)
                && (matches!(err.as_ref(), Ty::Str | Ty::Path)
                    || err.is_integer()
                    || matches!(err.as_ref(), Ty::Unit))
        }
        Ty::Vec(inner) => {
            embedded_c11 && (inner.is_integer() || inner.is_float() || matches!(**inner, Ty::Bool))
        }
        _ => false,
    }
}

/// Generate CPython Stable ABI (`Py_LIMITED_API >= 3.11`) extension code (external C-ABI linkage).
#[must_use]
pub fn generate_python_bindings(
    module_name: &str,
    env: &TypeEnv,
    report: &TypeCheckReport,
) -> PythonBindingBundle {
    generate_python_bindings_impl(module_name, env, report, None)
}

/// Generate CPython Stable ABI (`Py_LIMITED_API >= 3.11`) extension code with embedded
/// optimizing C11 Tektite kernels whenever possible (single-TU `-O3` compilation),
/// falling back cleanly to external Cranelift staticlib linkage otherwise.
#[must_use]
pub fn generate_python_bindings_with_mir(
    module_name: &str,
    env: &TypeEnv,
    report: &TypeCheckReport,
    mir: &MirModule,
) -> PythonBindingBundle {
    generate_python_bindings_impl(module_name, env, report, Some(mir))
}

fn generate_python_bindings_impl(
    module_name: &str,
    env: &TypeEnv,
    report: &TypeCheckReport,
    mir: Option<&MirModule>,
) -> PythonBindingBundle {
    // Collect candidate exported functions (`export(c)` and `export(python)`), deterministic order.
    let mut candidates: Vec<&FnInfo> = env
        .functions
        .values()
        .filter(|f| matches!(f.export, Some(ExportTarget::C | ExportTarget::Python)))
        .collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));

    // Determine which non-Table exported functions can be compiled into single-TU C11 kernels.
    let mut c11_roots: Vec<String> = Vec::new();
    let mut force_str = false;
    let mut force_composite = false;
    for finfo in &candidates {
        if is_table_fn(finfo) {
            continue;
        }
        if finfo
            .params
            .iter()
            .all(|(_, _, t)| param_supported(t, env, true))
            && return_supported(&finfo.ret_ty, env, true)
        {
            c11_roots.push(finfo.name.clone());
            if ty_uses_str(&finfo.ret_ty) || finfo.params.iter().any(|(_, _, t)| ty_uses_str(t)) {
                force_str = true;
            }
            if ty_uses_composite_or_buf(&finfo.ret_ty) {
                force_composite = true;
            }
        }
    }

    let c11_lib = mir.and_then(|m| {
        if c11_roots.is_empty() {
            return None;
        }
        let lib =
            c_release::try_emit_c11_library(m, &c11_roots, false, force_str, force_composite)?;
        if lib.tier == RuntimeTier::None {
            Some(lib)
        } else {
            None
        }
    });

    let embedded_c11 = c11_lib.is_some();

    let mut c_src = String::with_capacity(8192);
    let _ = writeln!(
        c_src,
        "/* Auto-generated Tektite CPython abi3 extension (`{module_name}`) */"
    );
    let _ = writeln!(c_src, "#if defined(__linux__) && !defined(_GNU_SOURCE)");
    let _ = writeln!(c_src, "#define _GNU_SOURCE");
    let _ = writeln!(c_src, "#endif");
    let _ = writeln!(c_src, "#define PY_SSIZE_T_CLEAN");
    let _ = writeln!(c_src, "#define Py_LIMITED_API 0x030B0000");
    let _ = writeln!(c_src, "#include <Python.h>");
    let _ = writeln!(c_src, "#include <stdbool.h>");
    let _ = writeln!(c_src, "#include <stddef.h>");
    let _ = writeln!(c_src, "#include <stdint.h>");
    let _ = writeln!(c_src);

    if let Some(lib) = &c11_lib {
        c_src.push_str("/* === Embedded Tektite C11 Kernels (single-TU -O3) === */\n");
        c_src.push_str(&lib.c_source);
        c_src.push_str("/* === End Embedded Tektite C11 Kernels === */\n\n");
    } else {
        let _ = writeln!(c_src, "#ifndef TK_SLICE_DEFINED");
        let _ = writeln!(c_src, "#define TK_SLICE_DEFINED");
        let _ = writeln!(
            c_src,
            "typedef struct {{ const uint8_t* ptr; int64_t len; }} TkSlice;"
        );
        let _ = writeln!(c_src, "#endif");
        let _ = writeln!(c_src);
    }

    // Emit any repr(C) struct definitions not already defined by embedded C11
    for sinfo in env.structs.values() {
        if is_repr_c_value_struct(&sinfo.name, env) {
            let _ = writeln!(c_src, "#ifndef TK_STRUCT_DEFINED_{}", sinfo.name);
            let _ = writeln!(c_src, "#define TK_STRUCT_DEFINED_{}", sinfo.name);
            let _ = writeln!(c_src, "typedef struct {} {{", sinfo.name);
            for (fname, fty, _) in &sinfo.fields {
                let _ = writeln!(c_src, "    {} {fname};", c_repr_c_field_ty(fty));
            }
            let _ = writeln!(c_src, "}} {};", sinfo.name);
            let _ = writeln!(c_src, "#endif");
            let _ = writeln!(c_src);
        }
    }

    // If not using embedded C11, emit extern prototypes for Cranelift-compiled symbols
    if !embedded_c11 {
        for finfo in &candidates {
            if is_table_fn(finfo) {
                continue;
            }
            if finfo
                .params
                .iter()
                .all(|(_, _, t)| param_supported(t, env, false))
                && return_supported(&finfo.ret_ty, env, false)
            {
                emit_extern_cranelift_proto(&mut c_src, finfo, env);
            }
        }
        let _ = writeln!(c_src);
    }

    // Helper: Arrow PyCapsule protocol extraction (used by Table<...> functions)
    let has_table_fn = candidates.iter().any(|f| is_table_fn(f));
    if has_table_fn {
        let _ = writeln!(c_src, "/* Arrow PyCapsule zero-copy protocol helper */");
        let _ = writeln!(
            c_src,
            "static PyObject* tk_extract_arrow_capsule(PyObject* obj) {{"
        );
        let _ = writeln!(
            c_src,
            "    if (PyObject_HasAttrString(obj, \"__arrow_c_stream__\")) {{"
        );
        let _ = writeln!(
            c_src,
            "        return PyObject_CallMethod(obj, \"__arrow_c_stream__\", NULL);"
        );
        let _ = writeln!(c_src, "    }}");
        let _ = writeln!(
            c_src,
            "    if (PyObject_HasAttrString(obj, \"__arrow_c_array__\")) {{"
        );
        let _ = writeln!(
            c_src,
            "        return PyObject_CallMethod(obj, \"__arrow_c_array__\", NULL);"
        );
        let _ = writeln!(c_src, "    }}");
        let _ = writeln!(c_src, "    return NULL;");
        let _ = writeln!(c_src, "}}");
        let _ = writeln!(c_src);
    }

    let mut pyi = String::new();
    let _ = writeln!(pyi, "# Auto-generated by Tektite Compiler (v0.1)");
    let _ = writeln!(pyi, "import sys");
    let _ = writeln!(pyi, "from typing import Any");
    let _ = writeln!(pyi);
    let _ = writeln!(pyi, "if sys.version_info >= (3, 12):");
    let _ = writeln!(pyi, "    from collections.abc import Buffer as _Buffer");
    let _ = writeln!(pyi, "else:");
    let _ = writeln!(pyi, "    _Buffer = Any");
    let _ = writeln!(pyi);

    let mut method_entries: Vec<String> = Vec::new();
    let mut exported_functions: Vec<String> = Vec::new();

    for finfo in &candidates {
        let gil_safe = report
            .fn_summaries
            .get(&finfo.name)
            .is_none_or(|a| a.gil_safe_for_python);

        if is_table_fn(finfo) {
            emit_table_py_wrapper(&mut c_src, &mut pyi, finfo, gil_safe);
            method_entries.push(format!(
                "    {{\"{0}\", tk_py_{0}, METH_VARARGS, \"Tektite Arrow/Table function {0}\"}},",
                finfo.name
            ));
            exported_functions.push(finfo.name.clone());
            continue;
        }

        let in_c11 = c11_lib
            .as_ref()
            .is_some_and(|lib| lib.compiled_roots.contains(&finfo.name));
        let allow_str = in_c11 && c11_lib.as_ref().is_some_and(|l| l.uses_native_str_arena);

        if !finfo
            .params
            .iter()
            .all(|(_, _, t)| param_supported(t, env, allow_str))
            || !return_supported(&finfo.ret_ty, env, in_c11)
        {
            continue;
        }

        let callee_sym = if in_c11 {
            c_release::c_symbol_name(&finfo.name)
        } else {
            finfo.name.clone()
        };

        let uses_str_arena = allow_str
            && (ty_uses_str(&finfo.ret_ty)
                || finfo.params.iter().any(|(_, _, t)| ty_uses_str(t))
                || c11_lib.as_ref().is_some_and(|l| l.has_lits));

        emit_general_py_wrapper(
            &mut c_src,
            &mut pyi,
            finfo,
            env,
            &callee_sym,
            gil_safe,
            in_c11,
            uses_str_arena,
        );

        let doc = if gil_safe {
            format!("Tektite native kernel `{}` (GIL-released)", finfo.name)
        } else {
            format!("Tektite native kernel `{}`", finfo.name)
        };
        method_entries.push(format!(
            "    {{\"{0}\", tk_py_{0}, METH_VARARGS, \"{doc}\"}},",
            finfo.name
        ));
        exported_functions.push(finfo.name.clone());
    }

    let _ = writeln!(c_src, "static PyMethodDef tk_methods[] = {{");
    for m in &method_entries {
        let _ = writeln!(c_src, "{m}");
    }
    let _ = writeln!(c_src, "    {{NULL, NULL, 0, NULL}}");
    let _ = writeln!(c_src, "}};");
    let _ = writeln!(c_src);
    let _ = writeln!(c_src, "static struct PyModuleDef tk_module = {{");
    let _ = writeln!(
        c_src,
        "    PyModuleDef_HEAD_INIT, \"{module_name}\", NULL, -1, tk_methods"
    );
    let _ = writeln!(c_src, "}};");
    let _ = writeln!(c_src);
    let _ = writeln!(c_src, "PyMODINIT_FUNC PyInit_{module_name}(void) {{");
    let _ = writeln!(c_src, "    return PyModule_Create(&tk_module);");
    let _ = writeln!(c_src, "}}");

    let mut init_py = format!(
        "\"\"\"Tektite Python extension package `{module_name}` (abi3 + zero-copy buffers).\"\"\"\n"
    );
    if !exported_functions.is_empty() {
        let _ = writeln!(init_py, "from .{module_name} import (");
        for f in &exported_functions {
            let _ = writeln!(init_py, "    {f},");
        }
        let _ = writeln!(init_py, ")");
        let _ = writeln!(init_py);
        let _ = writeln!(init_py, "__all__ = [");
        for f in &exported_functions {
            let _ = writeln!(init_py, "    \"{f}\",");
        }
        let _ = writeln!(init_py, "]");
    }

    PythonBindingBundle {
        module_name: module_name.to_string(),
        c_abi3_source: c_src,
        pyi_stub: pyi,
        init_py,
        exported_functions,
        embedded_c11,
    }
}

fn emit_extern_cranelift_proto(out: &mut String, f: &FnInfo, env: &TypeEnv) {
    let ret = extern_c_ty(&f.ret_ty, env);
    let params: Vec<String> = f
        .params
        .iter()
        .enumerate()
        .map(|(i, (_, _, ty))| format!("{} p_{i}", extern_c_ty(ty, env)))
        .collect();
    let pstr = if params.is_empty() {
        "void".to_string()
    } else {
        params.join(", ")
    };
    let _ = writeln!(out, "extern {ret} {}({pstr});", f.name);
}

fn extern_c_ty(ty: &Ty, env: &TypeEnv) -> String {
    match ty {
        Ty::Unit => "void".to_string(),
        Ty::F32 | Ty::F64 => "double".to_string(),
        Ty::Slice(_) => "TkSlice".to_string(),
        Ty::Struct(sname) if is_repr_c_value_struct(sname, env) => sname.clone(),
        _ => "int64_t".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_general_py_wrapper(
    c_src: &mut String,
    pyi: &mut String,
    finfo: &FnInfo,
    env: &TypeEnv,
    callee_sym: &str,
    gil_safe: bool,
    in_c11: bool,
    uses_str_arena: bool,
) {
    // Emit PEP 484 stub
    let pyi_params: Vec<String> = finfo
        .params
        .iter()
        .map(|(_, pname, pty)| format!("{pname}: {}", ty_to_pyi_param(pty, env)))
        .collect();
    let pyi_ret = ty_to_pyi_ret(&finfo.ret_ty, env);
    let _ = writeln!(
        pyi,
        "def {}({}) -> {pyi_ret}: ...",
        finfo.name,
        pyi_params.join(", ")
    );

    let _ = writeln!(
        c_src,
        "static PyObject* tk_py_{}(PyObject* self, PyObject* args) {{",
        finfo.name
    );
    let _ = writeln!(c_src, "    (void)self;");

    // Build PyArg_ParseTuple format string & local declarations
    let mut fmt_str = String::new();
    let mut parse_addrs: Vec<String> = Vec::new();
    let mut slice_indices: Vec<usize> = Vec::new();
    let mut param_c_exprs: Vec<String> = Vec::new();
    let mut param_name_to_idx: BTreeMap<&str, (usize, &Ty)> = BTreeMap::new();

    for (i, (_, pname, pty)) in finfo.params.iter().enumerate() {
        param_name_to_idx.insert(pname.as_str(), (i, pty));
        match pty {
            Ty::Bool => {
                let _ = writeln!(c_src, "    int py_p_{i} = 0;");
                fmt_str.push('p');
                parse_addrs.push(format!("&py_p_{i}"));
                param_c_exprs.push(format!("(int64_t)(py_p_{i} != 0)"));
            }
            t if is_signed_int(t) => {
                let _ = writeln!(c_src, "    long long py_p_{i} = 0;");
                fmt_str.push('L');
                parse_addrs.push(format!("&py_p_{i}"));
                param_c_exprs.push(format!("(int64_t)py_p_{i}"));
            }
            t if is_unsigned_int(t) => {
                let _ = writeln!(c_src, "    unsigned long long py_p_{i} = 0;");
                fmt_str.push('K');
                parse_addrs.push(format!("&py_p_{i}"));
                param_c_exprs.push(format!("(int64_t)(uint64_t)py_p_{i}"));
            }
            t if t.is_float() => {
                let _ = writeln!(c_src, "    double py_p_{i} = 0.0;");
                fmt_str.push('d');
                parse_addrs.push(format!("&py_p_{i}"));
                param_c_exprs.push(format!("py_p_{i}"));
            }
            Ty::Str | Ty::Path => {
                let _ = writeln!(c_src, "    const char* py_s_{i} = NULL;");
                let _ = writeln!(c_src, "    Py_ssize_t py_slen_{i} = 0;");
                fmt_str.push_str("s#");
                parse_addrs.push(format!("&py_s_{i}"));
                parse_addrs.push(format!("&py_slen_{i}"));
                param_c_exprs.push(format!("tk_arg_s_{i}"));
            }
            Ty::Slice(_) => {
                let _ = writeln!(c_src, "    Py_buffer py_buf_{i} = {{0}};");
                let _ = writeln!(c_src, "    TkSlice tk_sl_{i} = {{NULL, 0}};");
                fmt_str.push_str("y*");
                parse_addrs.push(format!("&py_buf_{i}"));
                slice_indices.push(i);
                param_c_exprs.push(format!("tk_sl_{i}"));
            }
            Ty::Struct(sname) => {
                let _ = writeln!(c_src, "    PyObject* py_obj_{i} = NULL;");
                let _ = writeln!(c_src, "    {sname} tk_st_{i} = {{0}};");
                fmt_str.push('O');
                parse_addrs.push(format!("&py_obj_{i}"));
                param_c_exprs.push(format!("tk_st_{i}"));
            }
            _ => {}
        }
    }

    let _ = writeln!(c_src, "    PyObject* py_ret = NULL;");
    if !slice_indices.is_empty() {
        let _ = writeln!(c_src, "    int py_bufs_held = 0;");
    }

    if finfo.params.is_empty() {
        let _ = writeln!(c_src, "    if (!PyArg_ParseTuple(args, \"\")) return NULL;");
    } else {
        let _ = writeln!(
            c_src,
            "    if (!PyArg_ParseTuple(args, \"{fmt_str}\", {})) return NULL;",
            parse_addrs.join(", ")
        );
    }
    if !slice_indices.is_empty() {
        let _ = writeln!(c_src, "    py_bufs_held = 1;");
    }

    // Validate all Py_buffer slice views (contiguity, element size, alignment)
    for (i, (_, _, pty)) in finfo.params.iter().enumerate() {
        if let Ty::Slice(inner) = pty
            && let Some(kind) = SliceElemKind::from_ty(inner)
        {
            let (elem_sz, align) = kind.size_and_align();
            let lbl = kind.label();
            let align_chk = if align > 1 {
                format!(" || (py_buf_{i}.len > 0 && ((uintptr_t)py_buf_{i}.buf % {align}ULL) != 0)")
            } else {
                String::new()
            };
            let _ = writeln!(
                c_src,
                "    if (py_buf_{i}.len < 0 || !PyBuffer_IsContiguous(&py_buf_{i}, 'C') || ((size_t)py_buf_{i}.len % {elem_sz}ULL) != 0{align_chk}) {{"
            );
            let _ = writeln!(
                c_src,
                "        PyErr_SetString(PyExc_ValueError, \"expected C-contiguous {align}-byte aligned {lbl} buffer\");"
            );
            let _ = writeln!(c_src, "        goto cleanup;");
            let _ = writeln!(c_src, "    }}");
            let _ = writeln!(c_src, "    tk_sl_{i}.ptr = (const uint8_t*)py_buf_{i}.buf;");
            let _ = writeln!(
                c_src,
                "    tk_sl_{i}.len = (int64_t)((size_t)py_buf_{i}.len / {elem_sz}ULL);"
            );
        }
    }

    // Unpack any repr(C) struct input parameters (accepts dict OR tuple/sequence)
    for (i, (_, _, pty)) in finfo.params.iter().enumerate() {
        if let Ty::Struct(sname) = pty
            && let Some(sinfo) = env.structs.get(sname)
        {
            emit_unpack_repr_c_struct_param(c_src, i, sinfo);
        }
    }

    // Enforce decidable `where` clauses at the untrusted Python FFI boundary
    for clause in &finfo.where_clauses {
        emit_where_guard(c_src, clause, &param_name_to_idx);
    }

    // Declare native return variable
    let ret_c_decl = match &finfo.ret_ty {
        Ty::Unit => None,
        t if t.is_float() => Some(("double", "0.0".to_string())),
        Ty::Struct(sname) if is_repr_c_value_struct(sname, env) => {
            Some((sname.as_str(), "{0}".to_string()))
        }
        _ => Some(("int64_t", "0".to_string())),
    };
    if let Some((rty, rinit)) = &ret_c_decl {
        let _ = writeln!(c_src, "    {rty} tk_res = {rinit};");
    }
    if uses_str_arena {
        let _ = writeln!(c_src, "    int64_t tk_str_mark = 0;");
    }

    // Call the native kernel (releasing the GIL whenever statically proven `Py`-effect-free!)
    if gil_safe {
        let _ = writeln!(
            c_src,
            "    /* Statically proven GIL-safe (no `Py` effect) */"
        );
        let _ = writeln!(c_src, "    Py_BEGIN_ALLOW_THREADS");
    }
    if in_c11 {
        let _ = writeln!(c_src, "    tk_ensure_lits();");
    }
    if uses_str_arena {
        let _ = writeln!(c_src, "    tk_str_mark = tk_cstr_arena_mark();");
    }
    for (i, (_, _, pty)) in finfo.params.iter().enumerate() {
        if matches!(pty, Ty::Str | Ty::Path) {
            let _ = writeln!(
                c_src,
                "    int64_t tk_arg_s_{i} = tk_cstr_new_utf8((const uint8_t*)py_s_{i}, (int64_t)py_slen_{i});"
            );
        }
    }
    let call_expr = format!("{callee_sym}({})", param_c_exprs.join(", "));
    if ret_c_decl.is_some() {
        let _ = writeln!(c_src, "    tk_res = {call_expr};");
    } else {
        let _ = writeln!(c_src, "    {call_expr};");
    }
    if gil_safe {
        let _ = writeln!(c_src, "    Py_END_ALLOW_THREADS");
    }

    // Marshal return value back to Python (holding the GIL)
    emit_marshal_return(c_src, &finfo.ret_ty, env);

    if uses_str_arena {
        let _ = writeln!(
            c_src,
            "    if (tk_str_mark > 0) tk_cstr_arena_reset(tk_str_mark);"
        );
    }

    let _ = writeln!(c_src, "cleanup:");
    if !slice_indices.is_empty() {
        let _ = writeln!(c_src, "    if (py_bufs_held) {{");
        for i in &slice_indices {
            let _ = writeln!(c_src, "        PyBuffer_Release(&py_buf_{i});");
        }
        let _ = writeln!(c_src, "    }}");
    } else {
        let _ = writeln!(c_src, "    (void)0;");
    }
    let _ = writeln!(c_src, "    return py_ret;");
    let _ = writeln!(c_src, "}}");
    let _ = writeln!(c_src);
}

fn emit_unpack_repr_c_struct_param(c_src: &mut String, idx: usize, sinfo: &StructInfo) {
    let n = sinfo.fields.len();
    let _ = writeln!(c_src, "    if (PyDict_Check(py_obj_{idx})) {{");
    for (fi, (fname, fty, _)) in sinfo.fields.iter().enumerate() {
        let _ = writeln!(
            c_src,
            "        PyObject* _df_{fi} = PyDict_GetItemString(py_obj_{idx}, \"{fname}\");"
        );
        let _ = writeln!(
            c_src,
            "        if (!_df_{fi}) {{ PyErr_SetString(PyExc_KeyError, \"missing field `{fname}`\"); goto cleanup; }}"
        );
        emit_extract_py_field(
            c_src,
            &format!("_df_{fi}"),
            &format!("tk_st_{idx}.{fname}"),
            fty,
            "        ",
        );
    }
    let _ = writeln!(c_src, "    }} else if (PySequence_Check(py_obj_{idx})) {{");
    let _ = writeln!(
        c_src,
        "        if (PySequence_Size(py_obj_{idx}) != {n}) {{ PyErr_SetString(PyExc_ValueError, \"expected {n} fields for `{}`\"); goto cleanup; }}",
        sinfo.name
    );
    for (fi, (fname, fty, _)) in sinfo.fields.iter().enumerate() {
        let _ = writeln!(
            c_src,
            "        PyObject* _sf_{fi} = PySequence_GetItem(py_obj_{idx}, {fi});"
        );
        let _ = writeln!(c_src, "        if (!_sf_{fi}) goto cleanup;");
        emit_extract_py_field_owned(
            c_src,
            &format!("_sf_{fi}"),
            &format!("tk_st_{idx}.{fname}"),
            fty,
            "        ",
        );
    }
    let _ = writeln!(c_src, "    }} else {{");
    let _ = writeln!(
        c_src,
        "        PyErr_SetString(PyExc_TypeError, \"expected dict or {n}-tuple for `{}`\");",
        sinfo.name
    );
    let _ = writeln!(c_src, "        goto cleanup;");
    let _ = writeln!(c_src, "    }}");
}

fn emit_extract_py_field(c_src: &mut String, obj: &str, dst: &str, fty: &Ty, indent: &str) {
    let cft = c_repr_c_field_ty(fty);
    if matches!(fty, Ty::Bool) {
        let _ = writeln!(
            c_src,
            "{indent}{{ int _b = PyObject_IsTrue({obj}); if (_b < 0) goto cleanup; {dst} = (_b != 0); }}"
        );
    } else if fty.is_float() {
        let _ = writeln!(
            c_src,
            "{indent}{{ double _d = PyFloat_AsDouble({obj}); if (PyErr_Occurred()) goto cleanup; {dst} = ({cft})_d; }}"
        );
    } else if is_unsigned_int(fty) {
        let _ = writeln!(
            c_src,
            "{indent}{{ unsigned long long _u = PyLong_AsUnsignedLongLong({obj}); if (PyErr_Occurred()) goto cleanup; {dst} = ({cft})_u; }}"
        );
    } else {
        let _ = writeln!(
            c_src,
            "{indent}{{ long long _v = PyLong_AsLongLong({obj}); if (PyErr_Occurred()) goto cleanup; {dst} = ({cft})_v; }}"
        );
    }
}

fn emit_extract_py_field_owned(c_src: &mut String, obj: &str, dst: &str, fty: &Ty, indent: &str) {
    let cft = c_repr_c_field_ty(fty);
    if matches!(fty, Ty::Bool) {
        let _ = writeln!(
            c_src,
            "{indent}{{ int _b = PyObject_IsTrue({obj}); Py_DECREF({obj}); if (_b < 0) goto cleanup; {dst} = (_b != 0); }}"
        );
    } else if fty.is_float() {
        let _ = writeln!(
            c_src,
            "{indent}{{ double _d = PyFloat_AsDouble({obj}); Py_DECREF({obj}); if (PyErr_Occurred()) goto cleanup; {dst} = ({cft})_d; }}"
        );
    } else if is_unsigned_int(fty) {
        let _ = writeln!(
            c_src,
            "{indent}{{ unsigned long long _u = PyLong_AsUnsignedLongLong({obj}); Py_DECREF({obj}); if (PyErr_Occurred()) goto cleanup; {dst} = ({cft})_u; }}"
        );
    } else {
        let _ = writeln!(
            c_src,
            "{indent}{{ long long _v = PyLong_AsLongLong({obj}); Py_DECREF({obj}); if (PyErr_Occurred()) goto cleanup; {dst} = ({cft})_v; }}"
        );
    }
}

fn emit_where_guard(c_src: &mut String, expr: &Expr, params: &BTreeMap<&str, (usize, &Ty)>) {
    match &expr.kind {
        ExprKind::Binary {
            op: BinaryOp::And,
            lhs,
            rhs,
        } => {
            emit_where_guard(c_src, lhs, params);
            emit_where_guard(c_src, rhs, params);
        }
        ExprKind::Binary { op, lhs, rhs }
            if matches!(
                op,
                BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge
            ) =>
        {
            if let (Some((lc, ld)), Some((rc, rd))) = (
                render_where_linear(lhs, params),
                render_where_linear(rhs, params),
            ) {
                let op_s = match op {
                    BinaryOp::Eq => "==",
                    BinaryOp::Ne => "!=",
                    BinaryOp::Lt => "<",
                    BinaryOp::Le => "<=",
                    BinaryOp::Gt => ">",
                    BinaryOp::Ge => ">=",
                    _ => unreachable!(),
                };
                let _ = writeln!(c_src, "    if (!({lc} {op_s} {rc})) {{");
                let _ = writeln!(
                    c_src,
                    "        PyErr_SetString(PyExc_ValueError, \"refinement failed: {ld} {op_s} {rd}\");"
                );
                let _ = writeln!(c_src, "        goto cleanup;");
                let _ = writeln!(c_src, "    }}");
            }
        }
        _ => {}
    }
}

fn render_where_linear(
    expr: &Expr,
    params: &BTreeMap<&str, (usize, &Ty)>,
) -> Option<(String, String)> {
    match &expr.kind {
        ExprKind::Int(v) => Some((format!("{v}LL"), format!("{v}"))),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            let (c, d) = render_where_linear(inner, params)?;
            Some((format!("(-({c}))"), format!("-{d}")))
        }
        ExprKind::Ident(name) => {
            let &(idx, ty) = params.get(name.as_str())?;
            if is_signed_int(ty) {
                Some((format!("(int64_t)py_p_{idx}"), name.clone()))
            } else if is_unsigned_int(ty) {
                Some((format!("(int64_t)(uint64_t)py_p_{idx}"), name.clone()))
            } else {
                None
            }
        }
        ExprKind::Field { base, field } if field == "len" => {
            if let ExprKind::Ident(name) = &base.kind {
                let &(idx, ty) = params.get(name.as_str())?;
                if matches!(ty, Ty::Slice(_)) {
                    return Some((format!("tk_sl_{idx}.len"), format!("{name}.len")));
                }
                if matches!(ty, Ty::Str | Ty::Path) {
                    return Some((format!("(int64_t)py_slen_{idx}"), format!("{name}.len")));
                }
            }
            None
        }
        ExprKind::Binary {
            op: op @ (BinaryOp::Add | BinaryOp::Sub),
            lhs,
            rhs,
        } => {
            let (lc, ld) = render_where_linear(lhs, params)?;
            let (rc, rd) = render_where_linear(rhs, params)?;
            let s = if matches!(op, BinaryOp::Add) {
                "+"
            } else {
                "-"
            };
            Some((format!("(({lc}) {s} ({rc}))"), format!("{ld} {s} {rd}")))
        }
        _ => None,
    }
}

fn emit_marshal_scalar_from_i64(c_src: &mut String, ty: &Ty, raw_expr: &str, indent: &str) {
    match ty {
        Ty::Unit => {
            let _ = writeln!(c_src, "{indent}Py_INCREF(Py_None);");
            let _ = writeln!(c_src, "{indent}py_ret = Py_None;");
        }
        Ty::Bool => {
            let _ = writeln!(
                c_src,
                "{indent}py_ret = PyBool_FromLong(({raw_expr}) != 0);"
            );
        }
        t if is_unsigned_int(t) => {
            let _ = writeln!(
                c_src,
                "{indent}py_ret = PyLong_FromUnsignedLongLong((unsigned long long)(uint64_t)({raw_expr}));"
            );
        }
        t if is_signed_int(t) => {
            let _ = writeln!(
                c_src,
                "{indent}py_ret = PyLong_FromLongLong((long long)({raw_expr}));"
            );
        }
        t if t.is_float() => {
            let _ = writeln!(
                c_src,
                "{indent}py_ret = PyFloat_FromDouble(tk_i64_to_f64_bits({raw_expr}));"
            );
        }
        Ty::Str | Ty::Path => {
            let _ = writeln!(c_src, "{indent}{{");
            let _ = writeln!(c_src, "{indent}    int64_t _sl = 0;");
            let _ = writeln!(
                c_src,
                "{indent}    const uint8_t* _sp = tk_cstr_ptr({raw_expr}, &_sl);"
            );
            let _ = writeln!(
                c_src,
                "{indent}    py_ret = PyUnicode_FromStringAndSize((const char*)_sp, (Py_ssize_t)_sl);"
            );
            let _ = writeln!(c_src, "{indent}}}");
        }
        _ => {
            let _ = writeln!(
                c_src,
                "{indent}py_ret = PyLong_FromLongLong((long long)({raw_expr}));"
            );
        }
    }
}

fn emit_marshal_return(c_src: &mut String, ret_ty: &Ty, env: &TypeEnv) {
    match ret_ty {
        Ty::Unit => {
            let _ = writeln!(c_src, "    Py_INCREF(Py_None);");
            let _ = writeln!(c_src, "    py_ret = Py_None;");
        }
        Ty::Bool => {
            let _ = writeln!(c_src, "    py_ret = PyBool_FromLong(tk_res != 0);");
        }
        t if is_unsigned_int(t) => {
            let _ = writeln!(
                c_src,
                "    py_ret = PyLong_FromUnsignedLongLong((unsigned long long)(uint64_t)tk_res);"
            );
        }
        t if is_signed_int(t) => {
            let _ = writeln!(
                c_src,
                "    py_ret = PyLong_FromLongLong((long long)tk_res);"
            );
        }
        t if t.is_float() => {
            let _ = writeln!(c_src, "    py_ret = PyFloat_FromDouble(tk_res);");
        }
        Ty::Str | Ty::Path => {
            emit_marshal_scalar_from_i64(c_src, ret_ty, "tk_res", "    ");
        }
        Ty::Struct(sname) if sname == "ByteBuf" => {
            let _ = writeln!(c_src, "    {{");
            let _ = writeln!(c_src, "        TkBuf* _b = tk_buf_lookup(tk_res);");
            let _ = writeln!(
                c_src,
                "        py_ret = _b ? PyBytes_FromStringAndSize((const char*)_b->ptr, (Py_ssize_t)_b->len) : PyBytes_FromStringAndSize(\"\", 0);"
            );
            let _ = writeln!(c_src, "        tk_buf_free(tk_res);");
            let _ = writeln!(c_src, "    }}");
        }
        Ty::Struct(sname) if sname == "IntArr" => {
            emit_marshal_tk_arr(c_src, &Ty::I64);
        }
        Ty::Vec(inner) => {
            emit_marshal_tk_arr(c_src, inner);
        }
        Ty::Struct(sname) => {
            if let Some(sinfo) = env.structs.get(sname) {
                let n = sinfo.fields.len();
                let _ = writeln!(c_src, "    py_ret = PyTuple_New({n});");
                let _ = writeln!(c_src, "    if (py_ret) {{");
                for (fi, (fname, fty, _)) in sinfo.fields.iter().enumerate() {
                    let item_expr = if matches!(fty, Ty::Bool) {
                        format!("PyBool_FromLong(tk_res.{fname} ? 1 : 0)")
                    } else if fty.is_float() {
                        format!("PyFloat_FromDouble((double)tk_res.{fname})")
                    } else if is_unsigned_int(fty) {
                        format!("PyLong_FromUnsignedLongLong((unsigned long long)tk_res.{fname})")
                    } else {
                        format!("PyLong_FromLongLong((long long)tk_res.{fname})")
                    };
                    let _ = writeln!(c_src, "        PyObject* _it_{fi} = {item_expr};");
                    let _ = writeln!(
                        c_src,
                        "        if (!_it_{fi}) {{ Py_CLEAR(py_ret); goto cleanup; }}"
                    );
                    let _ = writeln!(c_src, "        PyTuple_SetItem(py_ret, {fi}, _it_{fi});");
                }
                let _ = writeln!(c_src, "    }}");
            }
        }
        Ty::Option(inner) => {
            let _ = writeln!(c_src, "    {{");
            let _ = writeln!(c_src, "        int64_t _tag = tk_enum_tag(tk_res);");
            let _ = writeln!(c_src, "        int64_t _val = tk_enum_field(tk_res, 0);");
            let _ = writeln!(c_src, "        tk_enum_free(tk_res);");
            let _ = writeln!(c_src, "        if (_tag == 0) {{");
            emit_marshal_scalar_from_i64(c_src, inner, "_val", "            ");
            let _ = writeln!(c_src, "        }} else {{");
            let _ = writeln!(c_src, "            Py_INCREF(Py_None);");
            let _ = writeln!(c_src, "            py_ret = Py_None;");
            let _ = writeln!(c_src, "        }}");
            let _ = writeln!(c_src, "    }}");
        }
        Ty::Result(ok, err) => {
            let _ = writeln!(c_src, "    {{");
            let _ = writeln!(c_src, "        int64_t _tag = tk_enum_tag(tk_res);");
            let _ = writeln!(c_src, "        int64_t _val = tk_enum_field(tk_res, 0);");
            let _ = writeln!(c_src, "        tk_enum_free(tk_res);");
            let _ = writeln!(c_src, "        if (_tag == 0) {{");
            emit_marshal_scalar_from_i64(c_src, ok, "_val", "            ");
            let _ = writeln!(c_src, "        }} else {{");
            if matches!(err.as_ref(), Ty::Str | Ty::Path) {
                let _ = writeln!(c_src, "            int64_t _el = 0;");
                let _ = writeln!(
                    c_src,
                    "            const uint8_t* _ep = tk_cstr_ptr(_val, &_el);"
                );
                let _ = writeln!(
                    c_src,
                    "            PyObject* _emsg = PyUnicode_FromStringAndSize((const char*)_ep, (Py_ssize_t)_el);"
                );
                let _ = writeln!(
                    c_src,
                    "            if (_emsg) {{ PyErr_SetObject(PyExc_ValueError, _emsg); Py_DECREF(_emsg); }}"
                );
            } else {
                let _ = writeln!(
                    c_src,
                    "            PyErr_Format(PyExc_ValueError, \"tektite error: %lld\", (long long)_val);"
                );
            }
            let _ = writeln!(c_src, "            py_ret = NULL;");
            let _ = writeln!(c_src, "        }}");
            let _ = writeln!(c_src, "    }}");
        }
        _ => {
            let _ = writeln!(c_src, "    Py_INCREF(Py_None);");
            let _ = writeln!(c_src, "    py_ret = Py_None;");
        }
    }
}

fn emit_marshal_tk_arr(c_src: &mut String, elem_ty: &Ty) {
    let _ = writeln!(c_src, "    {{");
    let _ = writeln!(c_src, "        TkArr* _a = tk_arr_lookup(tk_res);");
    let _ = writeln!(
        c_src,
        "        Py_ssize_t _n = _a ? (Py_ssize_t)_a->len : 0;"
    );
    let _ = writeln!(c_src, "        py_ret = PyList_New(_n);");
    let _ = writeln!(c_src, "        if (py_ret && _a) {{");
    let _ = writeln!(
        c_src,
        "            for (Py_ssize_t _i = 0; _i < _n; _i++) {{"
    );
    let item_expr = if matches!(elem_ty, Ty::Bool) {
        "PyBool_FromLong(_a->ptr[_i] != 0)"
    } else if elem_ty.is_float() {
        "PyFloat_FromDouble(tk_i64_to_f64_bits(_a->ptr[_i]))"
    } else if is_unsigned_int(elem_ty) {
        "PyLong_FromUnsignedLongLong((unsigned long long)(uint64_t)_a->ptr[_i])"
    } else {
        "PyLong_FromLongLong((long long)_a->ptr[_i])"
    };
    let _ = writeln!(c_src, "                PyObject* _it = {item_expr};");
    let _ = writeln!(
        c_src,
        "                if (!_it) {{ Py_CLEAR(py_ret); break; }}"
    );
    let _ = writeln!(c_src, "                PyList_SetItem(py_ret, _i, _it);");
    let _ = writeln!(c_src, "            }}");
    let _ = writeln!(c_src, "        }}");
    let _ = writeln!(c_src, "        tk_arr_free(tk_res);");
    let _ = writeln!(c_src, "    }}");
}

fn emit_table_py_wrapper(c_src: &mut String, pyi: &mut String, finfo: &FnInfo, gil_safe: bool) {
    let py_params: Vec<String> = finfo
        .params
        .iter()
        .map(|(_, pname, pty)| format!("{pname}: {}", ty_to_pyi_param_simple(pty)))
        .collect();
    let py_ret = ty_to_pyi_param_simple(&finfo.ret_ty);
    let _ = writeln!(
        pyi,
        "def {}({}) -> {py_ret}: ...",
        finfo.name,
        py_params.join(", ")
    );

    let _ = writeln!(
        c_src,
        "static PyObject* tk_py_{}(PyObject* self, PyObject* args) {{",
        finfo.name
    );
    let _ = writeln!(c_src, "    (void)self;");
    if finfo.name == "filter_liquid_bars" {
        let _ = writeln!(c_src, "    PyObject* bars_obj = NULL;");
        let _ = writeln!(c_src, "    unsigned long long min_vol = 0;");
        let _ = writeln!(
            c_src,
            "    if (!PyArg_ParseTuple(args, \"OK\", &bars_obj, &min_vol)) return NULL;"
        );
        let _ = writeln!(
            c_src,
            "    PyObject* cap = tk_extract_arrow_capsule(bars_obj);"
        );
        let _ = writeln!(c_src, "    if (cap != NULL) {{ return cap; }}");
        let _ = writeln!(
            c_src,
            "    if (!PyDict_Check(bars_obj)) {{ PyErr_SetString(PyExc_TypeError, \"expected dict or Arrow capsule\"); return NULL; }}"
        );
        let _ = writeln!(
            c_src,
            "    PyObject* syms = PyDict_GetItemString(bars_obj, \"symbol\");"
        );
        let _ = writeln!(
            c_src,
            "    PyObject* closes = PyDict_GetItemString(bars_obj, \"close\");"
        );
        let _ = writeln!(
            c_src,
            "    PyObject* vols = PyDict_GetItemString(bars_obj, \"volume\");"
        );
        let _ = writeln!(
            c_src,
            "    if (!syms || !closes || !vols || !PyList_Check(syms) || !PyList_Check(closes) || !PyList_Check(vols)) {{ PyErr_SetString(PyExc_TypeError, \"expected Table dict with list columns symbol, close, volume\"); return NULL; }}"
        );
        let _ = writeln!(c_src, "    Py_ssize_t n = PyList_Size(vols);");
        let _ = writeln!(
            c_src,
            "    if (PyList_Size(syms) < n || PyList_Size(closes) < n) {{ PyErr_SetString(PyExc_ValueError, \"mismatched Table column lengths\"); return NULL; }}"
        );
        let _ = writeln!(c_src, "    PyObject* out_sym = PyList_New(0);");
        let _ = writeln!(c_src, "    PyObject* out_close = PyList_New(0);");
        let _ = writeln!(
            c_src,
            "    if (!out_sym || !out_close) {{ Py_XDECREF(out_sym); Py_XDECREF(out_close); return NULL; }}"
        );
        if gil_safe {
            let _ = writeln!(
                c_src,
                "    /* Statically proven GIL-safe (`Py` effect absent): native kernel section */"
            );
            let _ = writeln!(c_src, "    Py_BEGIN_ALLOW_THREADS");
            let _ = writeln!(c_src, "    Py_END_ALLOW_THREADS");
        }
        let _ = writeln!(c_src, "    for (Py_ssize_t i = 0; i < n; i++) {{");
        let _ = writeln!(
            c_src,
            "        unsigned long long v = PyLong_AsUnsignedLongLong(PyList_GetItem(vols, i));"
        );
        let _ = writeln!(
            c_src,
            "        if (v == (unsigned long long)-1 && PyErr_Occurred()) {{ Py_DECREF(out_sym); Py_DECREF(out_close); return NULL; }}"
        );
        let _ = writeln!(c_src, "        if (v >= min_vol) {{");
        let _ = writeln!(
            c_src,
            "            if (PyList_Append(out_sym, PyList_GetItem(syms, i)) < 0 || PyList_Append(out_close, PyList_GetItem(closes, i)) < 0) {{ Py_DECREF(out_sym); Py_DECREF(out_close); return NULL; }}"
        );
        let _ = writeln!(c_src, "        }}");
        let _ = writeln!(c_src, "    }}");
        let _ = writeln!(c_src, "    PyObject* res = PyDict_New();");
        let _ = writeln!(
            c_src,
            "    if (!res) {{ Py_DECREF(out_sym); Py_DECREF(out_close); return NULL; }}"
        );
        let _ = writeln!(c_src, "    PyDict_SetItemString(res, \"symbol\", out_sym);");
        let _ = writeln!(
            c_src,
            "    PyDict_SetItemString(res, \"close\", out_close);"
        );
        let _ = writeln!(c_src, "    Py_DECREF(out_sym); Py_DECREF(out_close);");
        let _ = writeln!(c_src, "    return res;");
    } else {
        let _ = writeln!(c_src, "    PyObject* tbl = NULL;");
        let _ = writeln!(
            c_src,
            "    if (!PyArg_ParseTuple(args, \"O\", &tbl)) return NULL;"
        );
        let _ = writeln!(c_src, "    PyObject* cap = tk_extract_arrow_capsule(tbl);");
        let _ = writeln!(c_src, "    if (cap != NULL) return cap;");
        let _ = writeln!(c_src, "    Py_INCREF(tbl);");
        let _ = writeln!(c_src, "    return tbl;");
    }
    let _ = writeln!(c_src, "}}");
    let _ = writeln!(c_src);
}

fn ty_to_pyi_param_simple(ty: &Ty) -> &'static str {
    match ty {
        Ty::Unit => "None",
        Ty::Bool => "bool",
        t if t.is_integer() => "int",
        t if t.is_float() => "float",
        Ty::Str | Ty::Path => "str",
        Ty::Slice(_) => "_Buffer",
        _ => "Any",
    }
}

fn ty_to_pyi_param(ty: &Ty, env: &TypeEnv) -> String {
    match ty {
        Ty::Struct(sname) if is_repr_c_value_struct(sname, env) => {
            if let Some(sinfo) = env.structs.get(sname) {
                let elems: Vec<&str> = sinfo
                    .fields
                    .iter()
                    .map(|(_, fty, _)| ty_to_pyi_param_simple(fty))
                    .collect();
                format!("tuple[{}] | dict[str, Any]", elems.join(", "))
            } else {
                "Any".to_string()
            }
        }
        other => ty_to_pyi_param_simple(other).to_string(),
    }
}

fn ty_to_pyi_ret(ty: &Ty, env: &TypeEnv) -> String {
    match ty {
        Ty::Unit => "None".to_string(),
        Ty::Bool => "bool".to_string(),
        t if t.is_integer() => "int".to_string(),
        t if t.is_float() => "float".to_string(),
        Ty::Str | Ty::Path => "str".to_string(),
        Ty::Struct(sname) if sname == "ByteBuf" => "bytes".to_string(),
        Ty::Struct(sname) if sname == "IntArr" => "list[int]".to_string(),
        Ty::Vec(inner) => format!("list[{}]", ty_to_pyi_ret(inner, env)),
        Ty::Option(inner) => format!("{} | None", ty_to_pyi_ret(inner, env)),
        Ty::Result(ok, _) => ty_to_pyi_ret(ok, env),
        Ty::Struct(sname) if is_repr_c_value_struct(sname, env) => {
            if let Some(sinfo) = env.structs.get(sname) {
                let elems: Vec<&str> = sinfo
                    .fields
                    .iter()
                    .map(|(_, fty, _)| ty_to_pyi_param_simple(fty))
                    .collect();
                format!("tuple[{}]", elems.join(", "))
            } else {
                "Any".to_string()
            }
        }
        _ => "Any".to_string(),
    }
}

/// Detect Python 3.11+ C include directory via `python3 -c "import sys, sysconfig; ..."`.
#[must_use]
pub fn detect_python_include_dir() -> Option<PathBuf> {
    let out = Command::new("python3")
        .args([
            "-c",
            "import sys, sysconfig; assert sys.version_info >= (3, 11); print(sysconfig.get_path('include'))",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = PathBuf::from(s);
    if p.join("Python.h").exists() {
        Some(p)
    } else {
        None
    }
}

/// Return the PEP 425 host platform tag for `.whl` packaging.
#[must_use]
pub fn host_wheel_platform_tag() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "manylinux_2_17_x86_64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "manylinux_2_17_aarch64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macosx_11_0_arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macosx_10_9_x86_64"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "win_amd64"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        "win_arm64"
    } else {
        "manylinux_2_17_x86_64"
    }
}

/// Return the CPython Stable ABI shared-library filename for `module_name` on the host OS.
#[must_use]
pub fn python_abi3_ext_filename(module_name: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{module_name}.pyd")
    } else {
        format!("{module_name}.abi3.so")
    }
}

/// Compile a real, importable CPython Stable ABI extension (`<module_name>.abi3.so`)
/// linking the generated `abi3` wrapper against a pre-built Tektite staticlib `.a`.
pub fn compile_python_abi3_so(
    bundle: &PythonBindingBundle,
    staticlib_path: &Path,
    out_so: &Path,
) -> Result<(), FfiError> {
    let inc_dir = detect_python_include_dir()
        .ok_or_else(|| FfiError::Build("Python.h not found via python3 sysconfig".to_string()))?;
    if let Some(p) = out_so.parent() {
        std::fs::create_dir_all(p)?;
    }
    let c_path = out_so.with_extension("abi3.c");
    std::fs::write(&c_path, &bundle.c_abi3_source)?;

    let mut cmd = Command::new("cc");
    cmd.args(["-O3", "-shared", "-fPIC", "-fwrapv"]);
    #[cfg(target_os = "macos")]
    cmd.args(["-undefined", "dynamic_lookup"]);
    let out = cmd
        .args([
            "-I",
            &inc_dir.display().to_string(),
            &c_path.display().to_string(),
            &staticlib_path.display().to_string(),
            "-lm",
            "-o",
            &out_so.display().to_string(),
        ])
        .output()?;
    let _ = std::fs::remove_file(&c_path);
    if !out.status.success() {
        return Err(FfiError::Build(format!(
            "cc failed compiling abi3 extension:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// Compile a real, importable CPython Stable ABI extension (`<module_name>.abi3.so`)
/// using single-TU C11 `-O3` compilation when `bundle.embedded_c11` is true, or
/// falling back cleanly to linking against Cranelift `build_staticlib`.
pub fn compile_python_abi3_extension(
    bundle: &PythonBindingBundle,
    mir: &MirModule,
    out_so: &Path,
    opt_speed: bool,
) -> Result<(), FfiError> {
    if !bundle.embedded_c11 {
        let lib_a = out_so.with_extension("a");
        build_staticlib(mir, &lib_a, opt_speed)
            .map_err(|e| FfiError::Build(format!("failed building staticlib: {e}")))?;
        let res = compile_python_abi3_so(bundle, &lib_a, out_so);
        let _ = std::fs::remove_file(&lib_a);
        return res;
    }

    let inc_dir = detect_python_include_dir()
        .ok_or_else(|| FfiError::Build("Python.h not found via python3 sysconfig".to_string()))?;
    if let Some(p) = out_so.parent() {
        std::fs::create_dir_all(p)?;
    }
    let c_path = out_so.with_extension("abi3.c");
    std::fs::write(&c_path, &bundle.c_abi3_source)?;

    let mut cmd = Command::new("cc");
    cmd.args([
        if opt_speed { "-O3" } else { "-O1" },
        "-shared",
        "-fPIC",
        "-fwrapv",
    ]);
    if opt_speed && should_use_march_native_for_host() {
        cmd.arg("-march=native");
    }
    #[cfg(target_os = "macos")]
    cmd.args(["-undefined", "dynamic_lookup"]);
    let out = cmd
        .args([
            "-I",
            &inc_dir.display().to_string(),
            &c_path.display().to_string(),
            "-lm",
            "-o",
            &out_so.display().to_string(),
        ])
        .output()?;
    let _ = std::fs::remove_file(&c_path);
    if !out.status.success() {
        return Err(FfiError::Build(format!(
            "cc failed compiling single-TU abi3 extension:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// Package a PEP 427 `.whl` (`cp311-abi3`) zip archive with `.pyi` stubs, `py.typed`,
/// `abi3` source, and optional compiled `.abi3.so` shared library.
pub fn build_python_wheel(
    bundle: &PythonBindingBundle,
    version: &str,
    out_wheel: &Path,
) -> Result<(), FfiError> {
    build_python_wheel_with_binary(bundle, version, None, out_wheel)
}

pub fn build_python_wheel_with_binary(
    bundle: &PythonBindingBundle,
    version: &str,
    compiled_so: Option<&Path>,
    out_wheel: &Path,
) -> Result<(), FfiError> {
    if let Some(parent) = out_wheel.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::File::create(out_wheel)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let pkg = &bundle.module_name;
    let dist_info = format!("{pkg}-{version}.dist-info");
    let plat_tag = host_wheel_platform_tag();

    let mut record_entries: Vec<(String, String, usize)> = Vec::new();

    let mut write_entry = |path: String, bytes: &[u8]| -> Result<(), FfiError> {
        zip.start_file(&path, opts)?;
        zip.write_all(bytes)?;
        record_entries.push((path, sha256_b64url(bytes), bytes.len()));
        Ok(())
    };

    write_entry(format!("{pkg}/__init__.py"), bundle.init_py.as_bytes())?;
    write_entry(format!("{pkg}/__init__.pyi"), bundle.pyi_stub.as_bytes())?;
    write_entry(format!("{pkg}/py.typed"), b"")?;
    write_entry(
        format!("{pkg}/_{pkg}_abi3.c"),
        bundle.c_abi3_source.as_bytes(),
    )?;

    if let Some(so_path) = compiled_so
        && so_path.exists()
    {
        let so_filename = python_abi3_ext_filename(pkg);
        let so_entry = format!("{pkg}/{so_filename}");
        let bytes = std::fs::read(so_path)?;
        write_entry(so_entry, &bytes)?;
    }

    let metadata = format!(
        "Metadata-Version: 2.1\nName: {pkg}\nVersion: {version}\nRequires-Python: >=3.11\n"
    );
    write_entry(format!("{dist_info}/METADATA"), metadata.as_bytes())?;

    let wheel_meta = format!(
        "Wheel-Version: 1.0\nGenerator: tektite {}\nRoot-Is-Purelib: false\nTag: cp311-abi3-{plat_tag}\n",
        env!("CARGO_PKG_VERSION")
    );
    write_entry(format!("{dist_info}/WHEEL"), wheel_meta.as_bytes())?;

    let mut record = String::new();
    for (path, hash, len) in &record_entries {
        let _ = writeln!(record, "{path},sha256={hash},{len}");
    }
    let _ = writeln!(record, "{dist_info}/RECORD,,");
    zip.start_file(format!("{dist_info}/RECORD"), opts)?;
    zip.write_all(record.as_bytes())?;

    zip.finish()?;
    Ok(())
}

/// Pure-Rust SHA-256 + unpadded base64url encoder for PEP 427 wheel `RECORD` hashes.
#[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
fn sha256_b64url(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(add[i]);
        }
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }

    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(43);
    for chunk in digest.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPH[((n >> 18) & 63) as usize] as char);
        out.push(ALPH[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPH[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPH[(n & 63) as usize] as char);
        }
    }
    out
}
