#![forbid(unsafe_code)]

use crate::refinement::{ProofResult, RefinementSolver};
use crate::ty::{
    BitFieldOffset, BitStructLayout, CliFlagSpec, DerivedMetadata, FnInfo, StructInfo, Ty,
    TypeAliasInfo, TypeEnv,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tektite_diag::{Applicability, Category, DiagBag, Diagnostic};
use tektite_hir::{HirItem, HirItemKind, HirModule};
use tektite_span::Span;
use tektite_syntax::ast::CallArg;
use tektite_syntax::ast::{
    Attr, BinaryOp, Block, CatchHandler, ClosureBody, DeferBody, ElseBranch, Endianness,
    ExportTarget, Expr, ExprKind, FnDecl, MatchArmBody, ParamMode, Pattern, Stmt, StmtKind,
    UnaryOp, VariantPayload,
};

/// Package capability grant policy passed from `tektite-pkg`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilityPolicy {
    pub declared_capabilities: BTreeSet<String>,
    pub allow_sys_raw: bool,
    /// Optional per-file `SysRaw` policy overrides (keyed by `FileId::0`).
    /// Used when imported dependency modules have stricter capability grants than the root package.
    #[serde(default)]
    pub per_file_sys_raw: BTreeMap<u32, bool>,
    /// Optional per-file `proc_exec` policy overrides (keyed by `FileId::0`).
    /// Lets packages declare `capabilities = ["proc_exec"]` to invoke subprocesses without
    /// granting full `SysRaw` / `trusted` privileges.
    #[serde(default)]
    pub per_file_proc_exec: BTreeMap<u32, bool>,
}

impl CapabilityPolicy {
    #[must_use]
    pub fn allow_sys_raw_for(&self, file: tektite_span::FileId) -> bool {
        self.per_file_sys_raw
            .get(&file.0)
            .copied()
            .unwrap_or(self.allow_sys_raw)
    }

    #[must_use]
    pub fn allow_proc_exec_for(&self, file: tektite_span::FileId) -> bool {
        self.per_file_proc_exec
            .get(&file.0)
            .copied()
            .unwrap_or_else(|| self.declared_capabilities.contains("proc_exec"))
    }
}

/// Summary of facts proved by type, effect, MVS, linearity, and refinement analysis.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TypeCheckReport {
    pub fn_summaries: BTreeMap<String, FnAnalysis>,
    pub bitstructs: BTreeMap<String, BitStructLayout>,
    pub derived: BTreeMap<String, DerivedMetadata>,
    pub structs: BTreeMap<String, StructInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FnAnalysis {
    pub name: String,
    pub pure: bool,
    pub declared_effects: Vec<String>,
    pub inferred_effects: Vec<String>,
    pub uses_trusted: bool,
    pub bounds_checks_elided: usize,
    pub bounds_checks_total: usize,
    #[serde(skip)]
    pub elided_bounds_spans: BTreeSet<Span>,
    pub refinements_proved: usize,
    #[serde(default)]
    pub is_total: bool,
    #[serde(default)]
    pub ensures_proved: usize,
    #[serde(default)]
    pub invariants_proved: usize,
    #[serde(default)]
    pub termination_proved: usize,
    #[serde(default)]
    pub trusted_contracts_proved: usize,
    #[serde(default)]
    pub bare_trusted_blocks: usize,
    pub gil_safe_for_python: bool,
    pub export: Option<ExportTarget>,
}

#[derive(Debug, Clone)]
struct LocalBinding {
    ty: Ty,
    mutable: bool,
    linear: bool,
    state: VarState,
    def_span: Span,
    moved_span: Option<Span>,
    deferred_consume: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarState {
    Live,
    Consumed,
}

pub fn check_module(
    module: &HirModule,
    policy: &CapabilityPolicy,
    diags: &mut DiagBag,
) -> (TypeEnv, TypeCheckReport) {
    let mut env = TypeEnv::default();
    let mut report = TypeCheckReport::default();

    // Prelude built-in tagged enums: `Option<T>` (`Some`, `None`) and `Result<T, E>` (`Ok`, `Err`)
    env.enums.insert(
        "Option".to_string(),
        vec!["Some".to_string(), "None".to_string()],
    );
    env.enum_has_payload.insert("Option".to_string());
    env.enums.insert(
        "Result".to_string(),
        vec!["Ok".to_string(), "Err".to_string()],
    );
    env.enum_has_payload.insert("Result".to_string());

    // Record imported module namespaces so qualified calls `mod::missing()`
    // produce `E0220` and valid `std::*` module prefixes are recognized in `Ident`.
    for imp in &module.imports {
        let is_std = imp.path.first().map(String::as_str) == Some("std");
        for ns in imp.alias.iter().chain(imp.path.last()) {
            if is_std {
                env.std_namespaces.insert(ns.clone());
            } else {
                env.imported_namespaces.insert(ns.clone());
            }
        }
    }

    // Pass 1: Collect type declarations, bitstructs, enums, structs, derives, and function signatures
    for item in &module.items {
        match &item.kind {
            HirItemKind::BitStruct(bs) => {
                let endian = item
                    .attrs
                    .iter()
                    .find_map(|a| match a {
                        Attr::Endian(e, _) => Some(*e),
                        _ => None,
                    })
                    .unwrap_or(Endianness::Little);
                let mut offset = 0usize;
                let mut fields = Vec::new();
                for f in &bs.fields {
                    let fty = env.resolve_type(&f.ty);
                    match fty.fixed_wire_size() {
                        Some(sz) => {
                            fields.push(BitFieldOffset {
                                name: f.name.clone(),
                                ty: fty,
                                byte_offset: offset,
                                byte_size: sz,
                            });
                            offset += sz;
                        }
                        None => {
                            diags.push(Diagnostic::error(
                                "E0801",
                                Category::Type,
                                format!(
                                    "bitstruct `{}` field `{}` has non-wire type `{fty}` (expected fixed-width integer/float/bool)",
                                    bs.name, f.name
                                ),
                                f.span,
                            ));
                        }
                    }
                }
                let layout = BitStructLayout {
                    name: bs.name.clone(),
                    endian,
                    size_bytes: offset,
                    fields,
                };
                env.bitstructs.insert(bs.name.clone(), layout.clone());
                report.bitstructs.insert(bs.name.clone(), layout);
            }
            HirItemKind::Enum(e) => {
                env.enums.insert(
                    e.name.clone(),
                    e.variants.iter().map(|v| v.name.clone()).collect(),
                );
                if e.variants
                    .iter()
                    .any(|v| !matches!(v.payload, VariantPayload::Unit))
                {
                    env.enum_has_payload.insert(e.name.clone());
                }
            }
            HirItemKind::Trait(tr) => {
                env.traits.insert(
                    tr.name.clone(),
                    tr.methods.iter().map(|m| m.name.clone()).collect(),
                );
            }
            HirItemKind::TypeAlias(ta) => {
                let base_ty = env.resolve_type(&ta.ty);
                env.aliases.insert(
                    ta.name.clone(),
                    TypeAliasInfo {
                        name: ta.name.clone(),
                        base_ty,
                        refinements: ta.where_clauses.clone(),
                    },
                );
            }
            _ => {}
        }
    }

    for item in &module.items {
        if let HirItemKind::Struct(s) = &item.kind {
            let is_repr_c = item.attrs.iter().any(|a| matches!(a, Attr::ReprC(_)));
            let derives: Vec<String> = item
                .attrs
                .iter()
                .flat_map(|a| match a {
                    Attr::Derive(ds, _) => ds.clone(),
                    _ => Vec::new(),
                })
                .collect();
            let mut fields = Vec::new();
            let mut offset = 0usize;
            let mut max_align = 1usize;
            let mut c_valid = true;
            let struct_generics: BTreeSet<String> =
                s.generics.iter().map(|g| g.name.clone()).collect();
            for f in &s.fields {
                let fty = env.resolve_type_with_generics(&f.ty, &struct_generics);
                if let Some((sz, align)) = fty.c_size_align() {
                    max_align = max_align.max(align);
                    let rem = offset % align;
                    if rem != 0 {
                        offset += align - rem;
                    }
                    offset += sz;
                } else {
                    c_valid = false;
                    if is_repr_c {
                        diags.push(Diagnostic::error(
                            "E0901",
                            Category::Ffi,
                            format!(
                                "`repr(C)` struct `{}` field `{}` has non-FFI-safe type `{fty}`",
                                s.name, f.name
                            ),
                            f.span,
                        ));
                    }
                }
                fields.push((f.name.clone(), fty, f.default.is_some()));
            }
            let total_size = if c_valid {
                let rem = offset % max_align;
                Some(if rem == 0 {
                    offset
                } else {
                    offset + (max_align - rem)
                })
            } else {
                None
            };
            let info = StructInfo {
                name: s.name.clone(),
                is_linear: s.is_linear,
                is_repr_c,
                derives: derives.clone(),
                fields,
                layout_bytes: total_size,
                layout_align: if c_valid { Some(max_align) } else { None },
            };
            if !derives.is_empty() {
                let dm = synthesize_derives(&info, &derives, item.span, diags);
                report.derived.insert(s.name.clone(), dm);
            }
            env.structs.insert(s.name.clone(), info.clone());
            report.structs.insert(s.name.clone(), info);
        }
    }

    // Resolve enum variant payload types now that all structs/aliases/enums are registered
    for item in &module.items {
        if let HirItemKind::Enum(e) = &item.kind {
            let enum_generics: BTreeSet<String> =
                e.generics.iter().map(|g| g.name.clone()).collect();
            for v in &e.variants {
                if let VariantPayload::Tuple(tys) = &v.payload {
                    let resolved: Vec<Ty> = tys
                        .iter()
                        .map(|t| env.resolve_type_with_generics(t, &enum_generics))
                        .collect();
                    env.enum_variant_types
                        .insert((e.name.clone(), v.name.clone()), resolved);
                }
            }
        } else if let HirItemKind::Effect(ef) = &item.kind {
            let mut ops = BTreeMap::new();
            for op in &ef.methods {
                let rty = op.ret_ty.as_ref().map_or(Ty::Unit, |t| env.resolve_type(t));
                ops.insert(op.name.clone(), rty);
            }
            env.effects.insert(ef.name.clone(), ops);
        }
    }

    // Collect top-level compile-time `const` scalars, `Str` constants, and static `.rodata` arrays
    // using a fixed-point pass so cross-module / forward-referenced `const` dependencies always resolve!
    let mut pending_scalars: Vec<(&tektite_syntax::ast::ConstDecl, Ty)> = Vec::new();
    let mut pending_strs: Vec<&tektite_syntax::ast::ConstDecl> = Vec::new();
    let mut pending_arrays: Vec<(&tektite_syntax::ast::ConstDecl, Ty, usize)> = Vec::new();
    for item in &module.items {
        if let HirItemKind::Const(c) = &item.kind {
            let cty = env.resolve_type(&c.ty);
            match &cty {
                Ty::ConstArray(elem_ty, expected_len) => {
                    pending_arrays.push((c, (**elem_ty).clone(), *expected_len));
                }
                Ty::Str => pending_strs.push(c),
                _ => pending_scalars.push((c, cty)),
            }
        }
    }
    loop {
        let mut progress = false;
        let mut still_pending = Vec::new();
        for (c, cty) in pending_scalars {
            if let Some(v) = eval_const_i64(&c.value, &env.const_scalars) {
                env.const_scalars.insert(c.name.clone(), (cty, v));
                progress = true;
            } else {
                still_pending.push((c, cty));
            }
        }
        pending_scalars = still_pending;
        if !progress || pending_scalars.is_empty() {
            break;
        }
    }
    for (c, _) in pending_scalars {
        diags.push(Diagnostic::error(
            "E0218",
            Category::Type,
            format!(
                "const `{}` initializer must be a compile-time constant",
                c.name
            ),
            c.value.span,
        ));
    }
    loop {
        let mut progress = false;
        let mut still_pending = Vec::new();
        for c in pending_strs {
            match &c.value.kind {
                ExprKind::Str(s) => {
                    env.const_strs.insert(c.name.clone(), s.clone());
                    progress = true;
                }
                ExprKind::Ident(other) => {
                    if let Some(s) = env.const_strs.get(other).cloned() {
                        env.const_strs.insert(c.name.clone(), s);
                        progress = true;
                    } else {
                        still_pending.push(c);
                    }
                }
                _ => still_pending.push(c),
            }
        }
        pending_strs = still_pending;
        if !progress || pending_strs.is_empty() {
            break;
        }
    }
    for c in pending_strs {
        diags.push(Diagnostic::error(
            "E0218",
            Category::Type,
            format!(
                "const `{}` initializer must be a compile-time constant",
                c.name
            ),
            c.value.span,
        ));
    }
    for (c, elem_ty, expected_len) in pending_arrays {
        if let ExprKind::Array(elems) = &c.value.kind {
            if elems.len() != expected_len {
                diags.push(Diagnostic::error(
                    "E0218",
                    Category::Type,
                    format!(
                        "const array `{}` declared length {expected_len}, but initializer has {} element(s)",
                        c.name,
                        elems.len()
                    ),
                    c.value.span,
                ));
            }
            let mut vals = Vec::with_capacity(elems.len());
            for el in elems {
                match eval_const_i64(el, &env.const_scalars) {
                    Some(v) => vals.push(v),
                    None => {
                        diags.push(Diagnostic::error(
                            "E0218",
                            Category::Type,
                            format!(
                                "const array `{}` element must be a compile-time integer constant",
                                c.name
                            ),
                            el.span,
                        ));
                        vals.push(0);
                    }
                }
            }
            env.const_arrays.insert(c.name.clone(), (elem_ty, vals));
        } else {
            diags.push(Diagnostic::error(
                "E0218",
                Category::Type,
                format!(
                    "const array `{}` requires an array literal initializer",
                    c.name
                ),
                c.value.span,
            ));
        }
    }

    // Collect function signatures
    for item in &module.items {
        if let HirItemKind::Fn(f) = &item.kind {
            let export = item.attrs.iter().find_map(|a| match a {
                Attr::Export(t, _) => Some(*t),
                _ => None,
            });
            let fn_generics: BTreeSet<String> =
                f.sig.generics.iter().map(|g| g.name.clone()).collect();
            let params: Vec<(ParamMode, String, Ty)> = f
                .sig
                .params
                .iter()
                .map(|p| {
                    (
                        p.mode,
                        p.name.clone(),
                        env.resolve_type_with_generics(&p.ty, &fn_generics),
                    )
                })
                .collect();
            let ret_ty = f.sig.ret_ty.as_ref().map_or(Ty::Unit, |t| {
                env.resolve_type_with_generics(t, &fn_generics)
            });
            let error_types: Vec<Ty> = f
                .sig
                .error_types
                .iter()
                .map(|t| env.resolve_type_with_generics(t, &fn_generics))
                .collect();
            let vis = if f.sig.name.contains("__") {
                tektite_syntax::ast::Visibility::Pub
            } else {
                item.visibility
            };
            let is_total = item.attrs.iter().any(|a| matches!(a, Attr::Total(_)));
            env.functions.insert(
                f.sig.name.clone(),
                FnInfo {
                    name: f.sig.name.clone(),
                    params,
                    ret_ty,
                    error_types,
                    needs: f.sig.needs.clone(),
                    where_clauses: f.sig.where_clauses.clone(),
                    ensures_clauses: f.sig.ensures_clauses.clone(),
                    decreases: f.sig.decreases.clone(),
                    is_total,
                    export,
                    visibility: vis,
                    def_file: item.span.file,
                    generic_params: f.sig.generics.iter().map(|g| g.name.clone()).collect(),
                },
            );
        }
        if let HirItemKind::ExternFn(ext) = &item.kind {
            if !policy.allow_sys_raw_for(item.span.file) {
                diags.push(Diagnostic::error(
                    "E0601",
                    Category::Capability,
                    format!(
                        "`extern \"C\"` declaration `{}` requires `capabilities = [\"sys_raw\"]` in `tektite.toml` and explicit root grant",
                        ext.sig.name
                    ),
                    item.span,
                ));
            }
            let params: Vec<(ParamMode, String, Ty)> = ext
                .sig
                .params
                .iter()
                .map(|p| (p.mode, p.name.clone(), env.resolve_type(&p.ty)))
                .collect();
            let ret_ty = ext
                .sig
                .ret_ty
                .as_ref()
                .map_or(Ty::Unit, |t| env.resolve_type(t));
            env.extern_fns.insert(
                ext.sig.name.clone(),
                FnInfo {
                    name: ext.sig.name.clone(),
                    params,
                    ret_ty,
                    error_types: Vec::new(),
                    needs: vec!["SysRaw".to_string()],
                    where_clauses: ext.sig.where_clauses.clone(),
                    ensures_clauses: ext.sig.ensures_clauses.clone(),
                    decreases: ext.sig.decreases.clone(),
                    is_total: false,
                    export: None,
                    visibility: item.visibility,
                    def_file: item.span.file,
                    generic_params: Vec::new(),
                },
            );
        }
        if let HirItemKind::Impl(imp) = &item.kind
            && let Some(tname) = &imp.trait_name
            && let Some(required_methods) = env.traits.get(tname)
        {
            let implemented: BTreeSet<&str> =
                imp.methods.iter().map(|m| m.sig.name.as_str()).collect();
            for req in required_methods {
                if !implemented.contains(req.as_str()) {
                    diags.push(Diagnostic::error(
                        "E0216",
                        Category::Type,
                        format!(
                            "missing trait method `{req}` in `impl {tname} for {}`",
                            imp.target_type
                        ),
                        imp.span,
                    ));
                }
            }
        }
    }

    // Pass 2: Check each function, test, and bench body
    for item in &module.items {
        match &item.kind {
            HirItemKind::Fn(f) => {
                let summary = check_fn(item, f, &env, policy, diags);
                report.fn_summaries.insert(f.sig.name.clone(), summary);
            }
            HirItemKind::Test(t) => {
                let mut test_effects = vec![
                    "Fs", "Net", "Clock", "Rand", "Alloc", "Async", "Par", "Stdout", "Stderr",
                    "Env", "Trace",
                ];
                if policy.allow_sys_raw_for(item.span.file) {
                    test_effects.push("SysRaw");
                }
                let mut checker = FnChecker::new(
                    &t.name,
                    &env,
                    policy,
                    diags,
                    &test_effects,
                    Ty::Unit,
                    false,
                    t.span,
                );
                checker.in_test = true;
                checker.check_block_root(&t.body);
                checker.finish_scope();
            }
            HirItemKind::Bench(b) => {
                let mut checker = FnChecker::new(
                    &b.name,
                    &env,
                    policy,
                    diags,
                    &["Fs", "Par", "Alloc", "Clock", "Trace"],
                    Ty::Unit,
                    false,
                    b.span,
                );
                checker.locals.insert(
                    "b".to_string(),
                    LocalBinding {
                        ty: Ty::Struct("Bencher".to_string()),
                        mutable: true,
                        linear: false,
                        state: VarState::Live,
                        def_span: b.span,
                        moved_span: None,
                        deferred_consume: false,
                    },
                );
                checker.check_block_root(&b.body);
                checker.finish_scope();
            }
            _ => {}
        }
    }

    (env, report)
}

fn synthesize_derives(
    info: &StructInfo,
    derives: &[String],
    span: Span,
    diags: &mut DiagBag,
) -> DerivedMetadata {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();
    let mut cli_flags = Vec::new();

    for d in derives {
        if !matches!(
            d.as_str(),
            "Json" | "Toml" | "Cli" | "Mcp" | "JsonSchema" | "Parquet" | "Eq" | "Debug" | "Clone"
        ) {
            diags.push(Diagnostic::error(
                "E0802",
                Category::Type,
                format!("unknown built-in derive `{d}`; supported: Json, Toml, Cli, Mcp, JsonSchema, Parquet"),
                span,
            ));
        }
    }

    for (fname, fty, has_default) in &info.fields {
        let jty = match fty {
            Ty::Bool => "boolean",
            t if t.is_integer() => "integer",
            t if t.is_float() => "number",
            _ => "string",
        };
        properties.insert(fname.clone(), json!({ "type": jty }));
        if !has_default {
            required.push(json!(fname));
        }
        cli_flags.push(CliFlagSpec {
            name: fname.clone(),
            ty: fty.to_string(),
            required: !has_default,
        });
    }

    let json_schema = json!({
        "type": "object",
        "title": info.name,
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    });

    let mcp_tool_schema = if derives.iter().any(|d| d == "Mcp") {
        Some(json!({
            "name": info.name.to_lowercase(),
            "description": format!("Auto-derived MCP tool for {}", info.name),
            "inputSchema": json_schema,
        }))
    } else {
        None
    };

    DerivedMetadata {
        struct_name: info.name.clone(),
        derives: derives.to_vec(),
        json_schema,
        mcp_tool_schema,
        cli_flags,
    }
}

fn check_fn(
    item: &HirItem,
    f: &FnDecl,
    env: &TypeEnv,
    policy: &CapabilityPolicy,
    diags: &mut DiagBag,
) -> FnAnalysis {
    let export = item.attrs.iter().find_map(|a| match a {
        Attr::Export(t, _) => Some(*t),
        _ => None,
    });
    let fn_info = env.functions.get(&f.sig.name).expect("registered fn");

    // Check capability policy if function declares `needs { SysRaw }`
    if f.sig.needs.iter().any(|e| e == "SysRaw") && !policy.allow_sys_raw_for(item.span.file) {
        diags.push(Diagnostic::error(
            "E0601",
            Category::Capability,
            format!(
                "function `{}` requires effect `SysRaw`, which is not granted by `tektite.toml` (`capabilities = [\"sys_raw\"]` and root `allow_capabilities`)",
                f.sig.name
            ),
            f.sig.span,
        ));
    }

    // Check export(c) signature FFI safety (fallible `T ! E` lowers to `tk_status_t` + out-param)
    if export == Some(ExportTarget::C)
        && let Ty::Struct(sname) = &fn_info.ret_ty
        && let Some(sinfo) = env.structs.get(sname)
        && !sinfo.is_repr_c
        && !sinfo.is_linear
    {
        diags.push(
            Diagnostic::error(
                "E0903",
                Category::Ffi,
                format!(
                    "`export(c)` function `{}` returns struct `{sname}` which is missing `repr(C)`",
                    f.sig.name
                ),
                f.sig.span,
            )
            .with_fix(
                "add `repr(C)` attribute to struct",
                Applicability::MachineApplicable,
                f.sig.span,
                "repr(C)",
            ),
        );
    }

    let is_total = item.attrs.iter().any(|a| matches!(a, Attr::Total(_)));
    let declared_refs: Vec<&str> = f.sig.needs.iter().map(String::as_str).collect();
    let mut checker = FnChecker::new(
        &f.sig.name,
        env,
        policy,
        diags,
        &declared_refs,
        fn_info.ret_ty.clone(),
        !f.sig.error_types.is_empty()
            || matches!(&fn_info.ret_ty, Ty::Result(_, _) | Ty::Option(_))
            || matches!(&fn_info.ret_ty, Ty::Enum(e) if e == "Result" || e == "Option"),
        f.sig.span,
    );
    checker.ensures_clauses = f.sig.ensures_clauses.clone();
    checker.fn_decreases = f.sig.decreases.clone();
    checker.is_total = is_total;
    checker.fn_param_names = f.sig.params.iter().map(|p| p.name.clone()).collect();

    // Register bitstruct `.SIZE` constants in solver
    for (bname, layout) in &env.bitstructs {
        checker
            .solver
            .register_const(format!("{bname}.SIZE"), layout.size_bytes as i64);
    }

    // Bind parameters
    for (p, (mode, pname, pty)) in f.sig.params.iter().zip(&fn_info.params) {
        let is_linear = env.is_linear_type(pty);
        checker.locals.insert(
            pname.clone(),
            LocalBinding {
                ty: pty.clone(),
                mutable: *mode == ParamMode::Inout,
                linear: is_linear,
                state: VarState::Live,
                def_span: p.span,
                moved_span: None,
                deferred_consume: false,
            },
        );
        // Register non-negative length for slices/vecs/strings
        if matches!(pty, Ty::Slice(_) | Ty::SliceMut(_) | Ty::Vec(_) | Ty::Str) {
            checker
                .solver
                .register_non_negative(&format!("{pname}.len"));
        }
        if matches!(pty, Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize) {
            checker.solver.register_non_negative(pname);
        }
    }

    // Assume function `where` clauses
    for clause in &f.sig.where_clauses {
        checker.solver.assume_expr(clause);
    }

    // Snapshot entry values of `inout` parameters as `__old_<p>` for `old(p)` in `ensures`,
    // and snapshot all parameters as `__fn_entry_<p>` for recursive `decreases` termination checks.
    for (_, (mode, pname, pty)) in f.sig.params.iter().zip(&fn_info.params) {
        if *mode == ParamMode::Inout {
            checker
                .solver
                .add_diff_eq(&format!("__old_{pname}"), pname, 0);
            if matches!(pty, Ty::Slice(_) | Ty::SliceMut(_) | Ty::Vec(_) | Ty::Str) {
                checker.solver.add_diff_eq(
                    &format!("__old_{pname}.len"),
                    &format!("{pname}.len"),
                    0,
                );
            }
        }
        if f.sig.decreases.is_some() {
            checker
                .solver
                .add_diff_eq(&format!("__fn_entry_{pname}"), pname, 0);
        }
    }

    // If the function declares a `decreases` measure, prove it is non-negative on entry.
    if let Some(dec) = &f.sig.decreases {
        let zero = Expr {
            kind: ExprKind::Int(0),
            span: dec.span,
        };
        let ge0 = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Ge,
                lhs: Box::new(dec.clone()),
                rhs: Box::new(zero),
            },
            span: dec.span,
        };
        match checker.solver.prove_expr(&ge0) {
            ProofResult::Proved => {
                checker.termination_proved += 1;
                checker.refinements_proved += 1;
            }
            ProofResult::Counterexample(ce) => {
                let mut d = Diagnostic::error(
                    "E0705",
                    Category::Refinement,
                    format!(
                        "`decreases` termination measure for `{}` is not provably non-negative on entry",
                        f.sig.name
                    ),
                    dec.span,
                );
                for (k, v) in ce {
                    d = d.with_counterexample(k, v);
                }
                checker.diags.push(d);
            }
            ProofResult::FuelExhausted => {
                checker.diags.push(Diagnostic::error(
                    "E0702",
                    Category::Refinement,
                    format!(
                        "refinement solver fuel limit exceeded checking `decreases` on `{}`",
                        f.sig.name
                    ),
                    dec.span,
                ));
            }
        }
    }

    checker.check_block_root(&f.body);
    if !block_always_exits(&f.body) && !f.sig.ensures_clauses.is_empty() {
        checker.verify_ensures_at_return(None, f.body.span);
    }
    checker.finish_scope();

    let gil_safe_for_python =
        !f.sig.needs.iter().any(|e| e == "Py") && !checker.inferred_effects.contains("Py");

    FnAnalysis {
        name: f.sig.name.clone(),
        pure: f.sig.needs.is_empty() && checker.inferred_effects.is_empty(),
        declared_effects: f.sig.needs.clone(),
        inferred_effects: checker.inferred_effects.into_iter().collect(),
        uses_trusted: checker.uses_trusted,
        bounds_checks_elided: checker.bounds_checks_elided,
        bounds_checks_total: checker.bounds_checks_total,
        elided_bounds_spans: checker.elided_bounds_spans,
        refinements_proved: checker.refinements_proved,
        is_total,
        ensures_proved: checker.ensures_proved,
        invariants_proved: checker.invariants_proved,
        termination_proved: checker.termination_proved,
        trusted_contracts_proved: checker.trusted_contracts_proved,
        bare_trusted_blocks: checker.bare_trusted_blocks,
        gil_safe_for_python,
        export,
    }
}

struct FnChecker<'a> {
    fn_name: String,
    env: &'a TypeEnv,
    policy: &'a CapabilityPolicy,
    diags: &'a mut DiagBag,
    declared_effects: BTreeSet<String>,
    handled_effects: BTreeSet<String>,
    inferred_effects: BTreeSet<String>,
    locals: BTreeMap<String, LocalBinding>,
    narrowed_non_null: BTreeSet<String>,
    solver: RefinementSolver,
    ret_ty: Ty,
    can_error: bool,
    fn_sig_span: Span,
    uses_trusted: bool,
    in_trusted: bool,
    in_test: bool,
    bounds_checks_elided: usize,
    bounds_checks_total: usize,
    elided_bounds_spans: BTreeSet<Span>,
    refinements_proved: usize,
    ensures_clauses: Vec<Expr>,
    fn_decreases: Option<Expr>,
    is_total: bool,
    fn_param_names: Vec<String>,
    ghost_counter: usize,
    ensures_proved: usize,
    invariants_proved: usize,
    termination_proved: usize,
    trusted_contracts_proved: usize,
    bare_trusted_blocks: usize,
}

impl<'a> FnChecker<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        fn_name: &str,
        env: &'a TypeEnv,
        policy: &'a CapabilityPolicy,
        diags: &'a mut DiagBag,
        declared: &[&str],
        ret_ty: Ty,
        can_error: bool,
        fn_sig_span: Span,
    ) -> Self {
        Self {
            fn_name: fn_name.to_string(),
            env,
            policy,
            diags,
            declared_effects: declared.iter().map(|s| (*s).to_string()).collect(),
            handled_effects: BTreeSet::new(),
            inferred_effects: BTreeSet::new(),
            locals: BTreeMap::new(),
            narrowed_non_null: BTreeSet::new(),
            solver: RefinementSolver::new(),
            ret_ty,
            can_error,
            fn_sig_span,
            uses_trusted: false,
            in_trusted: false,
            in_test: false,
            bounds_checks_elided: 0,
            bounds_checks_total: 0,
            elided_bounds_spans: BTreeSet::new(),
            refinements_proved: 0,
            ensures_clauses: Vec::new(),
            fn_decreases: None,
            is_total: false,
            fn_param_names: Vec::new(),
            ghost_counter: 0,
            ensures_proved: 0,
            invariants_proved: 0,
            termination_proved: 0,
            trusted_contracts_proved: 0,
            bare_trusted_blocks: 0,
        }
    }

    fn require_sys_raw_trusted(&mut self, intrinsic: &str, span: Span) {
        if !self.in_trusted {
            self.diags.push(Diagnostic::error(
                "E0602",
                Category::Capability,
                format!(
                    "calling `{intrinsic}` in `{}` requires a `trusted {{ ... }}` block and `SysRaw` capability (`capabilities = [\"sys_raw\"]` in `tektite.toml`)",
                    self.fn_name
                ),
                span,
            ));
        }
        self.require_effect("SysRaw", span);
    }

    fn require_proc_exec_or_sys_raw(&mut self, intrinsic: &str, span: Span) {
        if self.policy.allow_proc_exec_for(self.fn_sig_span.file) {
            return;
        }
        if !self.in_trusted {
            self.diags.push(Diagnostic::error(
                "E0602",
                Category::Capability,
                format!(
                    "calling `{intrinsic}` in `{}` requires either scoped `capabilities = [\"proc_exec\"]` in `tektite.toml` or a `trusted {{ ... }}` block with `SysRaw` capability",
                    self.fn_name
                ),
                span,
            ));
        }
        self.require_effect("SysRaw", span);
    }

    fn validate_callback_arg(
        &mut self,
        call_name: &str,
        args: &[CallArg],
        cb_idx: usize,
        expected_params: usize,
        call_span: Span,
    ) {
        let Some(arg) = args.get(cb_idx) else {
            return;
        };
        let expected_sig = match expected_params {
            0 => "fn() -> i64",
            1 => "fn(i64) -> i64",
            2 => "fn(i64, i64) -> i64",
            _ => "fn(...) -> i64",
        };
        match &arg.value.kind {
            ExprKind::Ident(cb_name) => {
                if let Some(finfo) = self.env.functions.get(cb_name.as_str()) {
                    let params_ok = finfo.params.len() == expected_params
                        && finfo.params.iter().all(|(_, _, ty)| *ty == Ty::I64);
                    let ret_ok = finfo.ret_ty == Ty::I64;
                    let is_ext = self.env.extern_fns.contains_key(cb_name.as_str());
                    if finfo.visibility == tektite_syntax::ast::Visibility::Private
                        && finfo.def_file != arg.value.span.file
                    {
                        self.diags.push(Diagnostic::error(
                            "E0217",
                            Category::Type,
                            format!(
                                "callback `{cb_name}` is private to another module and cannot be referenced here"
                            ),
                            arg.value.span,
                        ));
                    }
                    if finfo.needs.iter().any(|e| e == "SysRaw")
                        && !self.policy.allow_sys_raw_for(self.fn_sig_span.file)
                    {
                        self.diags.push(Diagnostic::error(
                            "E0601",
                            Category::Capability,
                            format!(
                                "callback `{cb_name}` requires `SysRaw`, which is not granted to `{}`",
                                self.fn_name
                            ),
                            arg.value.span,
                        ));
                    }
                    if is_ext || !params_ok || !ret_ok {
                        self.diags.push(Diagnostic::error(
                            "E0306",
                            Category::Type,
                            format!(
                                "callback `{cb_name}` passed to `{call_name}` must be a Tektite function with signature `{expected_sig}`"
                            ),
                            arg.value.span,
                        ));
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E0306",
                        Category::Type,
                        format!(
                            "callback argument `{cb_name}` passed to `{call_name}` must be a named Tektite function with signature `{expected_sig}`; arbitrary integer addresses are forbidden"
                        ),
                        arg.value.span,
                    ));
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0306",
                    Category::Type,
                    format!(
                        "callback argument to `{call_name}` must be a named Tektite function with signature `{expected_sig}`; arbitrary expressions/integers are forbidden"
                    ),
                    arg.value.span.merge(call_span),
                ));
            }
        }
    }

    fn require_effect(&mut self, eff: &str, span: Span) {
        self.inferred_effects.insert(eff.to_string());
        if eff == "SysRaw" && !self.policy.allow_sys_raw_for(self.fn_sig_span.file) {
            self.diags.push(Diagnostic::error(
                "E0601",
                Category::Capability,
                format!(
                    "operation in `{}` requires `SysRaw` capability which is not enabled in `tektite.toml`",
                    self.fn_name
                ),
                span,
            ));
            return;
        }
        if self.declared_effects.contains(eff) || self.handled_effects.contains(eff) {
            return;
        }
        self.diags.push(
            Diagnostic::error(
                "E0501",
                Category::Effect,
                format!(
                    "function `{}` performs effect `{eff}`, which is not listed in its `needs` clause",
                    self.fn_name
                ),
                span,
            )
            .with_fix(
                format!("add `needs {{ {eff} }}` to `{}`", self.fn_name),
                Applicability::MachineApplicable,
                self.fn_sig_span,
                format!(" needs {{ {eff} }}"),
            ),
        );
    }

    fn check_block_root(&mut self, block: &Block) {
        for stmt in &block.stmts {
            self.check_stmt(stmt);
        }
    }

    fn restore_scoped_locals(&mut self, saved_locals: BTreeMap<String, LocalBinding>) {
        // Preserve consumption state of outer linear bindings that were NOT shadowed in this block.
        let inner_locals = std::mem::replace(&mut self.locals, saved_locals);
        for (name, inner) in inner_locals {
            if let Some(outer) = self.locals.get_mut(&name)
                && outer.def_span == inner.def_span
            {
                outer.state = inner.state;
                outer.moved_span = inner.moved_span;
                outer.deferred_consume = inner.deferred_consume;
            } else if inner.linear && inner.state == VarState::Live && !inner.deferred_consume {
                self.diags.push(Diagnostic::error(
                    "E0401",
                    Category::Linearity,
                    format!("linear resource `{name}` is not consumed before scope exit"),
                    inner.def_span,
                ));
            }
        }
    }

    fn check_block(&mut self, block: &Block) {
        let saved = self.locals.clone();
        for stmt in &block.stmts {
            self.check_stmt(stmt);
        }
        self.restore_scoped_locals(saved);
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match &stmt.kind {
            StmtKind::Let { name, ty, value } => {
                let inferred = self.check_expr(value);
                let bound_ty = match ty {
                    Some(te) => {
                        let declared = self.env.resolve_type(te);
                        self.check_refinement_alias(te, value, stmt.span);
                        self.check_assignable(&declared, &inferred, value.span);
                        declared
                    }
                    None => inferred,
                };
                self.invalidate_solver_var(name);
                self.solver.assume_let_binding(name, value);
                self.assume_call_result_ensures(value, Some(name));
                if matches!(
                    bound_ty,
                    Ty::Slice(_) | Ty::SliceMut(_) | Ty::Vec(_) | Ty::Str
                ) {
                    self.solver.register_non_negative(&format!("{name}.len"));
                }
                if matches!(bound_ty, Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize) {
                    self.solver.register_non_negative(name);
                }
                let is_linear = self.env.is_linear_type(&bound_ty);
                self.locals.insert(
                    name.clone(),
                    LocalBinding {
                        ty: bound_ty,
                        mutable: false,
                        linear: is_linear,
                        state: VarState::Live,
                        def_span: stmt.span,
                        moved_span: None,
                        deferred_consume: false,
                    },
                );
            }
            StmtKind::Var { name, ty, value } => {
                let inferred = self.check_expr(value);
                let bound_ty = match ty {
                    Some(te) => {
                        let declared = self.env.resolve_type(te);
                        self.check_refinement_alias(te, value, stmt.span);
                        self.check_assignable(&declared, &inferred, value.span);
                        declared
                    }
                    None => inferred,
                };
                self.invalidate_solver_var(name);
                self.solver.assume_let_binding(name, value);
                self.assume_call_result_ensures(value, Some(name));
                if matches!(
                    bound_ty,
                    Ty::Slice(_) | Ty::SliceMut(_) | Ty::Vec(_) | Ty::Str
                ) {
                    self.solver.register_non_negative(&format!("{name}.len"));
                }
                if matches!(bound_ty, Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize) {
                    self.solver.register_non_negative(name);
                }
                let is_linear = self.env.is_linear_type(&bound_ty);
                self.locals.insert(
                    name.clone(),
                    LocalBinding {
                        ty: bound_ty,
                        mutable: true,
                        linear: is_linear,
                        state: VarState::Live,
                        def_span: stmt.span,
                        moved_span: None,
                        deferred_consume: false,
                    },
                );
            }
            StmtKind::Return(opt_expr) => {
                let mut is_err_return = false;
                if let Some(expr) = opt_expr {
                    let ety = self.check_expr(expr);
                    // Returning a linear variable consumes it; MVS values are copyable/scoped per branch
                    if let ExprKind::Ident(var) = &expr.kind
                        && self.locals.get(var).is_some_and(|b| b.linear)
                    {
                        self.mark_consumed(var, expr.span);
                    }
                    if self.ret_ty != Ty::Unit && ety != Ty::Unknown && ety != Ty::Never {
                        // Allow `return err(...)` in fallible functions
                        let is_err_call = matches!(
                            &expr.kind,
                            ExprKind::Call { callee, .. }
                                if matches!(&callee.kind, ExprKind::Ident(s) if s == "err")
                        );
                        is_err_return = is_err_call && self.can_error;
                        if !is_err_return {
                            let expected = self.ret_ty.clone();
                            self.check_assignable(&expected, &ety, expr.span);
                        }
                    }
                }
                if !is_err_return && !self.ensures_clauses.is_empty() {
                    self.verify_ensures_at_return(opt_expr.as_ref(), stmt.span);
                }
                self.check_unconsumed_linear_on_exit(stmt.span);
            }
            StmtKind::Defer(body) => match body {
                DeferBody::Expr(e) => {
                    // `defer data.close()` schedules consumption at scope exit without consuming `data` now!
                    let mut deferred_var = None;
                    if let ExprKind::MethodCall {
                        receiver, method, ..
                    } = &e.kind
                        && matches!(method.as_str(), "close" | "drop" | "release" | "free")
                        && let ExprKind::Ident(var) = &receiver.kind
                        && let Some(binding) = self.locals.get_mut(var)
                    {
                        binding.deferred_consume = true;
                        deferred_var = Some(var.clone());
                    }
                    if deferred_var.is_none() {
                        self.check_expr(e);
                    }
                }
                DeferBody::Block(b) => {
                    let saved = self.snapshot_linear_states();
                    self.check_block(b);
                    self.restore_linear_states(&saved);
                }
            },
            StmtKind::With {
                effect,
                handler,
                body,
            } => {
                let is_builtin_or_type_handler = matches!(
                    &handler.kind,
                    ExprKind::Ident(h)
                        if matches!(h.as_str(), "MemFs" | "Loopback" | "Deterministic")
                            || self.env.structs.contains_key(h)
                            || self.env.traits.contains_key(h)
                            || self.env.effects.contains_key(h)
                            || self.env.functions.keys().any(|k| {
                                k.starts_with(&format!("{h}__")) || k.starts_with(&format!("{h}_"))
                            })
                );
                if !is_builtin_or_type_handler {
                    self.check_expr(handler);
                }
                if effect == "SysRaw" {
                    self.diags.push(Diagnostic::error(
                        "E0601",
                        Category::Capability,
                        format!(
                            "`with SysRaw = ...` in `{}` is forbidden; `SysRaw` is a privileged capability that cannot be discharged by a local handler",
                            self.fn_name
                        ),
                        stmt.span,
                    ));
                    self.check_block(body);
                } else {
                    let inserted = self.handled_effects.insert(effect.clone());
                    let extra_eff = match &handler.kind {
                        ExprKind::Ident(h) if h == "MemFs" => Some("Fs"),
                        ExprKind::Ident(h) if h == "Loopback" => Some("Net"),
                        ExprKind::Ident(h) if h == "Deterministic" => Some("Clock"),
                        _ => None,
                    };
                    let extra_inserted =
                        extra_eff.is_some_and(|e| self.handled_effects.insert(e.to_string()));
                    self.check_block(body);
                    if extra_inserted && let Some(e) = extra_eff {
                        self.handled_effects.remove(e);
                    }
                    if inserted {
                        self.handled_effects.remove(effect);
                    }
                }
            }
            StmtKind::Trusted { requires, body } => {
                self.uses_trusted = true;
                if !self.policy.allow_sys_raw_for(self.fn_sig_span.file) {
                    self.diags.push(Diagnostic::error(
                        "E0602",
                        Category::Capability,
                        format!(
                            "`trusted` block in `{}` requires `capabilities = [\"sys_raw\"]` in `tektite.toml` and explicit root grant",
                            self.fn_name
                        ),
                        stmt.span,
                    ));
                }
                self.require_effect("SysRaw", stmt.span);
                if requires.is_empty() {
                    self.bare_trusted_blocks += 1;
                } else {
                    for req in requires {
                        self.check_expr(req);
                        match self.solver.prove_expr(req) {
                            ProofResult::Proved => {
                                self.trusted_contracts_proved += 1;
                                self.refinements_proved += 1;
                            }
                            ProofResult::Counterexample(ce) => {
                                let mut d = Diagnostic::error(
                                    "E0706",
                                    Category::Refinement,
                                    format!(
                                        "`trusted requires(...)` precondition in `{}` is not provably satisfied",
                                        self.fn_name
                                    ),
                                    req.span,
                                );
                                for (k, v) in ce {
                                    d = d.with_counterexample(k, v);
                                }
                                self.diags.push(d);
                            }
                            ProofResult::FuelExhausted => {
                                self.diags.push(Diagnostic::error(
                                    "E0702",
                                    Category::Refinement,
                                    format!(
                                        "refinement solver fuel limit exceeded checking `trusted requires(...)` in `{}`",
                                        self.fn_name
                                    ),
                                    req.span,
                                ));
                            }
                        }
                    }
                }
                let prev = self.in_trusted;
                self.in_trusted = true;
                self.check_block(body);
                self.in_trusted = prev;
            }
            StmtKind::For {
                parallel,
                binding,
                value_binding,
                iter,
                invariants,
                decreases,
                body,
            } => {
                if *parallel {
                    self.require_effect("Par", stmt.span);
                }
                let iter_ty = self.check_expr(iter);
                let elem_ty = if value_binding.is_some() {
                    Ty::Str
                } else {
                    match iter_ty {
                        Ty::Range(inner)
                        | Ty::Slice(inner)
                        | Ty::SliceMut(inner)
                        | Ty::Vec(inner) => *inner,
                        Ty::Struct(ref s) if s == "StrVec" => Ty::Str,
                        Ty::ConstArray(ref inner, _) => (**inner).clone(),
                        Ty::Struct(ref s) if s == "ByteBuf" || s == "IntArr" => Ty::I64,
                        _ => Ty::Unknown,
                    }
                };
                let mut mutated = BTreeSet::new();
                collect_mutated_vars_in_block(body, &mut mutated);
                // Prove loop invariants on entry before entering the `for` loop
                for inv in invariants {
                    self.check_expr(inv);
                    self.prove_loop_invariant(inv, "on entry to `for` loop");
                }
                if let Some(dec) = decreases {
                    self.check_expr(dec);
                }
                let saved_solver = self.solver.clone();
                if !invariants.is_empty() {
                    for mv in &mutated {
                        self.invalidate_solver_var(mv);
                    }
                    for inv in invariants {
                        self.solver.assume_expr(inv);
                    }
                }
                if let ExprKind::Range {
                    start,
                    end,
                    inclusive,
                } = &iter.kind
                {
                    let lower_expr = Expr {
                        kind: ExprKind::Binary {
                            op: BinaryOp::Ge,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Ident(binding.clone()),
                                span: stmt.span,
                            }),
                            rhs: start.clone(),
                        },
                        span: stmt.span,
                    };
                    let upper_expr = Expr {
                        kind: ExprKind::Binary {
                            op: if *inclusive {
                                BinaryOp::Le
                            } else {
                                BinaryOp::Lt
                            },
                            lhs: Box::new(Expr {
                                kind: ExprKind::Ident(binding.clone()),
                                span: stmt.span,
                            }),
                            rhs: end.clone(),
                        },
                        span: stmt.span,
                    };
                    self.solver.assume_expr(&lower_expr);
                    self.solver.assume_expr(&upper_expr);
                }
                let prev = self.locals.insert(
                    binding.clone(),
                    LocalBinding {
                        ty: elem_ty,
                        mutable: false,
                        linear: false,
                        state: VarState::Live,
                        def_span: stmt.span,
                        moved_span: None,
                        deferred_consume: false,
                    },
                );
                let prev_val = value_binding.as_ref().map(|vb| {
                    (
                        vb.clone(),
                        self.locals.insert(
                            vb.clone(),
                            LocalBinding {
                                ty: Ty::Str,
                                mutable: false,
                                linear: false,
                                state: VarState::Live,
                                def_span: stmt.span,
                                moved_span: None,
                                deferred_consume: false,
                            },
                        ),
                    )
                });
                let dec_entry = decreases.as_ref().map(|dec| {
                    self.prove_decreases_nonneg(dec, "in `for` loop");
                    self.snapshot_loop_decreases(dec, &mutated)
                });
                self.check_block(body);
                if !block_always_exits(body) {
                    for inv in invariants {
                        self.prove_loop_invariant(inv, "at end of `for` loop body");
                    }
                    if let (Some(dec), Some(dec_before)) = (decreases.as_ref(), dec_entry.as_ref())
                    {
                        self.prove_decreases_strict(dec, dec_before, "in `for` loop");
                    }
                }
                if let Some((vb, pv)) = prev_val {
                    if let Some(p) = pv {
                        self.locals.insert(vb, p);
                    } else {
                        self.locals.remove(&vb);
                    }
                }
                if let Some(p) = prev {
                    self.locals.insert(binding.clone(), p);
                } else {
                    self.locals.remove(binding);
                }
                self.solver = saved_solver;
                for mv in &mutated {
                    self.invalidate_solver_var(mv);
                }
                for inv in invariants {
                    self.solver.assume_expr(inv);
                }
            }
            StmtKind::While {
                cond,
                invariants,
                decreases,
                body,
            } => {
                self.check_expr(cond);
                for inv in invariants {
                    self.check_expr(inv);
                }
                if let Some(dec) = decreases {
                    self.check_expr(dec);
                }
                if self.is_total && decreases.is_none() {
                    self.diags.push(Diagnostic::error(
                        "E0705",
                        Category::Refinement,
                        format!(
                            "`total` function `{}` requires a `decreases` termination measure on `while` loop",
                            self.fn_name
                        ),
                        stmt.span,
                    ));
                }
                let mut mutated = BTreeSet::new();
                collect_mutated_vars_in_block(body, &mut mutated);
                // 1. Base case: prove every loop invariant holds BEFORE entering the loop.
                for inv in invariants {
                    self.prove_loop_invariant(inv, "on entry to `while` loop");
                }
                let saved = self.solver.clone();
                // 2. Inductive step: havoc loop-mutated vars, assume invariants + loop guard.
                for mv in &mutated {
                    self.invalidate_solver_var(mv);
                }
                for inv in invariants {
                    self.solver.assume_expr(inv);
                }
                self.solver.assume_expr(cond);
                let dec_entry = decreases.as_ref().map(|dec| {
                    self.prove_decreases_nonneg(dec, "in `while` loop");
                    self.snapshot_loop_decreases(dec, &mutated)
                });
                self.check_block(body);
                if !block_always_exits(body) {
                    // 3. Re-prove invariants and strict decrease at the back-edge.
                    for inv in invariants {
                        self.prove_loop_invariant(inv, "at end of `while` loop body");
                    }
                    if let (Some(dec), Some(dec_before)) = (decreases.as_ref(), dec_entry.as_ref())
                    {
                        self.prove_decreases_strict(dec, dec_before, "in `while` loop");
                    }
                }
                // 4. Post-loop state: restore pre-loop non-mutated facts, assume invariants + !cond.
                self.solver = saved;
                for mv in &mutated {
                    self.invalidate_solver_var(mv);
                }
                for inv in invariants {
                    self.solver.assume_expr(inv);
                }
                self.solver.assume_negated_expr(cond);
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.check_expr(cond);
                let before_states = self.snapshot_linear_states();
                let saved_solver = self.solver.clone();
                let saved_narrowed = self.narrowed_non_null.clone();

                // Flow-sensitive null narrowing: `if x != null`
                if let ExprKind::Binary {
                    op: BinaryOp::Ne,
                    lhs,
                    rhs,
                } = &cond.kind
                    && let (ExprKind::Ident(v), ExprKind::Null)
                    | (ExprKind::Null, ExprKind::Ident(v)) = (&lhs.kind, &rhs.kind)
                {
                    self.narrowed_non_null.insert(v.clone());
                }
                self.solver.assume_expr(cond);
                self.check_block(then_block);
                let then_states = self.snapshot_linear_states();

                self.solver = saved_solver;
                self.narrowed_non_null = saved_narrowed;

                let mut mutated = BTreeSet::new();
                collect_mutated_vars_in_block(then_block, &mut mutated);
                if let Some(eb) = else_branch {
                    match eb.as_ref() {
                        ElseBranch::Block(b) => collect_mutated_vars_in_block(b, &mut mutated),
                        ElseBranch::If(s) => collect_mutated_vars_in_stmt(s, &mut mutated),
                    }
                    self.restore_linear_states(&before_states);
                    let saved_before_else = self.solver.clone();
                    self.solver.assume_negated_expr(cond);
                    match eb.as_ref() {
                        ElseBranch::Block(b) => self.check_block(b),
                        ElseBranch::If(nested) => self.check_stmt(nested),
                    }
                    self.solver = saved_before_else;
                    let else_states = self.snapshot_linear_states();
                    // Check linearity consistency across branches
                    for (var, &then_st) in &then_states {
                        if let Some(&else_st) = else_states.get(var)
                            && then_st != else_st
                        {
                            self.diags.push(Diagnostic::error(
                                "E0403",
                                Category::Linearity,
                                format!(
                                    "linear resource `{var}` is consumed on one branch of `if` but not the other"
                                ),
                                stmt.span,
                            ));
                        }
                    }
                } else {
                    // If there's no else branch and then_block does NOT always return,
                    // consuming a linear value inside `if` without `else` is a branch leak
                    let then_always_returns = block_always_exits(then_block);
                    if !then_always_returns {
                        for (var, &before_st) in &before_states {
                            if before_st == VarState::Live
                                && then_states.get(var) == Some(&VarState::Consumed)
                            {
                                self.diags.push(Diagnostic::error(
                                    "E0403",
                                    Category::Linearity,
                                    format!(
                                        "linear resource `{var}` is conditionally consumed without an `else` branch"
                                    ),
                                    stmt.span,
                                ));
                            }
                        }
                        self.restore_linear_states(&before_states);
                    } else {
                        // Early-return guard! E.g. `if needle.len > haystack.len { return 0 }`
                        // or `if needle.len == 0 { return }` -> rest of function assumes negation!
                        self.restore_linear_states(&before_states);
                        if let ExprKind::Binary { op, lhs, rhs } = &cond.kind {
                            let negated = match op {
                                BinaryOp::Gt => Some(BinaryOp::Le),
                                BinaryOp::Ge => Some(BinaryOp::Lt),
                                BinaryOp::Lt => Some(BinaryOp::Ge),
                                BinaryOp::Le => Some(BinaryOp::Gt),
                                BinaryOp::Ne => Some(BinaryOp::Eq),
                                // If `x == 0` early-returns and `x` is proven non-negative
                                // (unsigned local or `.len` / `.len()`), then after the `if`, `x > 0`!
                                BinaryOp::Eq if matches!(rhs.kind, ExprKind::Int(0)) => {
                                    let lhs_nonneg = self.solver.is_provably_non_negative(lhs)
                                        || match &lhs.kind {
                                            ExprKind::Field { field, .. } if field == "len" => true,
                                            ExprKind::MethodCall { method, args, .. }
                                                if method == "len" && args.is_empty() =>
                                            {
                                                true
                                            }
                                            ExprKind::Ident(v) => {
                                                self.locals.get(v).is_some_and(|b| {
                                                    matches!(
                                                        b.ty,
                                                        Ty::U8
                                                            | Ty::U16
                                                            | Ty::U32
                                                            | Ty::U64
                                                            | Ty::Usize
                                                    )
                                                })
                                            }
                                            _ => false,
                                        };
                                    if lhs_nonneg { Some(BinaryOp::Gt) } else { None }
                                }
                                _ => None,
                            };
                            if let Some(nop) = negated {
                                let neg_expr = Expr {
                                    kind: ExprKind::Binary {
                                        op: nop,
                                        lhs: lhs.clone(),
                                        rhs: rhs.clone(),
                                    },
                                    span: cond.span,
                                };
                                self.solver.assume_expr(&neg_expr);
                            }
                        }
                    }
                }
                if else_branch.is_some() || !block_always_exits(then_block) {
                    for mv in &mutated {
                        self.invalidate_solver_var(mv);
                    }
                }
            }
            StmtKind::Match { scrutinee, arms } => {
                let scr_ty = self.check_expr(scrutinee);
                let mut covered_variants: BTreeSet<String> = BTreeSet::new();
                let mut has_catchall = false;
                for arm in arms {
                    let mut bound_names: Vec<(String, Option<LocalBinding>)> = Vec::new();
                    match &arm.pattern {
                        Pattern::Wildcard(_) if arm.guard.is_none() => {
                            has_catchall = true;
                        }
                        Pattern::Ident(name, sp) => {
                            if !self.env.const_scalars.contains_key(name)
                                && !self.env.const_strs.contains_key(name)
                            {
                                if arm.guard.is_none() {
                                    has_catchall = true;
                                }
                                let prev = self.locals.insert(
                                    name.clone(),
                                    LocalBinding {
                                        ty: scr_ty.clone(),
                                        mutable: false,
                                        linear: false,
                                        state: VarState::Live,
                                        def_span: *sp,
                                        moved_span: None,
                                        deferred_consume: false,
                                    },
                                );
                                bound_names.push((name.clone(), prev));
                            }
                        }
                        Pattern::Variant { path, args, .. } => {
                            if arm.guard.is_none()
                                && let Some(vname) = path.last()
                            {
                                covered_variants.insert(vname.clone());
                            }
                            let payload_tys = self.resolve_variant_payload_tys(&scr_ty, path);
                            for (i, arg_pat) in args.iter().enumerate() {
                                if let Pattern::Ident(aname, asp) = arg_pat {
                                    let pty = payload_tys.get(i).cloned().unwrap_or(Ty::I64);
                                    let prev = self.locals.insert(
                                        aname.clone(),
                                        LocalBinding {
                                            ty: pty,
                                            mutable: false,
                                            linear: false,
                                            state: VarState::Live,
                                            def_span: *asp,
                                            moved_span: None,
                                            deferred_consume: false,
                                        },
                                    );
                                    bound_names.push((aname.clone(), prev));
                                }
                            }
                        }
                        _ => {}
                    }
                    if let Some(g) = &arm.guard {
                        self.check_expr(g);
                    }
                    match &arm.body {
                        MatchArmBody::Expr(e) => {
                            self.check_expr(e);
                        }
                        MatchArmBody::Block(b) => self.check_block(b),
                    }
                    for (name, prev) in bound_names {
                        if let Some(old) = prev {
                            self.locals.insert(name, old);
                        } else {
                            self.locals.remove(&name);
                        }
                    }
                }
                if !has_catchall
                    && let Ty::Enum(ename) = &scr_ty
                    && let Some(all_variants) = self.env.enums.get(ename)
                {
                    let missing: Vec<&String> = all_variants
                        .iter()
                        .filter(|v| !covered_variants.contains(*v))
                        .collect();
                    if !missing.is_empty() {
                        let missing_list = missing
                            .iter()
                            .map(|v| format!("{ename}::{v}"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.diags.push(Diagnostic::error(
                            "E0215",
                            Category::Type,
                            format!(
                                "non-exhaustive `match` on enum `{ename}`: missing variant(s) {missing_list}"
                            ),
                            scrutinee.span,
                        ));
                    }
                }
            }
            StmtKind::Assign { target, op, value } => {
                if let ExprKind::Ident(var) = &target.kind
                    && let Some(binding) = self.locals.get(var)
                    && !binding.mutable
                {
                    self.diags.push(
                        Diagnostic::error(
                            "E0303",
                            Category::Ownership,
                            format!(
                                "cannot assign to immutable binding `{var}`; declare it with `var`"
                            ),
                            target.span,
                        )
                        .with_secondary(binding.def_span, "immutable binding declared here")
                        .with_fix(
                            "change `let` to `var`",
                            Applicability::MachineApplicable,
                            binding.def_span,
                            format!("var {var}"),
                        ),
                    );
                }
                if let ExprKind::Index { base, .. } = &target.kind
                    && let ExprKind::Ident(bvar) = &base.kind
                    && let Some(binding) = self.locals.get(bvar)
                    && matches!(binding.ty, Ty::Slice(_))
                {
                    self.diags.push(
                        Diagnostic::error(
                            "E0303",
                            Category::Ownership,
                            format!(
                                "cannot assign through immutable `Slice` `{bvar}`; use `SliceMut` via `.as_mut_slice()`"
                            ),
                            target.span,
                        )
                        .with_secondary(binding.def_span, "immutable slice bound here"),
                    );
                }
                let lhs_ty = self.check_expr(target);
                let rhs_ty = self.check_expr(value);
                self.check_assignable(&lhs_ty, &rhs_ty, value.span);
                // Update solver with ghost-renamed prior value so `i = i + 1` / `x += 1` stay provable!
                if let ExprKind::Ident(var) = &target.kind {
                    self.apply_solver_assignment(var, *op, value);
                    if *op == tektite_syntax::ast::AssignOp::Assign {
                        self.assume_call_result_ensures(value, Some(var));
                    }
                } else if let Some(root) = root_ident(target) {
                    self.invalidate_solver_var(&root);
                }
            }
            StmtKind::Expr(e) => {
                self.check_expr(e);
            }
        }
    }

    fn check_expr(&mut self, expr: &Expr) -> Ty {
        match &expr.kind {
            ExprKind::Int(_) => Ty::I64,
            ExprKind::Float(_) => Ty::F64,
            ExprKind::Str(_) => Ty::Str,
            ExprKind::FStr(parts) => {
                for p in parts {
                    if let tektite_syntax::ast::FStrPart::Expr(e)
                    | tektite_syntax::ast::FStrPart::Formatted(e, _) = p
                    {
                        self.check_expr(e);
                    }
                }
                Ty::Str
            }
            ExprKind::Bool(_) => Ty::Bool,
            ExprKind::Null => Ty::Nullable(Box::new(Ty::Unknown)),
            ExprKind::ColumnRef(_) => Ty::Unknown,
            ExprKind::Continue | ExprKind::Break => Ty::Never,
            ExprKind::Ident(name) => {
                if let Some(binding) = self.locals.get(name) {
                    if binding.state == VarState::Consumed {
                        let mut d = Diagnostic::error(
                            if binding.linear { "E0402" } else { "E0302" },
                            if binding.linear {
                                Category::Linearity
                            } else {
                                Category::Ownership
                            },
                            format!("use of moved/consumed value `{name}`"),
                            expr.span,
                        );
                        if let Some(ms) = binding.moved_span {
                            d = d.with_secondary(ms, "value was moved or consumed here");
                        }
                        self.diags.push(d);
                    }
                    if self.narrowed_non_null.contains(name)
                        && let Ty::Nullable(inner) = &binding.ty
                    {
                        return (**inner).clone();
                    }
                    return binding.ty.clone();
                }
                // Builtin namespaces/types/constants
                if matches!(
                    name.as_str(),
                    "Fs" | "Net"
                        | "Db"
                        | "Clock"
                        | "Rand"
                        | "Stdout"
                        | "Stderr"
                        | "Env"
                        | "Trace"
                        | "cli"
                        | "http"
                        | "sqlite"
                        | "parquet"
                        | "sys"
                        | "desc"
                        | "asc"
                        | "StrMap"
                        | "StrVec"
                        | "Bytes"
                        | "Self"
                        | "_"
                        | "MemFs"
                        | "Loopback"
                        | "Deterministic"
                        | "Option"
                        | "Result"
                        | "Some"
                        | "Ok"
                        | "Err"
                        | "std"
                        | "SysRaw"
                        | "ProcExec"
                        | "Console"
                        | "FileSystem"
                        | "InMemoryDb"
                        | "SystemClock"
                ) {
                    return Ty::Unknown;
                }
                if self.env.imported_namespaces.contains(name)
                    || self.env.std_namespaces.contains(name)
                    || self.env.effects.contains_key(name)
                {
                    return Ty::Unknown;
                }
                if self.env.enums.contains_key(name) {
                    return Ty::Enum(name.clone());
                }
                if self.env.extern_fns.contains_key(name) {
                    return Ty::I64;
                }
                if name == "None" {
                    return Ty::Option(Box::new(Ty::Unknown));
                }
                if let Some((cty, _)) = self.env.const_scalars.get(name) {
                    return cty.clone();
                }
                if self.env.const_strs.contains_key(name) {
                    return Ty::Str;
                }
                if let Some((elem_ty, vals)) = self.env.const_arrays.get(name) {
                    return Ty::ConstArray(Box::new(elem_ty.clone()), vals.len());
                }
                if name == "ByteBuf" {
                    return Ty::Struct("ByteBuf".to_string());
                }
                if name == "IntArr" {
                    return Ty::Struct("IntArr".to_string());
                }
                if name == "Vec" {
                    return Ty::Vec(Box::new(Ty::Unknown));
                }
                if name == "Map" {
                    return Ty::Map(Box::new(Ty::Unknown), Box::new(Ty::Unknown));
                }
                if self.env.bitstructs.contains_key(name) {
                    return Ty::BitStruct(name.clone());
                }
                if self.env.structs.contains_key(name) {
                    return Ty::Struct(name.clone());
                }
                if let Some(finfo) = self.env.functions.get(name) {
                    if finfo.visibility == tektite_syntax::ast::Visibility::Private
                        && finfo.def_file != expr.span.file
                    {
                        self.diags.push(Diagnostic::error(
                            "E0217",
                            Category::Type,
                            format!(
                                "function `{name}` is private to another module and cannot be referenced here"
                            ),
                            expr.span,
                        ));
                    }
                    if finfo.needs.iter().any(|e| e == "SysRaw")
                        && !self.policy.allow_sys_raw_for(self.fn_sig_span.file)
                    {
                        self.diags.push(Diagnostic::error(
                            "E0601",
                            Category::Capability,
                            format!(
                                "function `{name}` requires `SysRaw` and cannot be referenced without `SysRaw` capability"
                            ),
                            expr.span,
                        ));
                    }
                    return Ty::I64;
                }
                if !name.starts_with("__") {
                    self.diags.push(Diagnostic::error(
                        "E0221",
                        Category::Name,
                        format!("undefined identifier `{name}`"),
                        expr.span,
                    ));
                }
                Ty::Unknown
            }
            ExprKind::MacroCall { name, args } => {
                for a in args {
                    self.check_expr(&a.value);
                }
                match name.as_str() {
                    "embed_file" => Ty::Slice(Box::new(Ty::U8)),
                    "embed_dir" => {
                        Ty::Map(Box::new(Ty::Str), Box::new(Ty::Slice(Box::new(Ty::U8))))
                    }
                    _ => Ty::Unknown,
                }
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Inout => {
                    if let Some(root) = root_ident(inner)
                        && let Some(b) = self.locals.get(&root)
                        && !b.mutable
                    {
                        self.diags.push(Diagnostic::error(
                            "E0304",
                            Category::Ownership,
                            format!("cannot pass immutable binding `{root}` as `inout`"),
                            expr.span,
                        ));
                    }
                    let inner_ty = self.check_expr(inner);
                    if let Some(root) = root_ident(inner) {
                        self.invalidate_solver_var(&root);
                    }
                    if inner_ty != Ty::Unknown {
                        inner_ty
                    } else {
                        self.locals
                            .get(root_ident(inner).as_deref().unwrap_or(""))
                            .map_or(Ty::Unknown, |b| b.ty.clone())
                    }
                }
                UnaryOp::Sink => {
                    let ty = self.check_expr(inner);
                    if let ExprKind::Ident(var) = &inner.kind {
                        self.mark_consumed(var, expr.span);
                    }
                    ty
                }
                UnaryOp::Not => {
                    self.check_expr(inner);
                    Ty::Bool
                }
                UnaryOp::Neg => self.check_expr(inner),
            },
            ExprKind::Binary { op, lhs, rhs } => {
                let lt = self.check_expr(lhs);
                let rt = self.check_expr(rhs);
                match op {
                    BinaryOp::Coalesce => match lt {
                        Ty::Option(inner) | Ty::Result(inner, _) => {
                            if *inner != Ty::Unknown {
                                *inner
                            } else {
                                rt
                            }
                        }
                        other => {
                            if other != Ty::Unknown {
                                other
                            } else {
                                rt
                            }
                        }
                    },
                    BinaryOp::Or
                    | BinaryOp::And
                    | BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge => Ty::Bool,
                    _ => {
                        if lt.is_float() || rt.is_float() {
                            Ty::F64
                        } else if lt != Ty::Unknown {
                            lt
                        } else {
                            rt
                        }
                    }
                }
            }
            ExprKind::Range { start, end, .. } => {
                let st = self.check_expr(start);
                let _et = self.check_expr(end);
                Ty::Range(Box::new(st))
            }
            ExprKind::Index { base, index } => {
                let base_ty = self.check_expr(base);
                let idx_ty = self.check_expr(index);
                // Refinement bounds check for scalar index `arr[i]` AND slice range `arr[lo..hi]`
                if let ExprKind::Ident(arr_name) = &base.kind {
                    let len_var = format!("{arr_name}.len");
                    match &index.kind {
                        ExprKind::Range { start, end, .. } => {
                            self.bounds_checks_total += 1;
                            if self.solver.prove_range_in_bounds(&len_var, start, end)
                                == ProofResult::Proved
                            {
                                self.bounds_checks_elided += 1;
                                self.elided_bounds_spans.insert(expr.span);
                                self.refinements_proved += 1;
                            }
                        }
                        ExprKind::Ident(idx_name) => {
                            self.bounds_checks_total += 1;
                            if self.solver.prove_index_in_bounds(&len_var, idx_name)
                                == ProofResult::Proved
                            {
                                self.bounds_checks_elided += 1;
                                self.elided_bounds_spans.insert(expr.span);
                                self.refinements_proved += 1;
                            }
                        }
                        _ => {}
                    }
                }
                if matches!(idx_ty, Ty::Range(_)) {
                    return base_ty;
                }
                match base_ty {
                    Ty::Slice(inner)
                    | Ty::SliceMut(inner)
                    | Ty::Vec(inner)
                    | Ty::ConstArray(inner, _) => *inner,
                    Ty::Map(_, val) => *val,
                    Ty::Struct(s) if s == "ByteBuf" || s == "IntArr" => Ty::I64,
                    _ => Ty::Unknown,
                }
            }
            ExprKind::Field { base, field } => {
                if let ExprKind::Ident(ename) = &base.kind
                    && self.env.enums.contains_key(ename)
                {
                    return Ty::Enum(ename.clone());
                }
                // Qualified module constant `mod_name::CONST`
                if let ExprKind::Ident(ns) = &base.kind
                    && !self.locals.contains_key(ns)
                    && !self.env.structs.contains_key(ns)
                    && !self.env.enums.contains_key(ns)
                    && !self.env.bitstructs.contains_key(ns)
                {
                    if let Some((cty, _)) = self
                        .env
                        .const_scalars
                        .get(&format!("{ns}__{field}"))
                        .or_else(|| self.env.const_scalars.get(field))
                    {
                        return cty.clone();
                    }
                    if self.env.const_strs.contains_key(&format!("{ns}__{field}"))
                        || self.env.const_strs.contains_key(field)
                    {
                        return Ty::Str;
                    }
                    if let Some(finfo) = self
                        .env
                        .functions
                        .get(&format!("{ns}__{field}"))
                        .or_else(|| self.env.functions.get(field))
                    {
                        if finfo.visibility == tektite_syntax::ast::Visibility::Private
                            && finfo.def_file != expr.span.file
                        {
                            self.diags.push(Diagnostic::error(
                                "E0217",
                                Category::Type,
                                format!(
                                    "function `{ns}::{field}` is private to another module and cannot be referenced here"
                                ),
                                expr.span,
                            ));
                        }
                        if finfo.needs.iter().any(|e| e == "SysRaw")
                            && !self.policy.allow_sys_raw_for(self.fn_sig_span.file)
                        {
                            self.diags.push(Diagnostic::error(
                                "E0601",
                                Category::Capability,
                                format!(
                                    "function `{ns}::{field}` requires `SysRaw` and cannot be referenced without `SysRaw` capability"
                                ),
                                expr.span,
                            ));
                        }
                        return Ty::I64;
                    }
                }
                let bty = self.check_expr(base);
                match bty {
                    Ty::Slice(_)
                    | Ty::SliceMut(_)
                    | Ty::Vec(_)
                    | Ty::Str
                    | Ty::ConstArray(_, _)
                        if field == "len" =>
                    {
                        Ty::Usize
                    }
                    Ty::Struct(s) if (s == "ByteBuf" || s == "IntArr") && field == "len" => Ty::I64,
                    Ty::BitStruct(bs_name) if field == "SIZE" => {
                        let _ = bs_name;
                        Ty::Usize
                    }
                    Ty::BitStruct(bs_name) => self
                        .env
                        .bitstructs
                        .get(&bs_name)
                        .and_then(|bs| bs.fields.iter().find(|f| f.name == *field))
                        .map_or(Ty::Unknown, |f| f.ty.clone()),
                    Ty::Struct(sname) => self
                        .env
                        .structs
                        .get(&sname)
                        .and_then(|s| s.fields.iter().find(|(n, _, _)| n == field))
                        .map_or(Ty::Unknown, |(_, t, _)| t.clone()),
                    _ => Ty::Unknown,
                }
            }
            ExprKind::Try(inner) => {
                let ty = self.check_expr(inner);
                if !self.can_error {
                    self.diags.push(Diagnostic::error(
                        "E0211",
                        Category::Type,
                        format!(
                            "`?` operator used in function `{}` which does not declare an error return type `! E`",
                            self.fn_name
                        ),
                        expr.span,
                    ));
                }
                // Check if any live linear resource lacks a `defer` on early `?` exit
                for (name, binding) in &self.locals {
                    if binding.linear
                        && binding.state == VarState::Live
                        && !binding.deferred_consume
                    {
                        self.diags.push(Diagnostic::error(
                            "E0401",
                            Category::Linearity,
                            format!(
                                "linear resource `{name}` would leak on `?` early return; add `defer {name}.close()`"
                            ),
                            expr.span,
                        ));
                    }
                }
                match ty {
                    Ty::Option(inner) => *inner,
                    Ty::Result(ok, _) => *ok,
                    Ty::Enum(ref e) if e == "Result" || e == "Option" => Ty::Unknown,
                    other => other,
                }
            }
            ExprKind::Unwrap(inner) => match self.check_expr(inner) {
                Ty::Nullable(t) => *t,
                other => other,
            },
            ExprKind::Catch {
                expr: inner,
                handler,
                ..
            } => {
                let ty = self.check_expr(inner);
                match handler {
                    CatchHandler::Block(b) => self.check_block(b),
                    CatchHandler::Expr(e) => {
                        self.check_expr(e);
                    }
                }
                ty
            }
            ExprKind::Call {
                callee,
                type_args,
                args,
            } => {
                // Check MVS aliasing across call arguments
                self.check_mvs_call_aliasing(args, expr.span);
                let pre_call_solver = self.solver.clone();

                // Primitive numeric casts like `f64(x)`, `u64(x)`, `i64(x)`
                if let ExprKind::Ident(fname) = &callee.kind {
                    let arg_tys: Vec<Ty> = args.iter().map(|a| self.check_expr(&a.value)).collect();
                    if let Some(eff) = intrinsic_inferred_effect(fname.as_str()) {
                        self.inferred_effects.insert(eff.to_string());
                    }
                    match fname.as_str() {
                        "f64"
                        | "str_to_f64"
                        | "f64_from_bits"
                        | "sqlite_col_f64"
                        | "buf_parse_f64_range"
                        | "arr_dot_f64_range"
                        | "json_get_f64"
                        | "df_col_f64"
                        | "arr_sum_f64"
                        | "arr_min_f64"
                        | "arr_max_f64"
                        | "gpu_reduce_sum_f32"
                        | "gpu_reduce_f64"
                        | "jit_call_f64_1"
                        | "jit_call_f64_2" => {
                            return Ty::F64;
                        }
                        "mem_load_f32" | "mem_load_f64" | "ptr_get_f64" | "jit_call_ptr_f64_1"
                        | "jit_call_ptr_f64_2" => {
                            self.require_sys_raw_trusted(fname, expr.span);
                            return Ty::F64;
                        }
                        "f32" => return Ty::F32,
                        "u64" => return Ty::U64,
                        "u32" => return Ty::U32,
                        "u16" => return Ty::U16,
                        "u8" => return Ty::U8,
                        "usize" => return Ty::Usize,
                        "i64" => return Ty::I64,
                        "i32" => return Ty::I32,
                        "i16" => return Ty::I16,
                        "i8" => return Ty::I8,
                        "isize" => return Ty::Isize,
                        "sum" | "avg" | "min" | "max" => return Ty::F64,
                        "count" => return Ty::U64,
                        "Some" => {
                            let inner = arg_tys.first().cloned().unwrap_or(Ty::Unknown);
                            return Ty::Option(Box::new(inner));
                        }
                        "Ok" => {
                            let ok_ty = arg_tys.first().cloned().unwrap_or(Ty::Unknown);
                            return Ty::Result(Box::new(ok_ty), Box::new(Ty::Unknown));
                        }
                        "Err" => {
                            let err_ty = arg_tys.first().cloned().unwrap_or(Ty::Unknown);
                            return Ty::Result(Box::new(Ty::Unknown), Box::new(err_ty));
                        }
                        "vec_new" | "vec_with_capacity" => return Ty::Vec(Box::new(Ty::Unknown)),
                        "map_new" | "map_with_capacity" => {
                            return Ty::Map(Box::new(Ty::Unknown), Box::new(Ty::Unknown));
                        }
                        "buf_as_slice" | "slice_sub" | "str_as_bytes" => {
                            return Ty::Slice(Box::new(Ty::U8));
                        }
                        "buf_as_mut_slice" => return Ty::SliceMut(Box::new(Ty::U8)),
                        "arr_as_slice" => return Ty::Slice(Box::new(Ty::I64)),
                        "arr_as_mut_slice" => return Ty::SliceMut(Box::new(Ty::I64)),
                        "generate_synthetic_trades" => return Ty::Table(BTreeMap::new()),
                        "buf_crc32" | "buf_crc32_range" | "f64_to_bits" | "str_ptr"
                        | "str_hash_i64" => return Ty::I64,
                        "smap_new" | "smap_named" => return Ty::Struct("StrMap".to_string()),
                        "svec_new" | "io_read_lines" | "sha256_files" | "fs_readdir"
                        | "fs_walk" | "env_list" => {
                            return Ty::Struct("StrVec".to_string());
                        }
                        "bytes_new"
                        | "bytes_from_str"
                        | "bytes_slice"
                        | "base64_decode"
                        | "crypto_sha1_buf"
                        | "l3_build_udp"
                        | "ws_encode_text"
                        | "mux_recv_bytes"
                        | "mux_poll_control"
                        | "mux_tcp_roundtrip"
                        | "mux_stdio_roundtrip"
                        | "io_read_chunk"
                        | "ui_encode_png"
                        | "img_encode_png"
                        | "img_encode_bmp"
                        | "img_encode_ppm"
                        | "audio_encode_wav"
                        | "cbor_encode_json"
                        | "msgpack_encode_json"
                        | "lz4_compress"
                        | "lz4_decompress"
                        | "bytes_from_buf"
                        | "web_req_body_bytes"
                        | "zip_finish"
                        | "zip_read_bytes" => {
                            return Ty::Struct("Bytes".to_string());
                        }
                        "fd_read" | "fd_read_exact" | "fd_pread" => {
                            self.require_sys_raw_trusted(fname, expr.span);
                            return Ty::Struct("Bytes".to_string());
                        }
                        "bytebuf_new" | "bytebuf_from_str" | "bytebuf_read_file" => {
                            return Ty::Struct("ByteBuf".to_string());
                        }
                        "intarr_new" => {
                            return Ty::Struct("IntArr".to_string());
                        }
                        "str_from_i64"
                        | "str_from_f64"
                        | "str_from_bool"
                        | "str_concat"
                        | "str_slice"
                        | "str_trim"
                        | "str_split_get"
                        | "str_replace"
                        | "fs_read_str"
                        | "ns_read_str"
                        | "json_get_str"
                        | "json_get_raw"
                        | "json_arr_get"
                        | "json_kv_i64"
                        | "parquet_read_json"
                        | "parquet_metadata_json"
                        | "df_schema_json"
                        | "df_col_stats"
                        | "df_col_str"
                        | "gpu_device_name"
                        | "gpu_backend_name"
                        | "jit_last_error"
                        | "dl_error"
                        | "http_get_body"
                        | "cli_arg"
                        | "cli_subcommand"
                        | "cli_get"
                        | "cli_passthrough_cmd"
                        | "cli_passthrough_args"
                        | "cli_passthrough_get"
                        | "cli_output"
                        | "http_req_method"
                        | "http_req_uri"
                        | "http_req_headers_json"
                        | "http_req_body"
                        | "http_fetch_body"
                        | "http_client_request"
                        | "http_client_post"
                        | "http_resp_headers_json"
                        | "http_resp_header"
                        | "http_resp_body"
                        | "http_stream_read_sse"
                        | "web_params_json"
                        | "regex_find"
                        | "regex_captures_json"
                        | "regex_find_all_json"
                        | "regex_replace"
                        | "regex_replace_all"
                        | "time_utc_rfc3339"
                        | "net_peer_ip"
                        | "tls_kx_group"
                        | "tls_last_error"
                        | "json_escape"
                        | "data_flatten_metrics"
                        | "smap_get"
                        | "smap_key_at"
                        | "smap_val_at"
                        | "shared_str_get"
                        | "cli_argv0"
                        | "sys_signal_name"
                        | "svec_get"
                        | "svec_join"
                        | "io_read_line"
                        | "io_wc_stream"
                        | "fs_mode_str"
                        | "fs_mtime_str"
                        | "fs_readlink"
                        | "fs_realpath"
                        | "buf_to_str"
                        | "slice_to_str"
                        | "sys_username"
                        | "sys_groupname"
                        | "str_to_lower"
                        | "str_to_upper"
                        | "str_pad_left"
                        | "str_pad_right"
                        | "path_basename"
                        | "path_dirname"
                        | "path_ext"
                        | "path_join"
                        | "sha256_str"
                        | "sha256_file"
                        | "sys_errno_lookup"
                        | "swiss_applet_help"
                        | "embed_str"
                        | "embed_file"
                        | "web_match"
                        | "web_param"
                        | "web_query"
                        | "web_header"
                        | "web_cors_headers"
                        | "web_proxy_forward"
                        | "web_req_read"
                        | "web_req_field"
                        | "web_ws_recv"
                        | "cfg_get"
                        | "redis_cmd"
                        | "pg_query"
                        | "tui_read_key"
                        | "tui_poll_event"
                        | "tui_box"
                        | "tui_sparkline"
                        | "tui_bar"
                        | "tui_sys_telemetry"
                        | "auth_hash_password"
                        | "auth_jwt_sign"
                        | "auth_jwt_verify"
                        | "auth_sign_cookie"
                        | "auth_verify_cookie"
                        | "auth_bearer"
                        | "auth_basic_user"
                        | "auth_basic_pass"
                        | "web_form_get"
                        | "web_cookie_get"
                        | "web_cookie_set"
                        | "web_html_escape"
                        | "web_etag"
                        | "web_json_get"
                        | "web_asset_etag"
                        | "web_asset_mime"
                        | "web_req_tag"
                        | "web_req_header"
                        | "web_req_cookie"
                        | "web_client_ip"
                        | "web_multipart_get"
                        | "web_multipart_filename"
                        | "auth_hash_password_argon2"
                        | "auth_ed25519_keypair"
                        | "auth_jwt_sign_ed25519"
                        | "auth_jwt_verify_ed25519"
                        | "auth_jwt_verify_rs256_jwk"
                        | "blake3_hex_buf"
                        | "toml_to_json"
                        | "webpush_vapid_keygen"
                        | "webpush_vapid_jwt"
                        | "auth_csrf_token"
                        | "auth_webauthn_challenge"
                        | "auth_webauthn_verify_register"
                        | "redis_pool_cmd"
                        | "pg_pool_query"
                        | "web_proxy_forward_safe"
                        | "auth_hash_password_argon2_params"
                        | "redis_cmd_args"
                        | "redis_pool_cmd_args"
                        | "pg_query_params"
                        | "pg_pool_query_params"
                        | "env_get"
                        | "cwd_str"
                        | "stdin_read_line"
                        | "sqlite_query_str"
                        | "sqlite_query_rows_str"
                        | "sqlite_query_json"
                        | "sqlite_stmt_query_json"
                        | "sqlite_col_str"
                        | "test_tempdir"
                        | "test_path_join"
                        | "test_proc_stdout"
                        | "test_proc_stderr"
                        | "test_http_url"
                        | "test_http_post_body"
                        | "bytes_to_str"
                        | "base64_encode"
                        | "base64_encode_buf"
                        | "fs_statfs_json"
                        | "ninep_l_read_str"
                        | "l3_udp_payload_str"
                        | "l3_udp_echo_roundtrip"
                        | "l3_tcp_echo_roundtrip"
                        | "ws_decode_text"
                        | "k8s_ephemeral_patch"
                        | "k8s_kubeconfig_server"
                        | "proc_read_line"
                        | "sbuf_finish"
                        | "ui_last_event_id"
                        | "ui_focused_id"
                        | "ui_hovered_id"
                        | "ui_last_key"
                        | "ui_input_value"
                        | "dom_value"
                        | "dom_str_get"
                        | "dom_escape_html"
                        | "dom_url_encode"
                        | "dom_storage_get"
                        | "dom_event_action"
                        | "dom_event_id"
                        | "dom_event_key"
                        | "dom_get_theme"
                        | "dom_route"
                        | "dom_store_get"
                        | "dom_store_id_at"
                        | "dom_store_view_id_at"
                        | "dom_store_field"
                        | "dom_json_get"
                        | "dom_boot_js"
                        | "dom_ui_css"
                        | "dom_brand_svg"
                        | "dom_last_toast"
                        | "dom_get_text"
                        | "dom_get_html"
                        | "ui_export_svg"
                        | "svg_to_str"
                        | "yaml_to_json"
                        | "json_to_yaml"
                        | "yaml_get"
                        | "cbor_decode_json"
                        | "msgpack_decode_json"
                        | "md_to_html"
                        | "zip_list_json"
                        | "zip_read_str"
                        | "git_head_branch"
                        | "git_head_commit"
                        | "git_blob_hash" => return Ty::Str,
                        "proc_exec_stdout" => {
                            self.require_proc_exec_or_sys_raw(fname, expr.span);
                            return Ty::Str;
                        }
                        "sys_mount_9p_cmd"
                        | "sys_resolve_beneath_path"
                        | "sys_nix_closure"
                        | "sys_write_resolv_conf"
                        | "mem_str_slice" => {
                            self.require_sys_raw_trusted(fname, expr.span);
                            return Ty::Str;
                        }
                        "blake3_i64"
                        | "sha256_i64"
                        | "csprng_i64"
                        | "par_sum"
                        | "vec_search_count"
                        | "sqlite_seed_count"
                        | "ns_new"
                        | "ns_put_i64"
                        | "ns_get_i64"
                        | "vec_push"
                        | "vec_get"
                        | "vec_set"
                        | "vec_len"
                        | "vec_sum"
                        | "vec_sort"
                        | "vec_pop"
                        | "vec_free"
                        | "map_set"
                        | "map_get"
                        | "map_has"
                        | "map_del"
                        | "map_len"
                        | "map_free"
                        | "str_len"
                        | "str_eq"
                        | "str_cmp"
                        | "str_blake3_i64"
                        | "str_free"
                        | "str_print"
                        | "str_contains"
                        | "str_count"
                        | "str_starts_with"
                        | "str_ends_with"
                        | "str_split_count"
                        | "str_to_i64"
                        | "eprint_str"
                        | "env_has"
                        | "pipe_new"
                        | "pipe_write_i64"
                        | "pipe_read_i64"
                        | "rfork_attenuate"
                        | "fs_write_str"
                        | "fs_append_str"
                        | "fs_exists_str"
                        | "fs_remove"
                        | "fs_mkdir_all"
                        | "sqlite_open_str"
                        | "sqlite_exec_str"
                        | "sqlite_query_i64_str"
                        | "sqlite_close"
                        | "sqlite_prepare"
                        | "sqlite_bind_i64"
                        | "sqlite_bind_f64"
                        | "sqlite_bind_f64_bits"
                        | "sqlite_bind_str"
                        | "sqlite_bind_buf"
                        | "sqlite_col_to_buf"
                        | "sqlite_bind_null"
                        | "sqlite_step"
                        | "sqlite_col_count"
                        | "sqlite_col_type"
                        | "sqlite_col_i64"
                        | "sqlite_col_f64_bits"
                        | "sqlite_reset"
                        | "sqlite_finalize"
                        | "ns_write_str"
                        | "json_get_i64"
                        | "json_get_i64_or"
                        | "json_get_f64_bits"
                        | "json_has"
                        | "json_arr_len"
                        | "base64_decode_to_buf"
                        | "web_ws_send_bin"
                        | "web_ws_recv_buf"
                        | "web_ws_set_timeout"
                        | "lz4_compress_buf"
                        | "lz4_decompress_buf"
                        | "buf_from_bytes"
                        | "sys_open_url"
                        | "parquet_writer_new"
                        | "parquet_writer_push_i64"
                        | "parquet_writer_push_f64"
                        | "parquet_writer_push_f64_bits"
                        | "parquet_writer_push_str"
                        | "parquet_writer_push_bool"
                        | "parquet_writer_push_null"
                        | "parquet_writer_flush"
                        | "parquet_writer_close"
                        | "parquet_read_row_groups"
                        | "df_read_parquet"
                        | "df_read_parquet_bytes"
                        | "df_read_parquet_row_groups"
                        | "df_read_csv"
                        | "df_read_jsonl"
                        | "df_free"
                        | "df_row_count"
                        | "df_col_count"
                        | "df_filter_cmp"
                        | "df_hash_join"
                        | "df_group_agg"
                        | "df_sort"
                        | "df_slice"
                        | "df_to_arrow_ipc_buf"
                        | "df_col_is_null"
                        | "df_col_i64"
                        | "df_col_f64_bits"
                        | "df_new_empty"
                        | "df_add_col_i64_arr"
                        | "df_add_col_f64_arr"
                        | "df_add_col_str_svec"
                        | "df_col_idx"
                        | "df_col_to_arr_i64"
                        | "df_col_to_arr_f64"
                        | "buf_to_lower"
                        | "buf_to_upper"
                        | "buf_xor_mask"
                        | "buf_is_ascii"
                        | "buf_utf8_validate"
                        | "arr_sum_i64"
                        | "arr_min_i64"
                        | "arr_max_i64"
                        | "arr_axpy_f64"
                        | "arr_add_f64"
                        | "arr_mul_f64"
                        | "arr_matmul_f64"
                        | "buf_find_all_byte"
                        | "arr_sub_f64"
                        | "arr_div_f64"
                        | "arr_fma_f64"
                        | "arr_scale_f64"
                        | "arr_add_scalar_f64"
                        | "arr_unary_f64"
                        | "arr_filter_mask_f64"
                        | "arr_gemm_f64"
                        | "arr_sort_f64"
                        | "arr_argsort_f64"
                        | "arr_take_f64"
                        | "arr_cmp_f64"
                        | "arr_cmp_scalar_f64"
                        | "gpu_init"
                        | "gpu_free"
                        | "gpu_is_hardware"
                        | "gpu_buf_new"
                        | "gpu_buf_from_arr_f32"
                        | "gpu_buf_from_arr_f64"
                        | "gpu_buf_from_arr_u64"
                        | "gpu_buf_from_buf"
                        | "gpu_buf_read_to_arr_f32"
                        | "gpu_buf_read_to_arr_f64"
                        | "gpu_buf_read_to_arr_u64"
                        | "gpu_buf_read_to_buf"
                        | "gpu_buf_free"
                        | "gpu_matmul_f32"
                        | "gpu_dot_batch_f32"
                        | "gpu_axpy_f32"
                        | "gpu_elementwise_f32"
                        | "gpu_kernel_wgsl"
                        | "gpu_dispatch3"
                        | "gpu_kernel_free"
                        | "gpu_available"
                        | "gpu_sync"
                        | "gpu_buf_upload"
                        | "gpu_buf_download"
                        | "gpu_gemm_f64"
                        | "gpu_gemm_f32"
                        | "gpu_ewise_f64"
                        | "gpu_fft_f64"
                        | "gpu_radix_sort_u64"
                        | "gpu_dispatch"
                        | "fn_addr"
                        | "jit_available"
                        | "jit_ctx_new"
                        | "jit_ctx_free"
                        | "jit_fn_begin"
                        | "jit_fn_begin_sig"
                        | "jit_fn_finalize"
                        | "jit_block_new"
                        | "jit_block_switch"
                        | "jit_block_seal"
                        | "jit_seal_all"
                        | "jit_param"
                        | "jit_var_new"
                        | "jit_var_def"
                        | "jit_var_use"
                        | "jit_iconst"
                        | "jit_fconst"
                        | "jit_ibinop"
                        | "jit_ibinop_ovf"
                        | "jit_fbinop"
                        | "jit_funary"
                        | "jit_fabs"
                        | "jit_icmp"
                        | "jit_fcmp"
                        | "jit_cast"
                        | "jit_select"
                        | "jit_jump"
                        | "jit_brif"
                        | "jit_call_self0"
                        | "jit_call_self1"
                        | "jit_call_self2"
                        | "jit_call_self3"
                        | "jit_call_self4"
                        | "jit_call_self5"
                        | "jit_call_self6"
                        | "jit_call_fn0"
                        | "jit_call_fn1"
                        | "jit_call_fn2"
                        | "jit_call_fn3"
                        | "jit_call_fn4"
                        | "jit_call_fn5"
                        | "jit_call_fn6"
                        | "jit_ret"
                        | "jit_ret_void"
                        | "jit_call0"
                        | "jit_call1"
                        | "jit_call2"
                        | "jit_call3"
                        | "jit_call4"
                        | "jit_call5"
                        | "jit_call6"
                        | "http_get_status"
                        | "cli_arg_count"
                        | "test_seed"
                        | "test_proc_exit"
                        | "test_http_start"
                        | "test_http_post_status"
                        | "test_mock_http"
                        | "test_mock_fs"
                        | "test_mock_reset"
                        | "test_fuzz_i64"
                        | "test_alloc_count"
                        | "test_budget_reset"
                        | "assert_max_allocs"
                        | "__effect_push"
                        | "__effect_pop"
                        | "task_scope_begin"
                        | "task_scope_end"
                        | "task_cancel"
                        | "task_is_cancelled"
                        | "task_sleep_ms"
                        | "task_race2_winner"
                        | "task_virtual_now_ms"
                        | "task_set_deterministic"
                        | "rt_live_handles"
                        | "rt_mem_stats"
                        | "bytes_len"
                        | "bytes_push_u8"
                        | "bytes_push_u16_le"
                        | "bytes_push_u16_be"
                        | "bytes_push_u32_le"
                        | "bytes_push_u32_be"
                        | "bytes_push_u64_le"
                        | "bytes_push_u64_be"
                        | "bytes_push_bytes"
                        | "bytes_get_u8"
                        | "bytes_set_u8"
                        | "bytes_read_u16_le"
                        | "bytes_read_u16_be"
                        | "bytes_read_u32_le"
                        | "bytes_read_u32_be"
                        | "bytes_read_u64_le"
                        | "bytes_read_u64_be"
                        | "bytes_eq"
                        | "bytes_free"
                        | "sys_getpid"
                        | "sys_getuid"
                        | "sys_last_errno"
                        | "sys_resolve_beneath"
                        | "sys_userns_available"
                        | "sys_tun_available"
                        | "sys_install_signals"
                        | "sys_poll_signal"
                        | "sys_tty_cols"
                        | "sys_tty_rows"
                        | "sys_poll_fd"
                        | "proc_write_line"
                        | "proc_wait"
                        | "chan_new"
                        | "chan_send"
                        | "chan_try_send"
                        | "chan_recv"
                        | "chan_try_recv"
                        | "chan_select2"
                        | "chan_len"
                        | "chan_close"
                        | "atomic_new"
                        | "atomic_load"
                        | "atomic_store"
                        | "atomic_add"
                        | "atomic_cas"
                        | "atomic_free"
                        | "mutex_new"
                        | "mutex_lock"
                        | "mutex_unlock"
                        | "mutex_free"
                        | "rwlock_new"
                        | "rwlock_read_lock"
                        | "rwlock_read_unlock"
                        | "rwlock_write_lock"
                        | "rwlock_write_unlock"
                        | "rwlock_free"
                        | "sync_chan_new"
                        | "sync_chan_send"
                        | "sync_chan_recv"
                        | "sync_chan_try_recv"
                        | "sync_chan_close"
                        | "sync_chan_free"
                        | "thread_join"
                        | "closure_free"
                        | "call_closure"
                        | "call_closure1"
                        | "call_closure2"
                        | "ui_app_new"
                        | "ui_set_theme"
                        | "ui_begin_frame"
                        | "ui_end_frame"
                        | "ui_col_begin"
                        | "ui_col_end"
                        | "ui_row_begin"
                        | "ui_row_end"
                        | "ui_card_begin"
                        | "ui_card_end"
                        | "ui_heading"
                        | "ui_label"
                        | "ui_badge"
                        | "ui_button"
                        | "ui_switch"
                        | "ui_progress"
                        | "ui_slider"
                        | "ui_slider_value"
                        | "ui_split_begin"
                        | "ui_split_end"
                        | "ui_tabs"
                        | "ui_tab_active"
                        | "ui_checkbox"
                        | "ui_radio"
                        | "ui_kpi"
                        | "ui_sparkline"
                        | "ui_table_begin"
                        | "ui_table_row"
                        | "ui_table_end"
                        | "ui_toast"
                        | "ui_hover_at"
                        | "ui_resize"
                        | "ui_width"
                        | "ui_height"
                        | "ui_input"
                        | "ui_scroll_begin"
                        | "ui_scroll_end"
                        | "ui_scroll_by"
                        | "ui_focus_id"
                        | "ui_type_text"
                        | "ui_backspace"
                        | "dom_set_text"
                        | "dom_set_html"
                        | "dom_set_attr"
                        | "dom_set_value"
                        | "dom_add_class"
                        | "dom_remove_class"
                        | "dom_on"
                        | "dom_fetch"
                        | "dom_post"
                        | "dom_focus"
                        | "dom_log"
                        | "dom_state_get"
                        | "dom_state_set"
                        | "dom_str_set"
                        | "dom_http_status"
                        | "dom_is_online"
                        | "dom_storage_set"
                        | "dom_queue_sync"
                        | "dom_sync_pending"
                        | "dom_sync_now"
                        | "dom_set_online"
                        | "dom_set_http_status"
                        | "dom_set_class"
                        | "dom_set_visible"
                        | "dom_on_delegate"
                        | "dom_set_event"
                        | "dom_navigate"
                        | "dom_store_put"
                        | "dom_store_del"
                        | "dom_store_len"
                        | "dom_store_clear"
                        | "dom_store_load_json"
                        | "dom_store_sort"
                        | "dom_store_filter"
                        | "dom_copy_text"
                        | "dom_now_us"
                        | "dom_sse_open"
                        | "dom_sse_close"
                        | "dom_webauthn_supported"
                        | "dom_webauthn_create"
                        | "dom_webauthn_get"
                        | "dom_set_timeout"
                        | "dom_set_interval"
                        | "dom_clear_timer"
                        | "dom_checked"
                        | "dom_set_checked"
                        | "dom_popover_open"
                        | "dom_popover_close"
                        | "dom_file_bind"
                        | "dom_upload"
                        | "dom_download_text"
                        | "dom_dnd_bind"
                        | "dom_toast"
                        | "dom_toast_pos"
                        | "dom_confirm"
                        | "dom_html_begin"
                        | "dom_html_push"
                        | "dom_html_push_esc"
                        | "dom_html_commit"
                        | "dom_html_patch"
                        | "dom_patch_html"
                        | "dom_append_text"
                        | "dom_scroll_bottom"
                        | "dom_is_near_bottom"
                        | "dom_post_stream"
                        | "dom_stream_abort"
                        | "dom_request_frame"
                        | "dom_set_theme"
                        | "dom_reset"
                        | "embed_wasm"
                        | "ui_divider"
                        | "ui_spacer"
                        | "ui_click_at"
                        | "ui_click_id"
                        | "ui_widget_bounds_x"
                        | "ui_widget_bounds_y"
                        | "ui_last_event_kind"
                        | "ui_widget_count"
                        | "ui_pixel_at"
                        | "ui_save_png"
                        | "ui_window_open"
                        | "ui_window_present"
                        | "ui_window_poll_event"
                        | "ui_window_close"
                        | "ui_app_free"
                        | "img_new"
                        | "img_width"
                        | "img_height"
                        | "img_fill"
                        | "img_set_pixel"
                        | "img_get_pixel"
                        | "img_fill_rect"
                        | "img_fill_circle"
                        | "img_draw_line"
                        | "img_resize"
                        | "img_decode_png"
                        | "img_save_png"
                        | "img_load_png"
                        | "img_free"
                        | "audio_new"
                        | "audio_len"
                        | "audio_sample_rate"
                        | "audio_gen_sine"
                        | "audio_gen_square"
                        | "audio_mix"
                        | "audio_apply_adsr"
                        | "audio_peak"
                        | "audio_decode_wav"
                        | "audio_save_wav"
                        | "audio_load_wav"
                        | "audio_free"
                        | "svg_new"
                        | "svg_rect"
                        | "svg_circle"
                        | "svg_line"
                        | "svg_text"
                        | "svg_free"
                        | "zip_new"
                        | "zip_add_str"
                        | "zip_add_bytes"
                        | "git_is_repo" => return Ty::I64,
                        "thread_spawn" => {
                            if args.len() >= 2 {
                                self.validate_callback_arg("thread_spawn", args, 0, 1, expr.span);
                            } else if let Some(first) = args.first()
                                && matches!(
                                    first.value.kind,
                                    ExprKind::Int(_)
                                        | ExprKind::Float(_)
                                        | ExprKind::Str(_)
                                        | ExprKind::Bool(_)
                                )
                            {
                                self.diags.push(Diagnostic::error(
                                    "E0306",
                                    Category::Type,
                                    "argument to `thread_spawn` must be a closure or named Tektite function; arbitrary integer addresses are forbidden",
                                    first.value.span,
                                ));
                            }
                            return Ty::I64;
                        }
                        "task_spawn" => {
                            self.validate_callback_arg("task_spawn", args, 1, 1, expr.span);
                            return Ty::I64;
                        }
                        "task_race2" => {
                            self.validate_callback_arg("task_race2", args, 0, 1, expr.span);
                            self.validate_callback_arg("task_race2", args, 2, 1, expr.span);
                            return Ty::I64;
                        }
                        "mux_new"
                        | "mux_open"
                        | "mux_send_bytes"
                        | "mux_send_control"
                        | "mux_credit"
                        | "mux_replenish"
                        | "mux_close_stream"
                        | "mux_serve_tcp"
                        | "mux_tcp_port"
                        | "mux_tcp_stop"
                        | "mux_serve_stdio"
                        | "ninep_l_serve_local"
                        | "ninep_l_serve_nix_closure"
                        | "ninep_l_port"
                        | "ninep_l_stat_size"
                        | "ninep_l_readdir_count"
                        | "ninep_l_stop"
                        | "l3_verify_ipv4"
                        | "l3_udp_dst_port"
                        | "cli_new"
                        | "cli_subcmd"
                        | "cli_opt"
                        | "cli_int_opt"
                        | "cli_path_opt"
                        | "cli_flag"
                        | "cli_count_flag"
                        | "cli_pos"
                        | "cli_pos_multi"
                        | "cli_env"
                        | "cli_choices"
                        | "cli_required"
                        | "cli_multi"
                        | "cli_allow_passthrough"
                        | "cli_parse"
                        | "cli_parse_or_exit"
                        | "cli_parse_argv"
                        | "cli_handled"
                        | "cli_exit_code"
                        | "cli_get_int"
                        | "cli_has"
                        | "cli_count"
                        | "cli_passthrough_count"
                        | "http_listen"
                        | "http_port"
                        | "http_accept"
                        | "http_respond"
                        | "http_close"
                        | "time_sleep_ms"
                        | "sys_shutdown_requested"
                        | "bg_interval_stop"
                        | "smap_set"
                        | "smap_set_i64"
                        | "smap_inc"
                        | "smap_get_i64"
                        | "smap_has"
                        | "smap_del"
                        | "smap_len"
                        | "smap_val_i64_at"
                        | "smap_free"
                        | "shared_str_new"
                        | "shared_str_set"
                        | "sys_ignore_signal"
                        | "svec_push"
                        | "svec_set"
                        | "svec_len"
                        | "svec_sort"
                        | "svec_sort_numeric"
                        | "svec_reverse"
                        | "svec_dedup"
                        | "svec_write_stdout"
                        | "svec_free"
                        | "stdout_write"
                        | "stderr_write"
                        | "stdout_flush"
                        | "io_isatty"
                        | "io_open_read"
                        | "io_open_stdin"
                        | "io_open_write"
                        | "io_eof"
                        | "io_write_str"
                        | "io_write_bytes"
                        | "io_write_stdout_bytes"
                        | "io_copy_to_stdout"
                        | "io_grep_stream"
                        | "io_close"
                        | "fs_stat_size"
                        | "fs_stat_mode"
                        | "fs_stat_mtime"
                        | "fs_stat_is_dir"
                        | "fs_stat_is_file"
                        | "fs_stat_is_symlink"
                        | "fs_stat_uid"
                        | "fs_stat_gid"
                        | "fs_stat_nlink"
                        | "fs_copy"
                        | "fs_rename"
                        | "fs_remove_dir_all"
                        | "fs_chmod"
                        | "fs_symlink"
                        | "str_index_of"
                        | "str_byte_at"
                        | "glob_match"
                        | "io_sponge"
                        | "io_ts"
                        | "io_combine"
                        | "io_isutf8"
                        | "swiss_which"
                        | "swiss_xxd"
                        | "swiss_file"
                        | "swiss_ps"
                        | "swiss_base_codec"
                        | "swiss_dig"
                        | "swiss_tr"
                        | "swiss_tac"
                        | "swiss_du"
                        | "swiss_sleep"
                        | "swiss_touch"
                        | "swiss_ln"
                        | "swiss_realpath"
                        | "web_router_new"
                        | "web_route"
                        | "web_listen"
                        | "web_listen_tls"
                        | "web_accept"
                        | "web_resp_send"
                        | "web_sse_begin"
                        | "web_sse_send"
                        | "web_sse_subscribe"
                        | "web_hub_publish"
                        | "web_hub_subscribers"
                        | "web_hub_bridge_redis"
                        | "web_hub_bridge_pg"
                        | "web_route_id"
                        | "web_match_id"
                        | "web_router_route_id"
                        | "web_router_match_id"
                        | "web_router_add_id"
                        | "web_router_match_buf"
                        | "http_client_fetch"
                        | "http_client_fetch_buf"
                        | "http_resp_status"
                        | "http_resp_free"
                        | "http_stream_open"
                        | "http_stream_status"
                        | "http_stream_eof"
                        | "http_stream_close"
                        | "web_ws_accept_duplex"
                        | "ws_connect"
                        | "ws_send_text"
                        | "ws_send_bin"
                        | "ws_send_ping"
                        | "ws_recv_buf"
                        | "ws_close"
                        | "webpush_encrypt"
                        | "regex_compile"
                        | "regex_is_match"
                        | "regex_is_match_buf"
                        | "regex_find_bounds"
                        | "regex_find_bounds_buf"
                        | "regex_find_bounds_anchored_buf"
                        | "regex_find_all_bounds_buf"
                        | "regex_captures_bounds_buf"
                        | "regex_captures_bounds_anchored_buf"
                        | "regex_replace_all_buf"
                        | "regex_free"
                        | "web_ws_accept"
                        | "web_ws_send"
                        | "web_conn_close"
                        | "web_listener_close"
                        | "log_init"
                        | "log_emit"
                        | "cfg_load"
                        | "cfg_get_i64"
                        | "rate_limiter_new"
                        | "rate_limiter_allow"
                        | "rate_limiter_allow_key"
                        | "retry_backoff_ms"
                        | "cron_matches"
                        | "fs_watch_poll"
                        | "redis_connect"
                        | "redis_close"
                        | "pg_connect"
                        | "pg_close"
                        | "tui_enter"
                        | "tui_leave"
                        | "tui_cols"
                        | "tui_rows"
                        | "tui_enable_mouse"
                        | "tui_set_title"
                        | "tui_render"
                        | "tui_render_diff"
                        | "auth_const_eq"
                        | "auth_verify_password"
                        | "auth_has_role"
                        | "auth_has_scope"
                        | "embed_asset"
                        | "web_resp_asset"
                        | "web_resp_asset_extra"
                        | "web_asset_size"
                        | "str_arena_mark"
                        | "str_arena_reset"
                        | "str_persist"
                        | "log_init_color"
                        | "web_budget_init"
                        | "web_budget_take"
                        | "web_served_count"
                        | "web_route_static"
                        | "web_route_asset_unauth"
                        | "web_accept_dispatch"
                        | "web_resp_asset_conn"
                        | "web_resp_header"
                        | "web_resp_cookie"
                        | "web_resp_clear_cookie"
                        | "web_resp_send_bytes"
                        | "web_resp_send_buf"
                        | "web_set_max_body_bytes"
                        | "web_multipart_bytes"
                        | "auth_csrf_verify"
                        | "auth_webauthn_verify_assert"
                        | "redis_pool_new"
                        | "pg_pool_new"
                        | "sbuf_begin"
                        | "sbuf_push_str"
                        | "sbuf_push_i64"
                        | "sbuf_push_bool"
                        | "sbuf_push_html_escape"
                        | "sbuf_push_svec"
                        | "sbuf_push_svec_html"
                        | "sbuf_write_stdout"
                        | "buf_find_any3"
                        | "skeymap_new"
                        | "skeymap_with_capacity"
                        | "skeymap_set"
                        | "skeymap_get"
                        | "skeymap_has"
                        | "skeymap_del"
                        | "skeymap_len"
                        | "skeymap_free"
                        | "slice_crc32"
                        | "slice_eq_str"
                        | "slice_find_any3"
                        | "slice_find_byte"
                        | "slice_len_val"
                        | "slice_parse_i64"
                        | "slice_starts_with_str"
                        | "soa_new"
                        | "soa_free"
                        | "soa_len"
                        | "soa_get"
                        | "soa_push1"
                        | "soa_push2"
                        | "soa_push3"
                        | "soa_push4"
                        | "vec_sort_f64"
                        | "vec_sum_f64_bits"
                        | "web_resp_send_sbuf"
                        | "ushr"
                        | "rotl32"
                        | "rotr32"
                        | "ctz64"
                        | "clz64"
                        | "fs_rmdir"
                        | "fs_lstat_mode"
                        | "fs_lstat_size"
                        | "fs_lstat_mtime"
                        | "fs_lstat_atime"
                        | "fs_lstat_ctime"
                        | "fs_lstat_ino"
                        | "fs_lstat_nlink"
                        | "fs_lstat_uid"
                        | "fs_lstat_gid"
                        | "fs_truncate"
                        | "fs_utimes"
                        | "fs_link"
                        | "fs_fsync"
                        | "fs_chdir"
                        | "unix_time_ms"
                        | "urandom_i64"
                        | "buf_new"
                        | "buf_free"
                        | "buf_len"
                        | "buf_get"
                        | "buf_set"
                        | "buf_push"
                        | "buf_clear"
                        | "buf_resize"
                        | "buf_fill"
                        | "buf_copy_range"
                        | "buf_find_byte_range"
                        | "buf_find_bytes_range"
                        | "buf_parse_i64_range"
                        | "buf_parse_f64_range_bits"
                        | "arr_dot_f64_range_bits"
                        | "buf_push_f64"
                        | "buf_push_f64_bits"
                        | "buf_sha256_hex_range"
                        | "buf_push_buf"
                        | "buf_push_str"
                        | "buf_push_i64"
                        | "buf_push_hex_u8"
                        | "buf_read_u32_le"
                        | "buf_read_u32_be"
                        | "buf_read_u64_le"
                        | "buf_write_u32_le"
                        | "buf_write_u32_be"
                        | "buf_write_u64_le"
                        | "buf_find_byte"
                        | "buf_rfind_byte"
                        | "buf_count_byte"
                        | "buf_hash_fnv64"
                        | "buf_hash_wyhash"
                        | "buf_cmp"
                        | "buf_find_sub"
                        | "buf_from_str"
                        | "buf_read_file"
                        | "buf_write_file"
                        | "buf_readdir_typed"
                        | "buf_write_stdout"
                        | "buf_reverse_range"
                        | "arr_new"
                        | "arr_free"
                        | "arr_len"
                        | "arr_get"
                        | "arr_set"
                        | "arr_push"
                        | "arr_push4"
                        | "arr_push5"
                        | "arr_alloc_slice"
                        | "arr_resize"
                        | "arr_clear"
                        | "arr_sort"
                        | "fs_create_excl"
                        | "fs_mkdir_mode"
                        | "fs_is_tty_fd"
                        | "net_tcp_connect"
                        | "net_unix_connect"
                        | "net_tcp_listen"
                        | "net_tcp_listen_reuseport"
                        | "net_tcp_accept"
                        | "net_tcp_accept_nb"
                        | "net_tcp_set_timeout"
                        | "net_set_nonblock"
                        | "net_read_buf"
                        | "net_read_buf_nb"
                        | "net_write_buf"
                        | "net_write_buf_nb"
                        | "net_close"
                        | "net_shutdown_write"
                        | "net_udp_socket"
                        | "net_udp_bind"
                        | "net_udp_send_to"
                        | "net_udp_recv"
                        | "net_poll2"
                        | "net_poll_new"
                        | "net_poll_add"
                        | "net_poll_mod"
                        | "net_poll_del"
                        | "net_poll_wait"
                        | "net_poll_free"
                        | "net_socket_fd"
                        | "net_tcp_port"
                        | "tls_connect"
                        | "tls_set_timeout"
                        | "tls_write_buf"
                        | "tls_read_buf"
                        | "tls_fd"
                        | "tls_close"
                        | "crypto_random_buf"
                        | "crypto_ct_eq_buf"
                        | "crypto_sha256_buf"
                        | "crypto_sha256_range"
                        | "crypto_hmac_sha256_range"
                        | "crypto_sha512_buf"
                        | "crypto_sha3_256_buf"
                        | "crypto_hmac_sha256_buf"
                        | "crypto_x25519_keygen"
                        | "crypto_x25519_public"
                        | "crypto_x25519_dh"
                        | "crypto_mlkem768_keygen"
                        | "crypto_mlkem768_encaps"
                        | "crypto_mlkem768_decaps"
                        | "crypto_ed25519_keygen"
                        | "crypto_ed25519_public"
                        | "crypto_ed25519_sign"
                        | "crypto_ed25519_verify"
                        | "crypto_p256_verify"
                        | "crypto_aead_seal"
                        | "crypto_aead_open"
                        | "crypto_chacha20_xor"
                        | "crypto_poly1305_mac"
                        | "time_mono_us" => return Ty::I64,
                        "http_serve_fn" => {
                            self.validate_callback_arg("http_serve_fn", args, 3, 1, expr.span);
                            return Ty::I64;
                        }
                        "bg_interval_start" => {
                            self.validate_callback_arg("bg_interval_start", args, 1, 0, expr.span);
                            return Ty::I64;
                        }
                        "web_spawn_workers" => {
                            self.validate_callback_arg("web_spawn_workers", args, 2, 2, expr.span);
                            return Ty::I64;
                        }
                        "sys_on_signal" => {
                            self.validate_callback_arg("sys_on_signal", args, 1, 1, expr.span);
                            return Ty::I64;
                        }
                        "test_run_cmd" | "test_run_tek" | "test_build_and_exec" => {
                            if !self.in_test {
                                self.require_sys_raw_trusted(fname, expr.span);
                            }
                            return Ty::I64;
                        }
                        "proc_exec_code"
                        | "proc_spawn"
                        | "proc_stdin_fd"
                        | "proc_stdout_fd"
                        | "proc_stderr_fd"
                        | "proc_close_stdin"
                        | "proc_pid"
                        | "proc_try_wait"
                        | "proc_kill"
                        | "tektite_build_project" => {
                            self.require_proc_exec_or_sys_raw(fname, expr.span);
                            return Ty::I64;
                        }
                        "swiss_dispatch"
                        | "swiss_kill"
                        | "swiss_xargs"
                        | "swiss_install_symlinks"
                        | "sys_mount_tier"
                        | "sys_mount_9p_direct"
                        | "sys_materialize_closure"
                        | "sys_pty_exec"
                        | "sys_kill"
                        | "proc_spawn_pipe"
                        | "proc_chronic"
                        | "proc_ifne"
                        | "proc_pee"
                        | "proc_mispipe"
                        | "proc_parallel"
                        | "fd_open"
                        | "fd_write"
                        | "fd_write_all"
                        | "fd_pwrite"
                        | "fd_close"
                        | "fd_set_nonblocking"
                        | "fd_socketpair"
                        | "fd_pair_left"
                        | "fd_pair_right"
                        | "fd_poll"
                        | "pty_spawn"
                        | "pty_spawn_env"
                        | "pty_master_fd"
                        | "pty_resize"
                        | "pty_try_wait"
                        | "pty_wait"
                        | "pty_kill"
                        | "tty_enter_raw"
                        | "tty_restore"
                        | "sys_unshare"
                        | "sys_write_id_maps"
                        | "sys_mount"
                        | "sys_umount"
                        | "sys_fuse_mount"
                        | "sys_tun_open"
                        | "sys_net_if_up"
                        | "sys_net_route_default"
                        | "arr_raw_ptr"
                        | "arr_ptr"
                        | "buf_ptr"
                        | "buf_from_raw_ptr"
                        | "ptr_get"
                        | "ptr_get_i64"
                        | "ptr_set"
                        | "ptr_set_i64"
                        | "ptr_get_u8"
                        | "ptr_set_u8"
                        | "ptr_set_f64"
                        | "mem_load_u8"
                        | "mem_load_u16"
                        | "mem_load_u32"
                        | "mem_load_i32"
                        | "mem_load_i64"
                        | "mem_store_u8"
                        | "mem_store_u32"
                        | "mem_store_i64"
                        | "mem_store_f64"
                        | "mem_alloc"
                        | "mem_free"
                        | "jit_load"
                        | "jit_store"
                        | "jit_call_helper0"
                        | "jit_call_helper1"
                        | "jit_call_helper2"
                        | "jit_call_helper3"
                        | "jit_call_helper4"
                        | "jit_call_helper5"
                        | "jit_call_helper6"
                        | "jit_fn_addr"
                        | "jit_fn_code_ptr"
                        | "jit_call_ptr"
                        | "jit_call_ptr0"
                        | "jit_call_ptr1"
                        | "jit_call_ptr2"
                        | "jit_call_ptr3"
                        | "jit_call_ptr4"
                        | "jit_call_ptr5"
                        | "jit_call_ptr6"
                        | "dl_open"
                        | "dl_sym"
                        | "dl_close" => {
                            self.require_sys_raw_trusted(fname, expr.span);
                            return Ty::I64;
                        }
                        "assert" | "assert_eq" | "assert_ne" | "assert_gt" | "assert_lt"
                        | "assert_str_eq" | "assert_contains" | "assert_snapshot" => {
                            return Ty::Unit;
                        }
                        "err" => return Ty::Never,
                        _ => {}
                    }
                    if let Some(ext) = self.env.extern_fns.get(fname).cloned() {
                        if !self.in_trusted {
                            self.diags.push(Diagnostic::error(
                                "E0305",
                                Category::Capability,
                                format!(
                                    "calling `extern \"C\"` function `{fname}` requires a `trusted {{ ... }}` block and `SysRaw` capability"
                                ),
                                expr.span,
                            ));
                        }
                        self.require_effect("SysRaw", expr.span);
                        if args.len() != ext.params.len() {
                            self.diags.push(Diagnostic::error(
                                "E0222",
                                Category::Type,
                                format!(
                                    "wrong number of arguments to `{fname}`: expected {}, found {}",
                                    ext.params.len(),
                                    args.len()
                                ),
                                expr.span,
                            ));
                        }
                        self.check_call_refinements_with(&pre_call_solver, &ext, args, expr.span);
                        self.propagate_inout_call_ensures(&pre_call_solver, &ext, args);
                        return ext.ret_ty;
                    }
                    if let Some(finfo) = self.env.functions.get(fname).cloned() {
                        // Enforce module privacy (`E0217`): private functions in imported files cannot be called across modules
                        if finfo.visibility == tektite_syntax::ast::Visibility::Private
                            && finfo.def_file != expr.span.file
                        {
                            self.diags.push(Diagnostic::error(
                                "E0217",
                                Category::Type,
                                format!(
                                    "cannot call private function `{fname}` from an imported module; declare it `pub fn {fname}`"
                                ),
                                expr.span,
                            ));
                        }
                        // Propagate callee effects
                        for eff in &finfo.needs {
                            self.require_effect(eff, expr.span);
                        }
                        // Enforce argument count (`E0222`)
                        if args.len() != finfo.params.len() {
                            self.diags.push(Diagnostic::error(
                                "E0222",
                                Category::Type,
                                format!(
                                    "wrong number of arguments to `{fname}`: expected {}, found {}",
                                    finfo.params.len(),
                                    args.len()
                                ),
                                expr.span,
                            ));
                        }
                        // Build generic substitution map from explicit `<T, ...>` + argument inference
                        let mut subst: BTreeMap<String, Ty> = BTreeMap::new();
                        if !finfo.generic_params.is_empty() {
                            for (gp, ta) in finfo.generic_params.iter().zip(type_args.iter()) {
                                subst.insert(gp.clone(), self.env.resolve_type(ta));
                            }
                            for ((_, _, pty), aty) in finfo.params.iter().zip(&arg_tys) {
                                pty.unify_type_params(aty, &mut subst);
                            }
                        }
                        // Check `sink` parameter consumption and nominal argument type compatibility
                        for ((arg, aty), (mode, _, pty)) in
                            args.iter().zip(&arg_tys).zip(&finfo.params)
                        {
                            let expected_pty = if subst.is_empty() {
                                pty.clone()
                            } else {
                                pty.substitute(&subst)
                            };
                            self.check_assignable(&expected_pty, aty, arg.span);
                            if *mode == ParamMode::Sink
                                && let ExprKind::Ident(var) = &arg.value.kind
                            {
                                self.mark_consumed(var, arg.span);
                            }
                        }
                        // Check callee `where` clauses with pre-call solver (before `inout` invalidation)
                        self.check_call_refinements_with(&pre_call_solver, &finfo, args, expr.span);
                        // Check recursive call termination if calling self
                        if fname == &self.fn_name {
                            self.check_recursive_decreases(&pre_call_solver, args, expr.span);
                        }
                        self.propagate_inout_call_ensures(&pre_call_solver, &finfo, args);
                        return if subst.is_empty() {
                            finfo.ret_ty
                        } else {
                            finfo.ret_ty.substitute(&subst)
                        };
                    }
                    if !self.locals.contains_key(fname) {
                        let suffix = format!("__{fname}");
                        let mut matches: Vec<String> = self
                            .env
                            .functions
                            .keys()
                            .filter(|k| !k.starts_with("__priv_") && k.ends_with(&suffix))
                            .map(|k| format!("{}::{fname}", &k[..k.len() - suffix.len()]))
                            .collect();
                        if matches.len() >= 2 {
                            matches.sort();
                            self.diags.push(Diagnostic::error(
                                "E0218",
                                Category::Type,
                                format!(
                                    "ambiguous call to `{fname}` (exported by multiple imported modules: {}); qualify the call with its module name",
                                    matches.join(", ")
                                ),
                                expr.span,
                            ));
                        } else if !self.env.structs.contains_key(fname)
                            && !self.env.enums.contains_key(fname)
                            && !self.env.bitstructs.contains_key(fname)
                            && !fname.starts_with("__")
                        {
                            self.diags.push(Diagnostic::error(
                                "E0220",
                                Category::Name,
                                format!("undefined function `{fname}`"),
                                expr.span,
                            ));
                        }
                    }
                    return Ty::Unknown;
                }
                self.check_expr(callee);
                for a in args {
                    self.check_expr(&a.value);
                }
                Ty::Unknown
            }
            ExprKind::MethodCall {
                receiver,
                method,
                type_args,
                args,
            } => {
                self.check_mvs_call_aliasing(args, expr.span);
                let recv_ty = self.check_expr(receiver);
                for a in args {
                    self.check_expr(&a.value);
                }

                // Enum variant constructor `Enum::Variant(a, b)` or `Enum.Variant(a, b)`
                if let ExprKind::Ident(ns) = &receiver.kind
                    && self.env.enums.contains_key(ns)
                {
                    return Ty::Enum(ns.clone());
                }
                // `derive(Cli)` struct constructor `Args::parse()` / `Args::parse_argv(s)`
                if let ExprKind::Ident(ns) = &receiver.kind
                    && self.env.structs.contains_key(ns)
                    && matches!(method.as_str(), "parse" | "parse_argv")
                {
                    return Ty::Struct(ns.clone());
                }
                // Qualified module function call `mod_name::pub_fn(args...)`
                if let ExprKind::Ident(ns) = &receiver.kind
                    && !self.locals.contains_key(ns)
                    && !self.env.structs.contains_key(ns)
                    && !self.env.enums.contains_key(ns)
                    && !self.env.bitstructs.contains_key(ns)
                    && !matches!(
                        ns.as_str(),
                        "Vec"
                            | "Map"
                            | "ByteBuf"
                            | "IntArr"
                            | "StrMap"
                            | "StrVec"
                            | "Bytes"
                            | "Clock"
                            | "Rand"
                            | "Trace"
                            | "Stdout"
                            | "Stderr"
                            | "Fs"
                            | "Net"
                            | "http"
                    )
                {
                    if let Some(finfo) = self
                        .env
                        .functions
                        .get(&format!("{ns}__{method}"))
                        .or_else(|| self.env.functions.get(method))
                        .cloned()
                    {
                        if finfo.visibility == tektite_syntax::ast::Visibility::Private
                            && finfo.def_file != expr.span.file
                        {
                            self.diags.push(Diagnostic::error(
                                "E0217",
                                Category::Type,
                                format!(
                                    "cannot call private function `{ns}::{method}` from an imported module; declare it `pub fn {method}`"
                                ),
                                expr.span,
                            ));
                        }
                        for eff in &finfo.needs {
                            self.require_effect(eff, expr.span);
                        }
                        if args.len() != finfo.params.len() {
                            self.diags.push(Diagnostic::error(
                                "E0222",
                                Category::Type,
                                format!(
                                    "wrong number of arguments to `{ns}::{method}`: expected {}, found {}",
                                    finfo.params.len(),
                                    args.len()
                                ),
                                expr.span,
                            ));
                        }
                        return finfo.ret_ty;
                    }
                    if self.env.imported_namespaces.contains(ns)
                        && !self.env.effects.contains_key(ns)
                    {
                        self.diags.push(Diagnostic::error(
                            "E0220",
                            Category::Name,
                            format!("undefined function `{ns}::{method}`"),
                            expr.span,
                        ));
                        return Ty::Unknown;
                    }
                }
                // Effectful stdlib namespace calls & nominal RAII type constructors
                if let ExprKind::Ident(ns) = &receiver.kind {
                    match ns.as_str() {
                        "ByteBuf" => match method.as_str() {
                            "new" | "from_str" => return Ty::Struct("ByteBuf".to_string()),
                            "read_file" => {
                                self.inferred_effects.insert("Fs".to_string());
                                return Ty::Struct("ByteBuf".to_string());
                            }
                            _ => {}
                        },
                        "IntArr" if method == "new" => {
                            return Ty::Struct("IntArr".to_string());
                        }
                        "Vec" if matches!(method.as_str(), "new" | "with_capacity") => {
                            return Ty::Vec(Box::new(Ty::Unknown));
                        }
                        "Map" if matches!(method.as_str(), "new" | "with_capacity") => {
                            return Ty::Map(Box::new(Ty::Unknown), Box::new(Ty::Unknown));
                        }
                        "Fs" => {
                            self.require_effect("Fs", expr.span);
                            return match method.as_str() {
                                "read_bytes" => Ty::Vec(Box::new(Ty::U8)),
                                "walk_files" => Ty::Vec(Box::new(Ty::Path)),
                                "mmap_readonly" => Ty::Struct("MappedFile".to_string()),
                                _ => Ty::Unit,
                            };
                        }
                        "Stdout" => {
                            self.require_effect("Stdout", expr.span);
                            return Ty::Unit;
                        }
                        "Stderr" => {
                            self.require_effect("Stderr", expr.span);
                            return Ty::Unit;
                        }
                        "Net" | "http" => {
                            self.require_effect("Net", expr.span);
                            return Ty::Unit;
                        }
                        "Db" | "sqlite" => {
                            self.require_effect("Db", expr.span);
                            return match method.as_str() {
                                "open" => Ty::Struct("SqliteDb".to_string()),
                                _ => Ty::Unit,
                            };
                        }
                        "Clock" => {
                            self.require_effect("Clock", expr.span);
                            return Ty::U64;
                        }
                        "Rand" => {
                            self.require_effect("Rand", expr.span);
                            return Ty::U64;
                        }
                        "Trace" => {
                            self.require_effect("Trace", expr.span);
                            return Ty::U64;
                        }
                        "cli" if method == "parse" => {
                            self.require_effect("Env", expr.span);
                            return type_args
                                .first()
                                .map_or(Ty::Unknown, |t| self.env.resolve_type(t));
                        }
                        "parquet" => {
                            self.require_effect("Fs", expr.span);
                            if method == "scan" {
                                if let Some(ta) = type_args.first()
                                    && let Ty::Schema(cols) = self.env.resolve_type(ta)
                                {
                                    return Ty::Table(cols);
                                }
                                return Ty::Table(BTreeMap::new());
                            }
                            return Ty::Unit;
                        }
                        "sys" if method == "raw_syscall" => {
                            self.require_sys_raw_trusted("sys.raw_syscall", expr.span);
                            return Ty::I64;
                        }
                        _ => {
                            if let Some(ops) = self.env.effects.get(ns)
                                && let Some(rty) = ops.get(method)
                            {
                                self.require_effect(ns, expr.span);
                                return rty.clone();
                            }
                        }
                    }
                    // Bitstruct `.view(buf)` checks `buf.len >= BitStruct.SIZE`!
                    if let Some(bs) = self.env.bitstructs.get(ns)
                        && method == "view"
                    {
                        if let Some(buf_arg) = args.first()
                            && let ExprKind::Ident(buf_name) = &buf_arg.value.kind
                        {
                            let mut neg = self.solver.clone();
                            neg.add_le_const(
                                &format!("{buf_name}.len"),
                                (bs.size_bytes as i64) - 1,
                            );
                            let req = Expr {
                                kind: ExprKind::Binary {
                                    op: BinaryOp::Ge,
                                    lhs: Box::new(Expr {
                                        kind: ExprKind::Field {
                                            base: Box::new(Expr {
                                                kind: ExprKind::Ident(buf_name.clone()),
                                                span: buf_arg.span,
                                            }),
                                            field: "len".to_string(),
                                        },
                                        span: buf_arg.span,
                                    }),
                                    rhs: Box::new(Expr {
                                        kind: ExprKind::Int(bs.size_bytes as i128),
                                        span: expr.span,
                                    }),
                                },
                                span: expr.span,
                            };
                            match self.solver.prove_expr(&req) {
                                ProofResult::Proved => {
                                    self.bounds_checks_total += 1;
                                    self.bounds_checks_elided += 1;
                                    self.elided_bounds_spans.insert(expr.span);
                                    self.refinements_proved += 1;
                                }
                                ProofResult::Counterexample(ce) => {
                                    let mut d = Diagnostic::error(
                                        "E0701",
                                        Category::Refinement,
                                        format!(
                                            "cannot prove `{buf_name}.len >= {}` for `{ns}.view({buf_name})`",
                                            bs.size_bytes
                                        ),
                                        expr.span,
                                    );
                                    for (k, v) in ce {
                                        d = d.with_counterexample(k, v);
                                    }
                                    self.diags.push(d);
                                }
                                ProofResult::FuelExhausted => {
                                    self.diags.push(Diagnostic::error(
                                        "E0702",
                                        Category::Refinement,
                                        "refinement solver fuel limit exceeded",
                                        expr.span,
                                    ));
                                }
                            }
                        }
                        return Ty::BitStruct(ns.clone());
                    }
                }

                // Consuming method on linear variable
                if matches!(method.as_str(), "close" | "drop" | "release" | "free")
                    && let ExprKind::Ident(var) = &receiver.kind
                {
                    self.mark_consumed(var, expr.span);
                    return Ty::Unit;
                }

                // Common methods on built-in types
                match (&recv_ty, method.as_str()) {
                    (Ty::Str, "as_bytes") => Ty::Slice(Box::new(Ty::U8)),
                    (Ty::Str, "to_f64") => Ty::F64,
                    (
                        Ty::Str,
                        "len" | "contains" | "eq" | "starts_with" | "ends_with" | "split_count"
                        | "to_i64" | "blake3" | "hash" | "print" | "index_of" | "byte_at",
                    ) => Ty::I64,
                    (
                        Ty::Str,
                        "concat" | "slice" | "trim" | "split_get" | "replace" | "to_lower"
                        | "to_upper" | "pad_left" | "pad_right",
                    ) => Ty::Str,
                    (Ty::ConstArray(_, _), "len") => Ty::I64,
                    (Ty::Vec(elem), "get" | "pop") => {
                        if **elem == Ty::Unknown {
                            Ty::I64
                        } else {
                            (**elem).clone()
                        }
                    }
                    (Ty::Vec(elem), "sum") => {
                        if **elem == Ty::F64 {
                            Ty::F64
                        } else {
                            Ty::I64
                        }
                    }
                    (Ty::Vec(_), "push" | "set" | "len" | "sort" | "fold") => Ty::I64,
                    (Ty::Vec(elem), "filter") => Ty::Vec(elem.clone()),
                    (Ty::Vec(_), "map") => Ty::Vec(Box::new(Ty::I64)),
                    (Ty::Map(_, val), "get") => {
                        if **val == Ty::Unknown {
                            Ty::I64
                        } else {
                            (**val).clone()
                        }
                    }
                    (
                        Ty::Map(_, _),
                        "set" | "insert" | "has" | "contains" | "del" | "remove" | "len",
                    ) => Ty::I64,
                    (
                        Ty::Struct(s),
                        "set" | "set_i64" | "inc" | "get_i64" | "has" | "del" | "len"
                        | "val_i64_at",
                    ) if s == "StrMap" => Ty::I64,
                    (Ty::Struct(s), "get" | "key_at" | "val_at") if s == "StrMap" => Ty::Str,
                    (
                        Ty::Struct(s),
                        "push" | "set" | "len" | "sort" | "sort_numeric" | "reverse" | "dedup"
                        | "write_stdout",
                    ) if s == "StrVec" => Ty::I64,
                    (Ty::Struct(s), "get" | "join") if s == "StrVec" => Ty::Str,
                    (Ty::Struct(s), "to_str") if s == "Bytes" => Ty::Str,
                    (Ty::Struct(s), "slice") if s == "Bytes" => Ty::Struct("Bytes".to_string()),
                    (
                        Ty::Struct(s),
                        "len" | "push_u8" | "push_u16_le" | "push_u16_be" | "push_u32_le"
                        | "push_u32_be" | "push_u64_le" | "push_u64_be" | "push_bytes" | "get_u8"
                        | "set_u8" | "read_u16_le" | "read_u16_be" | "read_u32_le" | "read_u32_be"
                        | "read_u64_le" | "read_u64_be" | "eq",
                    ) if s == "Bytes" => Ty::I64,
                    (Ty::Struct(s), "to_str") if s == "ByteBuf" => Ty::Str,
                    (
                        Ty::Struct(s),
                        "len" | "get" | "set" | "push" | "clear" | "resize" | "fill" | "push_buf"
                        | "push_str" | "push_i64" | "push_hex_u8" | "read_u32_le" | "read_u32_be"
                        | "read_u64_le" | "write_u32_le" | "write_u32_be" | "write_u64_le"
                        | "find_byte" | "find_any3" | "rfind_byte" | "count_byte" | "cmp"
                        | "find_sub" | "reverse_range" | "crc32" | "crc32_range" | "write_file"
                        | "write_stdout",
                    ) if s == "ByteBuf" => {
                        if method == "write_file" {
                            self.inferred_effects.insert("Fs".to_string());
                        } else if method == "write_stdout" {
                            self.inferred_effects.insert("Stdout".to_string());
                        }
                        Ty::I64
                    }
                    (
                        Ty::Struct(s),
                        "len" | "get" | "set" | "push" | "resize" | "clear" | "sort",
                    ) if s == "IntArr" => Ty::I64,
                    (Ty::Option(_), "is_some" | "is_none") => Ty::Bool,
                    (Ty::Option(inner), "unwrap" | "unwrap_or") => (**inner).clone(),
                    (Ty::Result(_, _), "is_ok" | "is_err") => Ty::Bool,
                    (Ty::Result(ok, _), "unwrap" | "unwrap_or") => (**ok).clone(),
                    (Ty::Result(_, err), "unwrap_err") => (**err).clone(),
                    (Ty::Enum(e), "is_some" | "is_none") if e == "Option" => Ty::Bool,
                    (Ty::Enum(e), "unwrap" | "unwrap_or") if e == "Option" => Ty::Unknown,
                    (Ty::Enum(e), "is_ok" | "is_err") if e == "Result" => Ty::Bool,
                    (Ty::Enum(e), "unwrap" | "unwrap_err" | "unwrap_or") if e == "Result" => {
                        Ty::Unknown
                    }
                    (Ty::Struct(s), "as_slice") if s == "MappedFile" || s == "ByteBuf" => {
                        Ty::Slice(Box::new(Ty::U8))
                    }
                    (Ty::Struct(s), "as_mut_slice") if s == "ByteBuf" => {
                        Ty::SliceMut(Box::new(Ty::U8))
                    }
                    (Ty::Struct(s), "as_slice") if s == "IntArr" => Ty::Slice(Box::new(Ty::I64)),
                    (Ty::Struct(s), "as_mut_slice") if s == "IntArr" => {
                        Ty::SliceMut(Box::new(Ty::I64))
                    }
                    (Ty::Slice(inner), "slice") => Ty::Slice(inner.clone()),
                    (Ty::SliceMut(inner), "slice") => Ty::SliceMut(inner.clone()),
                    (
                        Ty::Slice(_) | Ty::SliceMut(_),
                        "len" | "eq_str" | "starts_with_str" | "find_byte" | "find_any3"
                        | "parse_i64" | "crc32",
                    ) => Ty::I64,
                    (Ty::Slice(_) | Ty::SliceMut(_), "to_str") => Ty::Str,
                    (Ty::F64, "sqrt" | "abs") => Ty::F64,
                    (Ty::I64, "abs") => Ty::I64,
                    (Ty::Table(cols), "filter" | "sort_by" | "group_by" | "collect") => {
                        Ty::Table(cols.clone())
                    }
                    (Ty::Table(cols), "select") => {
                        let mut projected = BTreeMap::new();
                        for a in args {
                            if let ExprKind::ColumnRef(c) = &a.value.kind {
                                if let Some(cty) = cols.get(c) {
                                    projected.insert(c.clone(), cty.clone());
                                } else if !cols.is_empty() {
                                    self.diags.push(Diagnostic::error(
                                        "E0951",
                                        Category::Dataframe,
                                        format!("column `.{c}` does not exist in table schema"),
                                        a.span,
                                    ));
                                }
                            }
                        }
                        Ty::Table(projected)
                    }
                    (Ty::Table(_), "agg") => {
                        if let Some(a) = args.first()
                            && let ExprKind::Record(fs) = &a.value.kind
                        {
                            let mut out = BTreeMap::new();
                            for (k, v) in fs {
                                let vty = self.check_expr(v);
                                out.insert(k.clone(), vty);
                            }
                            return Ty::Table(out);
                        }
                        Ty::Table(BTreeMap::new())
                    }
                    (Ty::Struct(sname), mname) => {
                        let mangled = format!("{sname}__{mname}");
                        if let Some(fi) = self.env.functions.get(&mangled).cloned() {
                            for eff in &fi.needs {
                                self.require_effect(eff, expr.span);
                            }
                            let expected = fi.params.len().saturating_sub(1);
                            if args.len() != expected {
                                self.diags.push(Diagnostic::error(
                                    "E0222",
                                    Category::Type,
                                    format!(
                                        "wrong number of arguments to `{sname}.{mname}`: expected {expected}, found {}",
                                        args.len()
                                    ),
                                    expr.span,
                                ));
                            }
                            return fi.ret_ty;
                        }
                        Ty::Unknown
                    }
                    _ => Ty::Unknown,
                }
            }
            ExprKind::StructLit { name, fields } => {
                for (_, v) in fields {
                    self.check_expr(v);
                }
                Ty::Struct(name.clone())
            }
            ExprKind::Record(fields) => {
                let mut map = BTreeMap::new();
                for (k, v) in fields {
                    map.insert(k.clone(), self.check_expr(v));
                }
                Ty::Schema(map)
            }
            ExprKind::Array(elems) => {
                let first = elems.first().map_or(Ty::Unknown, |e| self.check_expr(e));
                for e in elems.iter().skip(1) {
                    self.check_expr(e);
                }
                Ty::Vec(Box::new(first))
            }
            ExprKind::Tuple(elems) => {
                if elems.is_empty() {
                    Ty::Unit
                } else {
                    Ty::Tuple(elems.iter().map(|e| self.check_expr(e)).collect())
                }
            }
            ExprKind::Closure { params, body } => {
                let mut saved = Vec::new();
                for p in params {
                    saved.push((p.clone(), self.locals.get(p).cloned()));
                    self.locals.insert(
                        p.clone(),
                        LocalBinding {
                            ty: Ty::Unknown,
                            mutable: false,
                            linear: false,
                            state: VarState::Live,
                            def_span: expr.span,
                            moved_span: None,
                            deferred_consume: false,
                        },
                    );
                }
                match body {
                    ClosureBody::Expr(e) => {
                        self.check_expr(e);
                    }
                    ClosureBody::Block(b) => self.check_block(b),
                }
                for (p, old) in saved {
                    if let Some(b) = old {
                        self.locals.insert(p, b);
                    } else {
                        self.locals.remove(&p);
                    }
                }
                Ty::Unknown
            }
            ExprKind::Block(b) => self.check_block_value(b),
            ExprKind::If {
                cond,
                then_block,
                else_block,
            } => {
                self.check_expr(cond);
                let t_ty = self.check_block_value(then_block);
                let e_ty = self.check_block_value(else_block);
                if t_ty != Ty::Unknown && t_ty != Ty::Never && t_ty != Ty::Unit {
                    t_ty
                } else {
                    e_ty
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                let scr_ty = self.check_expr(scrutinee);
                let mut covered_variants: BTreeSet<String> = BTreeSet::new();
                let mut has_catchall = false;
                let mut result_ty = Ty::Unknown;
                for arm in arms {
                    let mut bound_names: Vec<(String, Option<LocalBinding>)> = Vec::new();
                    match &arm.pattern {
                        Pattern::Wildcard(_) if arm.guard.is_none() => {
                            has_catchall = true;
                        }
                        Pattern::Ident(name, sp) => {
                            if !self.env.const_scalars.contains_key(name)
                                && !self.env.const_strs.contains_key(name)
                            {
                                if arm.guard.is_none() {
                                    has_catchall = true;
                                }
                                let prev = self.locals.insert(
                                    name.clone(),
                                    LocalBinding {
                                        ty: scr_ty.clone(),
                                        mutable: false,
                                        linear: false,
                                        state: VarState::Live,
                                        def_span: *sp,
                                        moved_span: None,
                                        deferred_consume: false,
                                    },
                                );
                                bound_names.push((name.clone(), prev));
                            }
                        }
                        Pattern::Variant { path, args, .. } => {
                            if arm.guard.is_none()
                                && let Some(vname) = path.last()
                            {
                                covered_variants.insert(vname.clone());
                            }
                            let payload_tys = self.resolve_variant_payload_tys(&scr_ty, path);
                            for (i, arg_pat) in args.iter().enumerate() {
                                if let Pattern::Ident(aname, asp) = arg_pat {
                                    let pty = payload_tys.get(i).cloned().unwrap_or(Ty::I64);
                                    let prev = self.locals.insert(
                                        aname.clone(),
                                        LocalBinding {
                                            ty: pty,
                                            mutable: false,
                                            linear: false,
                                            state: VarState::Live,
                                            def_span: *asp,
                                            moved_span: None,
                                            deferred_consume: false,
                                        },
                                    );
                                    bound_names.push((aname.clone(), prev));
                                }
                            }
                        }
                        _ => {}
                    }
                    if let Some(g) = &arm.guard {
                        self.check_expr(g);
                    }
                    let arm_ty = match &arm.body {
                        MatchArmBody::Expr(e) => self.check_expr(e),
                        MatchArmBody::Block(b) => self.check_block_value(b),
                    };
                    if (result_ty == Ty::Unknown || result_ty == Ty::Unit)
                        && arm_ty != Ty::Unknown
                        && arm_ty != Ty::Never
                        && arm_ty != Ty::Unit
                    {
                        result_ty = arm_ty;
                    }
                    for (name, prev) in bound_names {
                        if let Some(old) = prev {
                            self.locals.insert(name, old);
                        } else {
                            self.locals.remove(&name);
                        }
                    }
                }
                if !has_catchall
                    && let Ty::Enum(ename) = &scr_ty
                    && let Some(all_variants) = self.env.enums.get(ename)
                {
                    let missing: Vec<&String> = all_variants
                        .iter()
                        .filter(|v| !covered_variants.contains(*v))
                        .collect();
                    if !missing.is_empty() {
                        let missing_list = missing
                            .iter()
                            .map(|v| format!("{ename}::{v}"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.diags.push(Diagnostic::error(
                            "E0215",
                            Category::Type,
                            format!(
                                "non-exhaustive `match` on enum `{ename}`: missing variant(s) {missing_list}"
                            ),
                            scrutinee.span,
                        ));
                    }
                }
                if result_ty == Ty::Unknown {
                    Ty::Unit
                } else {
                    result_ty
                }
            }
        }
    }

    fn check_stmt_value(&mut self, stmt: &Stmt) -> Ty {
        match &stmt.kind {
            StmtKind::Expr(e) => self.check_expr(e),
            StmtKind::If {
                cond,
                then_block,
                else_branch: Some(eb),
            } => {
                self.check_expr(cond);
                let t_ty = self.check_block_value(then_block);
                let e_ty = match eb.as_ref() {
                    ElseBranch::Block(b) => self.check_block_value(b),
                    ElseBranch::If(inner) => self.check_stmt_value(inner),
                };
                if t_ty != Ty::Unknown && t_ty != Ty::Never && t_ty != Ty::Unit {
                    t_ty
                } else {
                    e_ty
                }
            }
            StmtKind::Match { scrutinee, arms } => {
                let synth = Expr {
                    kind: ExprKind::Match {
                        scrutinee: Box::new(scrutinee.clone()),
                        arms: arms.clone(),
                    },
                    span: stmt.span,
                };
                self.check_expr(&synth)
            }
            _ => {
                self.check_stmt(stmt);
                Ty::Unit
            }
        }
    }

    fn check_block_value(&mut self, block: &Block) -> Ty {
        let len = block.stmts.len();
        if len == 0 {
            return Ty::Unit;
        }
        let saved = self.locals.clone();
        for stmt in &block.stmts[..len - 1] {
            self.check_stmt(stmt);
        }
        let res = self.check_stmt_value(&block.stmts[len - 1]);
        self.restore_scoped_locals(saved);
        res
    }

    fn check_mvs_call_aliasing(&mut self, args: &[tektite_syntax::ast::CallArg], call_span: Span) {
        let mut inout_roots: BTreeMap<String, Span> = BTreeMap::new();
        let mut borrow_roots: BTreeMap<String, Span> = BTreeMap::new();

        for arg in args {
            match &arg.value.kind {
                ExprKind::Unary {
                    op: UnaryOp::Inout,
                    expr: inner,
                } => {
                    if let Some(root) = root_ident(inner) {
                        if let Some(&prev) = inout_roots.get(&root) {
                            self.diags.push(
                                Diagnostic::error(
                                    "E0301",
                                    Category::Ownership,
                                    format!(
                                        "MVS aliasing violation: `{root}` passed as `inout` more than once in the same call"
                                    ),
                                    arg.span,
                                )
                                .with_secondary(prev, "first `inout` access here"),
                            );
                        } else if let Some(&prev) = borrow_roots.get(&root) {
                            self.diags.push(
                                Diagnostic::error(
                                    "E0301",
                                    Category::Ownership,
                                    format!(
                                        "MVS aliasing violation: `{root}` cannot be mutated via `inout` while also borrowed in the same call"
                                    ),
                                    arg.span,
                                )
                                .with_secondary(prev, "simultaneous borrow here"),
                            );
                        } else {
                            inout_roots.insert(root, arg.span);
                        }
                    }
                }
                _ => {
                    if let Some(root) = root_ident(&arg.value) {
                        if let Some(&prev) = inout_roots.get(&root) {
                            self.diags.push(
                                Diagnostic::error(
                                    "E0301",
                                    Category::Ownership,
                                    format!(
                                        "MVS aliasing violation: `{root}` cannot be borrowed while mutated via `inout` in the same call"
                                    ),
                                    arg.span,
                                )
                                .with_secondary(prev, "`inout` mutation here")
                                .with_secondary(call_span, "conflicting call"),
                            );
                        } else {
                            borrow_roots.insert(root, arg.span);
                        }
                    }
                }
            }
        }
    }

    fn check_call_refinements_with(
        &mut self,
        solver: &RefinementSolver,
        finfo: &FnInfo,
        args: &[tektite_syntax::ast::CallArg],
        call_span: Span,
    ) {
        if finfo.where_clauses.is_empty() {
            return;
        }
        // Build substitution from param names to caller argument expressions (unwrapping `inout`/`sink`)
        let mut subst: BTreeMap<String, Expr> = BTreeMap::new();
        for (arg, (_, pname, _)) in args.iter().zip(&finfo.params) {
            subst.insert(pname.clone(), unwrap_mode_expr(&arg.value).clone());
        }
        for clause in &finfo.where_clauses {
            let instantiated = substitute_expr(clause, &subst);
            match solver.prove_expr(&instantiated) {
                ProofResult::Proved => {
                    self.refinements_proved += 1;
                }
                ProofResult::Counterexample(ce) => {
                    let mut d = Diagnostic::error(
                        "E0701",
                        Category::Refinement,
                        format!(
                            "precondition for call to `{}` is not provably satisfied",
                            finfo.name
                        ),
                        call_span,
                    );
                    for (k, v) in ce {
                        d = d.with_counterexample(k, v);
                    }
                    self.diags.push(d);
                }
                ProofResult::FuelExhausted => {
                    self.diags.push(Diagnostic::error(
                        "E0702",
                        Category::Refinement,
                        format!(
                            "refinement solver fuel limit exceeded checking call to `{}`",
                            finfo.name
                        ),
                        call_span,
                    ));
                }
            }
        }
    }

    fn fresh_ghost(&mut self, prefix: &str, name: &str) -> String {
        let id = self.ghost_counter;
        self.ghost_counter += 1;
        format!("{prefix}{name}_{id}")
    }

    fn apply_solver_assignment(
        &mut self,
        var: &str,
        op: tektite_syntax::ast::AssignOp,
        value: &Expr,
    ) {
        let ghost = self.fresh_ghost("__prev_", var);
        let renamed = self.solver.rename_var(var, &ghost);
        if renamed {
            let mut subst = BTreeMap::new();
            subst.insert(
                var.to_string(),
                Expr {
                    kind: ExprKind::Ident(ghost.clone()),
                    span: value.span,
                },
            );
            let rhs_rewritten = substitute_expr(value, &subst);
            let effective_rhs = match op {
                tektite_syntax::ast::AssignOp::Assign => Some(rhs_rewritten),
                tektite_syntax::ast::AssignOp::AddAssign => Some(Expr {
                    kind: ExprKind::Binary {
                        op: BinaryOp::Add,
                        lhs: Box::new(Expr {
                            kind: ExprKind::Ident(ghost),
                            span: value.span,
                        }),
                        rhs: Box::new(rhs_rewritten),
                    },
                    span: value.span,
                }),
                tektite_syntax::ast::AssignOp::SubAssign => Some(Expr {
                    kind: ExprKind::Binary {
                        op: BinaryOp::Sub,
                        lhs: Box::new(Expr {
                            kind: ExprKind::Ident(ghost),
                            span: value.span,
                        }),
                        rhs: Box::new(rhs_rewritten),
                    },
                    span: value.span,
                }),
                tektite_syntax::ast::AssignOp::MulAssign
                | tektite_syntax::ast::AssignOp::DivAssign => None,
            };
            if let Some(rhs) = effective_rhs {
                self.solver.assume_let_binding(var, &rhs);
            }
        }
        if let Some(binding) = self.locals.get(var)
            && matches!(binding.ty, Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize)
        {
            self.solver.register_non_negative(var);
        }
    }

    fn verify_ensures_at_return(&mut self, ret_expr: Option<&Expr>, span: Span) {
        let mut check_solver = self.solver.clone();
        if let Some(re) = ret_expr {
            check_solver.invalidate_var("result");
            check_solver.assume_let_binding("result", re);
            self.assume_call_result_ensures_into(&mut check_solver, re, Some("result"));
            if matches!(
                self.ret_ty,
                Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize
            ) {
                check_solver.register_non_negative("result");
            }
        }
        for clause in &self.ensures_clauses {
            match check_solver.prove_expr(clause) {
                ProofResult::Proved => {
                    self.ensures_proved += 1;
                    self.refinements_proved += 1;
                }
                ProofResult::Counterexample(ce) => {
                    let mut d = Diagnostic::error(
                        "E0703",
                        Category::Refinement,
                        format!(
                            "`ensures` postcondition for `{}` is not provably satisfied at return",
                            self.fn_name
                        ),
                        span,
                    )
                    .with_secondary(clause.span, "postcondition declared here");
                    for (k, v) in ce {
                        d = d.with_counterexample(k, v);
                    }
                    self.diags.push(d);
                }
                ProofResult::FuelExhausted => {
                    self.diags.push(Diagnostic::error(
                        "E0702",
                        Category::Refinement,
                        format!(
                            "refinement solver fuel limit exceeded checking `ensures` on `{}`",
                            self.fn_name
                        ),
                        span,
                    ));
                }
            }
        }
    }

    fn propagate_inout_call_ensures(
        &mut self,
        pre_call_solver: &RefinementSolver,
        finfo: &FnInfo,
        args: &[CallArg],
    ) {
        if finfo.ensures_clauses.is_empty() {
            return;
        }
        let has_inout = finfo.params.iter().any(|(m, _, _)| *m == ParamMode::Inout);
        if !has_inout {
            return;
        }
        let mut next_solver = pre_call_solver.clone();
        let mut subst: BTreeMap<String, Expr> = BTreeMap::new();
        let mut old_subst: BTreeMap<String, Expr> = BTreeMap::new();
        for (arg, (mode, pname, _)) in args.iter().zip(&finfo.params) {
            let clean = unwrap_mode_expr(&arg.value).clone();
            if *mode == ParamMode::Inout
                && let Some(root) = root_ident(&clean)
            {
                let ghost = self.fresh_ghost("__prev_", &root);
                if next_solver.rename_var(&root, &ghost) {
                    old_subst.insert(
                        pname.clone(),
                        Expr {
                            kind: ExprKind::Ident(ghost),
                            span: arg.span,
                        },
                    );
                }
            }
            subst.insert(pname.clone(), clean);
        }
        for clause in &finfo.ensures_clauses {
            if expr_mentions_ident(clause, "result") {
                continue;
            }
            let instantiated = substitute_ensures_expr(clause, &subst, &old_subst);
            next_solver.assume_expr(&instantiated);
        }
        self.solver = next_solver;
    }

    fn assume_call_result_ensures(&mut self, value: &Expr, result_name: Option<&str>) {
        let mut solver = std::mem::take(&mut self.solver);
        self.assume_call_result_ensures_into(&mut solver, value, result_name);
        self.solver = solver;
    }

    fn assume_call_result_ensures_into(
        &self,
        solver: &mut RefinementSolver,
        value: &Expr,
        result_name: Option<&str>,
    ) {
        let ExprKind::Call { callee, args, .. } = &value.kind else {
            return;
        };
        let ExprKind::Ident(fname) = &callee.kind else {
            return;
        };
        let Some(finfo) = self
            .env
            .functions
            .get(fname)
            .or_else(|| self.env.extern_fns.get(fname))
        else {
            return;
        };
        if finfo.ensures_clauses.is_empty() {
            return;
        }
        let mut subst: BTreeMap<String, Expr> = BTreeMap::new();
        for (arg, (_, pname, _)) in args.iter().zip(&finfo.params) {
            subst.insert(pname.clone(), unwrap_mode_expr(&arg.value).clone());
        }
        if let Some(rname) = result_name {
            subst.insert(
                "result".to_string(),
                Expr {
                    kind: ExprKind::Ident(rname.to_string()),
                    span: value.span,
                },
            );
        }
        let old_subst = BTreeMap::new();
        for clause in &finfo.ensures_clauses {
            let instantiated = substitute_ensures_expr(clause, &subst, &old_subst);
            solver.assume_expr(&instantiated);
        }
    }

    fn prove_loop_invariant(&mut self, inv: &Expr, context: &str) {
        match self.solver.prove_expr(inv) {
            ProofResult::Proved => {
                self.invariants_proved += 1;
                self.refinements_proved += 1;
            }
            ProofResult::Counterexample(ce) => {
                let mut d = Diagnostic::error(
                    "E0704",
                    Category::Refinement,
                    format!(
                        "loop `invariant` in `{}` is not provably satisfied {context}",
                        self.fn_name
                    ),
                    inv.span,
                );
                for (k, v) in ce {
                    d = d.with_counterexample(k, v);
                }
                self.diags.push(d);
            }
            ProofResult::FuelExhausted => {
                self.diags.push(Diagnostic::error(
                    "E0702",
                    Category::Refinement,
                    format!(
                        "refinement solver fuel limit exceeded checking loop `invariant` in `{}`",
                        self.fn_name
                    ),
                    inv.span,
                ));
            }
        }
    }

    fn prove_decreases_nonneg(&mut self, dec: &Expr, context: &str) {
        let ge0 = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Ge,
                lhs: Box::new(dec.clone()),
                rhs: Box::new(Expr {
                    kind: ExprKind::Int(0),
                    span: dec.span,
                }),
            },
            span: dec.span,
        };
        match self.solver.prove_expr(&ge0) {
            ProofResult::Proved => {
                self.termination_proved += 1;
                self.refinements_proved += 1;
            }
            ProofResult::Counterexample(ce) => {
                let mut d = Diagnostic::error(
                    "E0705",
                    Category::Refinement,
                    format!(
                        "`decreases` termination measure in `{}` is not provably non-negative {context}",
                        self.fn_name
                    ),
                    dec.span,
                );
                for (k, v) in ce {
                    d = d.with_counterexample(k, v);
                }
                self.diags.push(d);
            }
            ProofResult::FuelExhausted => {
                self.diags.push(Diagnostic::error(
                    "E0702",
                    Category::Refinement,
                    format!(
                        "refinement solver fuel limit exceeded checking `decreases` in `{}`",
                        self.fn_name
                    ),
                    dec.span,
                ));
            }
        }
    }

    fn snapshot_loop_decreases(&mut self, dec: &Expr, mutated: &BTreeSet<String>) -> Expr {
        let mut subst = BTreeMap::new();
        for mv in mutated {
            let snap = self.fresh_ghost("__loop_entry_", mv);
            self.solver.add_diff_eq(&snap, mv, 0);
            subst.insert(
                mv.clone(),
                Expr {
                    kind: ExprKind::Ident(snap),
                    span: dec.span,
                },
            );
        }
        substitute_expr(dec, &subst)
    }

    fn prove_decreases_strict(&mut self, dec_after: &Expr, dec_before: &Expr, context: &str) {
        let lt = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Lt,
                lhs: Box::new(dec_after.clone()),
                rhs: Box::new(dec_before.clone()),
            },
            span: dec_after.span,
        };
        match self.solver.prove_expr(&lt) {
            ProofResult::Proved => {
                self.termination_proved += 1;
                self.refinements_proved += 1;
            }
            ProofResult::Counterexample(ce) => {
                let mut d = Diagnostic::error(
                    "E0705",
                    Category::Refinement,
                    format!(
                        "`decreases` termination measure in `{}` does not strictly decrease {context}",
                        self.fn_name
                    ),
                    dec_after.span,
                );
                for (k, v) in ce {
                    d = d.with_counterexample(k, v);
                }
                self.diags.push(d);
            }
            ProofResult::FuelExhausted => {
                self.diags.push(Diagnostic::error(
                    "E0702",
                    Category::Refinement,
                    format!(
                        "refinement solver fuel limit exceeded checking `decreases` in `{}`",
                        self.fn_name
                    ),
                    dec_after.span,
                ));
            }
        }
    }

    fn check_recursive_decreases(
        &mut self,
        solver: &RefinementSolver,
        args: &[CallArg],
        call_span: Span,
    ) {
        let Some(dec) = self.fn_decreases.clone() else {
            if self.is_total {
                self.diags.push(Diagnostic::error(
                    "E0705",
                    Category::Refinement,
                    format!(
                        "recursive `total` function `{}` requires a `decreases` termination measure",
                        self.fn_name
                    ),
                    call_span,
                ));
            }
            return;
        };
        let mut entry_subst = BTreeMap::new();
        let mut call_subst = BTreeMap::new();
        for (pname, arg) in self.fn_param_names.iter().zip(args.iter()) {
            entry_subst.insert(
                pname.clone(),
                Expr {
                    kind: ExprKind::Ident(format!("__fn_entry_{pname}")),
                    span: dec.span,
                },
            );
            call_subst.insert(pname.clone(), unwrap_mode_expr(&arg.value).clone());
        }
        let dec_entry = substitute_expr(&dec, &entry_subst);
        let dec_call = substitute_expr(&dec, &call_subst);
        let lt = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Lt,
                lhs: Box::new(dec_call),
                rhs: Box::new(dec_entry),
            },
            span: call_span,
        };
        match solver.prove_expr(&lt) {
            ProofResult::Proved => {
                self.termination_proved += 1;
                self.refinements_proved += 1;
            }
            ProofResult::Counterexample(ce) => {
                let mut d = Diagnostic::error(
                    "E0705",
                    Category::Refinement,
                    format!(
                        "recursive call to `{}` does not strictly decrease its `decreases` measure",
                        self.fn_name
                    ),
                    call_span,
                )
                .with_secondary(dec.span, "termination measure declared here");
                for (k, v) in ce {
                    d = d.with_counterexample(k, v);
                }
                self.diags.push(d);
            }
            ProofResult::FuelExhausted => {
                self.diags.push(Diagnostic::error(
                    "E0702",
                    Category::Refinement,
                    format!(
                        "refinement solver fuel limit exceeded checking recursive `decreases` on `{}`",
                        self.fn_name
                    ),
                    call_span,
                ));
            }
        }
    }

    fn check_refinement_alias(
        &mut self,
        te: &tektite_syntax::ast::TypeExpr,
        value: &Expr,
        span: Span,
    ) {
        if let tektite_syntax::ast::TypeKind::Named { name, .. } = &te.kind
            && let Some(alias) = self.env.aliases.get(name)
        {
            if alias.refinements.is_empty() {
                return;
            }
            let mut subst = BTreeMap::new();
            subst.insert("self".to_string(), value.clone());
            for clause in &alias.refinements {
                let instantiated = substitute_expr(clause, &subst);
                match self.solver.prove_expr(&instantiated) {
                    ProofResult::Proved => {
                        self.refinements_proved += 1;
                    }
                    ProofResult::Counterexample(ce) => {
                        let mut d = Diagnostic::error(
                            "E0701",
                            Category::Refinement,
                            format!("value does not satisfy refinement type `{name}`"),
                            span,
                        );
                        for (k, v) in ce {
                            d = d.with_counterexample(k, v);
                        }
                        self.diags.push(d);
                    }
                    ProofResult::FuelExhausted => {
                        self.diags.push(Diagnostic::error(
                            "E0702",
                            Category::Refinement,
                            format!("refinement solver fuel limit exceeded for `{name}`"),
                            span,
                        ));
                    }
                }
            }
        }
    }

    fn check_assignable(&mut self, expected: &Ty, actual: &Ty, span: Span) {
        if matches!(expected, Ty::Unknown | Ty::TypeParam(_))
            || matches!(actual, Ty::Unknown | Ty::Never | Ty::TypeParam(_))
        {
            return;
        }
        // Nullability check: non-null T cannot accept T?
        if !matches!(expected, Ty::Nullable(_)) && matches!(actual, Ty::Nullable(_)) {
            self.diags.push(Diagnostic::error(
                "E0210",
                Category::Type,
                format!("cannot assign nullable `{actual}` to non-null type `{expected}`; narrow with `if x != null` first"),
                span,
            ));
            return;
        }
        // Allow numeric literal widening between integer types and float types
        if expected.is_integer() && actual.is_integer() {
            return;
        }
        if expected.is_float() && actual.is_float() {
            return;
        }
        // Allow Path <-> Str literal conversion for CLI defaults like `root: Path = "."`
        if matches!(
            (expected, actual),
            (Ty::Path, Ty::Str) | (Ty::Str, Ty::Path)
        ) {
            return;
        }
        // Allow handle-backed stdlib types (`Str`, `Vec`, `Map`, `Bytes`) to interop with raw `i64` handles
        if matches!(
            (expected, actual),
            (Ty::I64, Ty::Str | Ty::Vec(_) | Ty::Map(_, _))
                | (Ty::Str | Ty::Vec(_) | Ty::Map(_, _), Ty::I64)
        ) || matches!(
            (expected, actual),
            (Ty::I64, Ty::Struct(s)) | (Ty::Struct(s), Ty::I64) if s == "Bytes"
        ) {
            return;
        }
        // Allow compatible tables (projection/agg subsets)
        if matches!((expected, actual), (Ty::Table(_), Ty::Table(_))) {
            return;
        }
        if let Ty::Nullable(inner) = expected
            && inner.as_ref() == actual
        {
            return;
        }
        if let (Ty::Vec(a), Ty::Vec(b)) = (expected, actual) {
            self.check_assignable(a, b, span);
            return;
        }
        if let (Ty::Slice(a), Ty::Slice(b) | Ty::SliceMut(b)) | (Ty::SliceMut(a), Ty::SliceMut(b)) =
            (expected, actual)
        {
            self.check_assignable(a, b, span);
            return;
        }
        if let (Ty::Map(k1, v1), Ty::Map(k2, v2)) = (expected, actual) {
            self.check_assignable(k1, k2, span);
            self.check_assignable(v1, v2, span);
            return;
        }
        if let (Ty::Option(a), Ty::Option(b)) = (expected, actual) {
            self.check_assignable(a, b, span);
            return;
        }
        if let (Ty::Result(ok1, err1), Ty::Result(ok2, err2)) = (expected, actual) {
            self.check_assignable(ok1, ok2, span);
            self.check_assignable(err1, err2, span);
            return;
        }
        if expected != actual {
            self.diags.push(Diagnostic::error(
                "E0205",
                Category::Type,
                format!("type mismatch: expected `{expected}`, found `{actual}`"),
                span,
            ));
        }
    }

    fn resolve_variant_payload_tys(&self, scr_ty: &Ty, path: &[String]) -> Vec<Ty> {
        let Some(vname) = path.last() else {
            return Vec::new();
        };
        match scr_ty {
            Ty::Option(inner) if vname == "Some" => vec![(**inner).clone()],
            Ty::Result(ok, _) if vname == "Ok" => vec![(**ok).clone()],
            Ty::Result(_, err) if vname == "Err" => vec![(**err).clone()],
            Ty::Enum(ename) => self
                .env
                .enum_variant_types
                .get(&(ename.clone(), vname.clone()))
                .cloned()
                .unwrap_or_default(),
            _ => {
                if path.len() >= 2 {
                    self.env
                        .enum_variant_types
                        .get(&(path[path.len() - 2].clone(), vname.clone()))
                        .cloned()
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn invalidate_solver_var(&mut self, var: &str) {
        self.solver.invalidate_var(var);
        if let Some(binding) = self.locals.get(var)
            && matches!(binding.ty, Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize)
        {
            self.solver.register_non_negative(var);
        }
    }

    fn mark_consumed(&mut self, var: &str, span: Span) {
        if let Some(binding) = self.locals.get_mut(var) {
            if binding.state == VarState::Consumed {
                let mut d = Diagnostic::error(
                    if binding.linear { "E0402" } else { "E0302" },
                    if binding.linear {
                        Category::Linearity
                    } else {
                        Category::Ownership
                    },
                    format!("linear/moved resource `{var}` was already consumed"),
                    span,
                );
                if let Some(ms) = binding.moved_span {
                    d = d.with_secondary(ms, "previously consumed here");
                }
                self.diags.push(d);
            } else {
                binding.state = VarState::Consumed;
                binding.moved_span = Some(span);
            }
        }
    }

    fn snapshot_linear_states(&self) -> BTreeMap<String, VarState> {
        self.locals
            .iter()
            .filter(|(_, b)| b.linear)
            .map(|(k, b)| (k.clone(), b.state))
            .collect()
    }

    fn restore_linear_states(&mut self, snap: &BTreeMap<String, VarState>) {
        for (k, &st) in snap {
            if let Some(b) = self.locals.get_mut(k) {
                b.state = st;
            }
        }
    }

    fn check_unconsumed_linear_on_exit(&mut self, exit_span: Span) {
        for (name, binding) in &self.locals {
            if binding.linear && binding.state == VarState::Live && !binding.deferred_consume {
                self.diags.push(
                    Diagnostic::error(
                        "E0401",
                        Category::Linearity,
                        format!("linear resource `{name}` must be consumed before exiting scope"),
                        exit_span,
                    )
                    .with_secondary(binding.def_span, "linear resource created here"),
                );
            }
        }
    }

    fn finish_scope(&mut self) {
        let span = self.fn_sig_span;
        self.check_unconsumed_linear_on_exit(span);
    }
}

fn root_ident(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Ident(s) => Some(s.clone()),
        ExprKind::Field { base, .. } | ExprKind::Index { base, .. } => root_ident(base),
        _ => None,
    }
}

fn collect_mutated_vars_in_block(block: &Block, out: &mut BTreeSet<String>) {
    for stmt in &block.stmts {
        collect_mutated_vars_in_stmt(stmt, out);
    }
}

fn collect_mutated_vars_in_stmt(stmt: &Stmt, out: &mut BTreeSet<String>) {
    match &stmt.kind {
        StmtKind::Assign { target, value, .. } => {
            if let Some(root) = root_ident(target) {
                out.insert(root);
            }
            collect_mutated_vars_in_expr(value, out);
        }
        StmtKind::Let { value, .. } | StmtKind::Var { value, .. } | StmtKind::Expr(value) => {
            collect_mutated_vars_in_expr(value, out);
        }
        StmtKind::Return(Some(e)) => collect_mutated_vars_in_expr(e, out),
        StmtKind::Return(None) => {}
        StmtKind::Defer(DeferBody::Expr(e)) => collect_mutated_vars_in_expr(e, out),
        StmtKind::Defer(DeferBody::Block(b))
        | StmtKind::Trusted { body: b, .. }
        | StmtKind::With { body: b, .. } => collect_mutated_vars_in_block(b, out),
        StmtKind::While { cond, body, .. } => {
            collect_mutated_vars_in_expr(cond, out);
            collect_mutated_vars_in_block(body, out);
        }
        StmtKind::For { iter, body, .. } => {
            collect_mutated_vars_in_expr(iter, out);
            collect_mutated_vars_in_block(body, out);
        }
        StmtKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            collect_mutated_vars_in_expr(cond, out);
            collect_mutated_vars_in_block(then_block, out);
            if let Some(eb) = else_branch {
                match eb.as_ref() {
                    ElseBranch::Block(b) => collect_mutated_vars_in_block(b, out),
                    ElseBranch::If(s) => collect_mutated_vars_in_stmt(s, out),
                }
            }
        }
        StmtKind::Match { scrutinee, arms } => {
            collect_mutated_vars_in_expr(scrutinee, out);
            for a in arms {
                if let Some(g) = &a.guard {
                    collect_mutated_vars_in_expr(g, out);
                }
                match &a.body {
                    MatchArmBody::Expr(e) => collect_mutated_vars_in_expr(e, out),
                    MatchArmBody::Block(b) => collect_mutated_vars_in_block(b, out),
                }
            }
        }
    }
}

fn collect_mutated_vars_in_expr(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Unary {
            op: UnaryOp::Inout,
            expr: inner,
        } => {
            if let Some(root) = root_ident(inner) {
                out.insert(root);
            }
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::Try(inner) | ExprKind::Unwrap(inner) => {
            collect_mutated_vars_in_expr(inner, out)
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_mutated_vars_in_expr(lhs, out);
            collect_mutated_vars_in_expr(rhs, out);
        }
        ExprKind::Call { callee, args, .. } => {
            collect_mutated_vars_in_expr(callee, out);
            for a in args {
                collect_mutated_vars_in_expr(&a.value, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_mutated_vars_in_expr(receiver, out);
            for a in args {
                collect_mutated_vars_in_expr(&a.value, out);
            }
        }
        ExprKind::Block(b) => collect_mutated_vars_in_block(b, out),
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            collect_mutated_vars_in_expr(cond, out);
            collect_mutated_vars_in_block(then_block, out);
            collect_mutated_vars_in_block(else_block, out);
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_mutated_vars_in_expr(scrutinee, out);
            for a in arms {
                match &a.body {
                    MatchArmBody::Expr(e) => collect_mutated_vars_in_expr(e, out),
                    MatchArmBody::Block(b) => collect_mutated_vars_in_block(b, out),
                }
            }
        }
        _ => {}
    }
}

fn block_always_exits(block: &Block) -> bool {
    block.stmts.iter().any(|s| match &s.kind {
        StmtKind::Return(_) => true,
        StmtKind::Trusted { body, .. } | StmtKind::With { body, .. } => block_always_exits(body),
        StmtKind::If {
            then_block,
            else_branch: Some(eb),
            ..
        } => {
            block_always_exits(then_block)
                && match eb.as_ref() {
                    ElseBranch::Block(b) => block_always_exits(b),
                    ElseBranch::If(nested) => block_always_exits(&Block {
                        stmts: vec![nested.clone()],
                        span: nested.span,
                    }),
                }
        }
        _ => false,
    })
}

fn unwrap_mode_expr(expr: &Expr) -> &Expr {
    match &expr.kind {
        ExprKind::Unary {
            op: UnaryOp::Inout | UnaryOp::Sink,
            expr: inner,
        } => inner,
        _ => expr,
    }
}

fn expr_mentions_ident(expr: &Expr, target: &str) -> bool {
    match &expr.kind {
        ExprKind::Ident(s) => s == target,
        ExprKind::Field { base, .. } => expr_mentions_ident(base, target),
        ExprKind::Unary { expr: inner, .. } => expr_mentions_ident(inner, target),
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_mentions_ident(lhs, target) || expr_mentions_ident(rhs, target)
        }
        ExprKind::Call { callee, args, .. } => {
            expr_mentions_ident(callee, target)
                || args.iter().any(|a| expr_mentions_ident(&a.value, target))
        }
        _ => false,
    }
}

fn substitute_ensures_expr(
    expr: &Expr,
    subst: &BTreeMap<String, Expr>,
    old_subst: &BTreeMap<String, Expr>,
) -> Expr {
    if let ExprKind::Call { callee, args, .. } = &expr.kind
        && let ExprKind::Ident(fname) = &callee.kind
        && fname == "old"
        && args.len() == 1
        && let ExprKind::Ident(pname) = &args[0].value.kind
        && let Some(rep) = old_subst.get(pname)
    {
        return rep.clone();
    }
    let kind = match &expr.kind {
        ExprKind::Ident(name) => {
            if let Some(rep) = subst.get(name) {
                return rep.clone();
            }
            ExprKind::Ident(name.clone())
        }
        ExprKind::Field { base, field } => ExprKind::Field {
            base: Box::new(substitute_ensures_expr(base, subst, old_subst)),
            field: field.clone(),
        },
        ExprKind::Binary { op, lhs, rhs } => ExprKind::Binary {
            op: *op,
            lhs: Box::new(substitute_ensures_expr(lhs, subst, old_subst)),
            rhs: Box::new(substitute_ensures_expr(rhs, subst, old_subst)),
        },
        ExprKind::Unary { op, expr: inner } => ExprKind::Unary {
            op: *op,
            expr: Box::new(substitute_ensures_expr(inner, subst, old_subst)),
        },
        other => other.clone(),
    };
    Expr {
        kind,
        span: expr.span,
    }
}

fn substitute_expr(expr: &Expr, subst: &BTreeMap<String, Expr>) -> Expr {
    let kind = match &expr.kind {
        ExprKind::Ident(name) => {
            if let Some(rep) = subst.get(name) {
                return rep.clone();
            }
            ExprKind::Ident(name.clone())
        }
        ExprKind::Field { base, field } => ExprKind::Field {
            base: Box::new(substitute_expr(base, subst)),
            field: field.clone(),
        },
        ExprKind::Binary { op, lhs, rhs } => ExprKind::Binary {
            op: *op,
            lhs: Box::new(substitute_expr(lhs, subst)),
            rhs: Box::new(substitute_expr(rhs, subst)),
        },
        ExprKind::Unary { op, expr: inner } => ExprKind::Unary {
            op: *op,
            expr: Box::new(substitute_expr(inner, subst)),
        },
        ExprKind::Call {
            callee,
            type_args,
            args,
        } => ExprKind::Call {
            callee: Box::new(substitute_expr(callee, subst)),
            type_args: type_args.clone(),
            args: args
                .iter()
                .map(|a| CallArg {
                    name: a.name.clone(),
                    value: substitute_expr(&a.value, subst),
                    span: a.span,
                })
                .collect(),
        },
        other => other.clone(),
    };
    Expr {
        kind,
        span: expr.span,
    }
}

/// Centralized effect classification for built-in stdlib intrinsics so `FnAnalysis.pure`
/// and `inferred_effects` are always truthful (preventing I/O functions from masquerading as pure).
fn intrinsic_inferred_effect(name: &str) -> Option<&'static str> {
    if name.starts_with("fs_")
        || matches!(
            name,
            "buf_read_file"
                | "buf_write_file"
                | "buf_readdir_typed"
                | "io_open_read"
                | "io_open_write"
                | "io_read_lines"
                | "io_read_chunk"
                | "io_write_str"
                | "io_write_bytes"
                | "io_sponge"
                | "bytebuf_read_file"
                | "sha256_file"
                | "sha256_files"
        )
    {
        return Some("Fs");
    }
    if name.starts_with("net_")
        || name.starts_with("http_")
        || name.starts_with("web_listen")
        || name.starts_with("web_accept")
        || name.starts_with("web_proxy")
        || name.starts_with("web_resp_")
        || name.starts_with("web_ws_")
        || name.starts_with("web_sse_")
        || name.starts_with("redis_")
        || name.starts_with("pg_")
        || name.starts_with("mux_serve_")
        || name.starts_with("mux_tcp_")
        || name.starts_with("ninep_l_")
        || matches!(name, "swiss_dig")
    {
        return Some("Net");
    }
    if name.starts_with("sqlite_") {
        return Some("Db");
    }
    if name.starts_with("env_")
        || matches!(name, "cwd_str" | "cli_arg" | "cli_arg_count" | "cli_argv0")
    {
        return Some("Env");
    }
    if matches!(
        name,
        "stdout_write"
            | "stdout_flush"
            | "str_print"
            | "buf_write_stdout"
            | "io_write_stdout_bytes"
            | "io_copy_to_stdout"
            | "svec_write_stdout"
    ) {
        return Some("Stdout");
    }
    if matches!(name, "stderr_write" | "eprint_str") {
        return Some("Stderr");
    }
    if name.starts_with("time_") || matches!(name, "unix_time_ms") {
        return Some("Clock");
    }
    if matches!(name, "urandom_i64" | "csprng_i64") {
        return Some("Rand");
    }
    None
}

fn eval_const_i64(expr: &Expr, scalars: &BTreeMap<String, (Ty, i64)>) -> Option<i64> {
    match &expr.kind {
        ExprKind::Int(v) => Some(*v as i64),
        ExprKind::Bool(b) => Some(i64::from(*b)),
        ExprKind::Ident(name) => scalars.get(name).map(|(_, v)| *v),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => eval_const_i64(inner, scalars).map(i64::wrapping_neg),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => eval_const_i64(inner, scalars).map(|v| i64::from(v == 0)),
        ExprKind::Binary { op, lhs, rhs } => {
            let l = eval_const_i64(lhs, scalars)?;
            let r = eval_const_i64(rhs, scalars)?;
            match op {
                BinaryOp::Add => Some(l.wrapping_add(r)),
                BinaryOp::Sub => Some(l.wrapping_sub(r)),
                BinaryOp::Mul => Some(l.wrapping_mul(r)),
                BinaryOp::Div => {
                    if r == 0 {
                        None
                    } else {
                        Some(l.wrapping_div(r))
                    }
                }
                BinaryOp::Rem => {
                    if r == 0 {
                        None
                    } else {
                        Some(l.wrapping_rem(r))
                    }
                }
                BinaryOp::BitAnd => Some(l & r),
                BinaryOp::BitOr => Some(l | r),
                BinaryOp::BitXor => Some(l ^ r),
                BinaryOp::Shl => Some(l.wrapping_shl((r as u32) & 63)),
                BinaryOp::Shr => Some(l.wrapping_shr((r as u32) & 63)),
                _ => None,
            }
        }
        _ => None,
    }
}
