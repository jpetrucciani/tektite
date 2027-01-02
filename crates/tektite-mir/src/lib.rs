#![forbid(unsafe_code)]

//! SSA/CFG Mid-level IR (MIR), CoW/in-place reuse analysis, bounds-elision metadata, and DataFrame fusion.

mod analysis;
pub mod fusion;
pub mod ir;
pub mod opt;
pub mod ssa_opt;
pub mod verify;

pub use analysis::register_wasm_embed_compiler;
use analysis::*;
pub use ir::*;

pub use fusion::{DataFramePlan, MORSEL_ROWS, extract_dataframe_plans};

use std::collections::{BTreeMap, BTreeSet};
use tektite_hir::{HirItemKind, HirModule};
use tektite_span::Span;
pub use tektite_syntax::ast::ParamMode as ParamModeAlias;
use tektite_syntax::ast::{
    BinaryOp, Block, DeferBody, ElseBranch, Endianness, Expr, ExprKind, FnDecl, MatchArm,
    MatchArmBody, ParamMode, Pattern, Stmt, StmtKind, UnaryOp,
};
use tektite_types::{Ty, TypeCheckReport, TypeEnv};

/// Lower a type-checked HIR module into SSA/CFG MIR with CoW analysis, DataFrame fusion, and MIR optimizations.
#[must_use]
pub fn lower_to_mir(hir: &HirModule, env: &TypeEnv, report: &TypeCheckReport) -> MirModule {
    lower_to_mir_internal(hir, env, report, false, true)
}

/// Lower a type-checked HIR module into unoptimized SSA/CFG MIR (for differential translation validation).
#[must_use]
pub fn lower_to_mir_unoptimized(
    hir: &HirModule,
    env: &TypeEnv,
    report: &TypeCheckReport,
) -> MirModule {
    lower_to_mir_internal(hir, env, report, false, false)
}

/// Lower a type-checked HIR module with debug call-stack frames and line-coverage probes
/// (used by `tektite test` for full `.tek` backtraces and `--coverage`).
#[must_use]
pub fn lower_to_mir_instrumented(
    hir: &HirModule,
    env: &TypeEnv,
    report: &TypeCheckReport,
) -> MirModule {
    lower_to_mir_internal(hir, env, report, true, true)
}

fn lower_to_mir_internal(
    hir: &HirModule,
    env: &TypeEnv,
    report: &TypeCheckReport,
    instrument: bool,
    run_opt: bool,
) -> MirModule {
    let mut functions = Vec::new();
    let mut tests = Vec::new();
    let mut test_budgets: BTreeMap<String, u64> = BTreeMap::new();
    let mut benches = Vec::new();
    let mut struct_decls: BTreeMap<String, Vec<tektite_syntax::ast::FieldDecl>> = BTreeMap::new();
    let mut struct_cmds: BTreeMap<String, CmdAttrMeta> = BTreeMap::new();
    for item in &hir.items {
        if let HirItemKind::Struct(s) = &item.kind {
            struct_decls.insert(s.name.clone(), s.fields.clone());
            for attr in &item.attrs {
                if let tektite_syntax::ast::Attr::Cmd {
                    name,
                    version,
                    about,
                    ..
                } = attr
                {
                    struct_cmds.insert(
                        s.name.clone(),
                        (name.clone(), version.clone(), about.clone()),
                    );
                }
            }
        }
    }

    let extract_hints = |attrs: &[tektite_syntax::ast::Attr]| -> CodegenHints {
        let mut h = CodegenHints::default();
        for a in attrs {
            match a {
                tektite_syntax::ast::Attr::Inline(mode, _) => h.inline = *mode,
                tektite_syntax::ast::Attr::Hot(_) => h.hot = true,
                tektite_syntax::ast::Attr::Cold(_) => h.cold = true,
                tektite_syntax::ast::Attr::ThreadedDispatch(_) => h.threaded_dispatch = true,
                _ => {}
            }
        }
        h
    };
    let mut generic_fn_decls: BTreeMap<String, (&FnDecl, CodegenHints)> = BTreeMap::new();
    for item in &hir.items {
        if let HirItemKind::Fn(f) = &item.kind
            && !f.sig.generics.is_empty()
        {
            generic_fn_decls.insert(f.sig.name.clone(), (f, extract_hints(&item.attrs)));
        }
    }
    let mut mono_queue: Vec<(String, String, BTreeMap<String, Ty>)> = Vec::new();
    let mut mono_seen: BTreeSet<String> = BTreeSet::new();
    let mut lifted_closures: Vec<MirFunction> = Vec::new();
    let mut closure_counter: usize = 0;
    let empty_subst: BTreeMap<String, Ty> = BTreeMap::new();

    for item in &hir.items {
        match &item.kind {
            HirItemKind::Fn(f) => {
                if !f.sig.generics.is_empty() {
                    continue;
                }
                let mut mf = lower_fn(
                    f,
                    &f.sig.name,
                    env,
                    report,
                    &hir.name,
                    &struct_decls,
                    &struct_cmds,
                    instrument,
                    &empty_subst,
                    &mut mono_queue,
                    &mut mono_seen,
                    &mut lifted_closures,
                    &mut closure_counter,
                );
                mf.codegen_hints = extract_hints(&item.attrs);
                functions.push(mf);
            }
            HirItemKind::Test(t) => {
                tests.push(t.name.clone());
                for attr in &item.attrs {
                    if let tektite_syntax::ast::Attr::Budget {
                        max_heap_allocs, ..
                    } = attr
                    {
                        test_budgets.insert(t.name.clone(), *max_heap_allocs);
                    }
                }
                let synthetic_fn = FnDecl {
                    docs: Vec::new(),
                    sig: tektite_syntax::ast::FnSig {
                        docs: Vec::new(),
                        name: format!("__test_{}", sanitize_ident(&t.name)),
                        generics: Vec::new(),
                        params: Vec::new(),
                        ret_ty: None,
                        error_types: Vec::new(),
                        needs: Vec::new(),
                        where_clauses: Vec::new(),
                        ensures_clauses: Vec::new(),
                        decreases: None,
                        span: t.span,
                    },
                    body: t.body.clone(),
                    span: t.span,
                };
                functions.push(lower_fn(
                    &synthetic_fn,
                    &synthetic_fn.sig.name,
                    env,
                    report,
                    &hir.name,
                    &struct_decls,
                    &struct_cmds,
                    instrument,
                    &empty_subst,
                    &mut mono_queue,
                    &mut mono_seen,
                    &mut lifted_closures,
                    &mut closure_counter,
                ));
            }
            HirItemKind::Bench(b) => {
                benches.push(b.name.clone());
                let synthetic_fn = FnDecl {
                    docs: Vec::new(),
                    sig: tektite_syntax::ast::FnSig {
                        docs: Vec::new(),
                        name: format!("__bench_{}", sanitize_ident(&b.name)),
                        generics: Vec::new(),
                        params: Vec::new(),
                        ret_ty: None,
                        error_types: Vec::new(),
                        needs: Vec::new(),
                        where_clauses: Vec::new(),
                        ensures_clauses: Vec::new(),
                        decreases: None,
                        span: b.span,
                    },
                    body: b.body.clone(),
                    span: b.span,
                };
                functions.push(lower_fn(
                    &synthetic_fn,
                    &synthetic_fn.sig.name,
                    env,
                    report,
                    &hir.name,
                    &struct_decls,
                    &struct_cmds,
                    false,
                    &empty_subst,
                    &mut mono_queue,
                    &mut mono_seen,
                    &mut lifted_closures,
                    &mut closure_counter,
                ));
            }
            _ => {}
        }
    }

    // Drain on-demand generic function monomorphization queue (supports generic calling generic!)
    // Cap total instantiations and mangled name depth to prevent infinite recursive generic OOM DoS
    // (e.g. `fn bomb<T>() { bomb<Vec<T>>() }`).
    const MAX_MONO_INSTANCES: usize = 1024;
    const MAX_MONO_NAME_LEN: usize = 512;
    let mut mono_count = 0usize;
    while let Some((mangled, base_name, subst)) = mono_queue.pop() {
        if mono_count >= MAX_MONO_INSTANCES || mangled.len() > MAX_MONO_NAME_LEN {
            break;
        }
        mono_count += 1;
        if let Some(&(template, hints)) = generic_fn_decls.get(&base_name) {
            let mut spec_decl = template.clone();
            spec_decl.sig.name = mangled;
            let mut mf = lower_fn(
                &spec_decl,
                &base_name,
                env,
                report,
                &hir.name,
                &struct_decls,
                &struct_cmds,
                instrument,
                &subst,
                &mut mono_queue,
                &mut mono_seen,
                &mut lifted_closures,
                &mut closure_counter,
            );
            mf.codegen_hints = hints;
            functions.push(mf);
        }
    }
    functions.extend(lifted_closures);

    // Synthesize recursive RAII drop glue (`__tk_drop_struct_<S>`, `__tk_drop_enum_<E>`)
    // for structs/enums containing owned fields (ByteBuf, IntArr, Vec, Map, nested Struct/Enum).
    let (drop_glue_fns, _drop_struct_set, _drop_enum_set) = synthesize_drop_glue_functions(env);
    functions.extend(drop_glue_fns);

    let const_arrays: BTreeMap<String, Vec<i64>> = env
        .const_arrays
        .iter()
        .map(|(k, (_, vals))| (k.clone(), vals.clone()))
        .collect();
    let mut module = MirModule {
        name: hir.name.clone(),
        functions,
        structs: env.structs.clone(),
        bitstructs: env.bitstructs.clone(),
        const_arrays,
        tests,
        test_budgets,
        benches,
    };
    if run_opt {
        opt::optimize_module(&mut module);
    }
    module
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn owned_drop_kind_for_ty(ty: &Ty, env: &TypeEnv) -> Option<i64> {
    match ty {
        Ty::Vec(_) => Some(1),
        Ty::Map(_, _) => Some(2),
        Ty::Struct(s) if s == "Bytes" => Some(3),
        Ty::Struct(s) if s == "StrMap" => Some(6),
        Ty::Struct(s) if s == "StrVec" => Some(7),
        Ty::Struct(s) if s == "ByteBuf" => Some(8),
        Ty::Struct(s) if s == "IntArr" => Some(9),
        Ty::Struct(s) if env.structs.contains_key(s) => Some(4),
        Ty::Enum(e) if env.enum_has_payload.contains(e) => Some(5),
        Ty::Option(_) | Ty::Result(_, _) => Some(5),
        _ => None,
    }
}

fn struct_needs_drop_glue(name: &str, env: &TypeEnv) -> bool {
    env.structs.get(name).is_some_and(|s| {
        s.fields
            .iter()
            .any(|(_, fty, _)| owned_drop_kind_for_ty(fty, env).is_some())
    })
}

fn enum_needs_drop_glue(name: &str, env: &TypeEnv) -> bool {
    if !env.enum_has_payload.contains(name) {
        return false;
    }
    let Some(variants) = env.enums.get(name) else {
        return false;
    };
    variants.iter().any(|v| {
        env.enum_variant_types
            .get(&(name.to_string(), v.clone()))
            .is_some_and(|tys| {
                tys.iter()
                    .any(|fty| owned_drop_kind_for_ty(fty, env).is_some())
            })
    })
}

fn emit_drop_call_for_ty(
    insts: &mut Vec<MirInst>,
    next_vreg: &mut u32,
    val: VReg,
    ty: &Ty,
    env: &TypeEnv,
) {
    let Some(kind) = owned_drop_kind_for_ty(ty, env) else {
        return;
    };
    let mut nv = || {
        let r = VReg(*next_vreg);
        *next_vreg += 1;
        r
    };
    let dst = nv();
    match ty {
        Ty::Struct(sname) if struct_needs_drop_glue(sname, env) => {
            insts.push(MirInst::Call {
                dst: Some(dst),
                callee: format!("__tk_drop_struct_{}", sanitize_ident(sname)),
                args: vec![val],
            });
        }
        Ty::Enum(ename) if enum_needs_drop_glue(ename, env) => {
            insts.push(MirInst::Call {
                dst: Some(dst),
                callee: format!("__tk_drop_enum_{}", sanitize_ident(ename)),
                args: vec![val],
            });
        }
        _ => {
            let kv = nv();
            insts.push(MirInst::ConstInt(kv, kind));
            insts.push(MirInst::Call {
                dst: Some(dst),
                callee: "__drop_handle".to_string(),
                args: vec![kv, val],
            });
        }
    }
}

fn synthesize_drop_glue_functions(
    env: &TypeEnv,
) -> (Vec<MirFunction>, BTreeSet<String>, BTreeSet<String>) {
    let mut out = Vec::new();
    let mut struct_set = BTreeSet::new();
    let mut enum_set = BTreeSet::new();

    for (sname, sinfo) in &env.structs {
        if !struct_needs_drop_glue(sname, env) {
            continue;
        }
        struct_set.insert(sname.clone());
        let mut next_vreg = 0u32;
        let mut nv = || {
            let r = VReg(next_vreg);
            next_vreg += 1;
            r
        };
        let h_lid = LocalId(0);
        let h_v = nv();
        let z_v = nv();
        let is_zero = nv();
        let bb0 = BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst::LoadLocal(h_v, h_lid),
                MirInst::ConstInt(z_v, 0),
                MirInst::BinOp(is_zero, MirBinOp::Eq, h_v, z_v),
            ],
            term: Terminator::Branch {
                cond: is_zero,
                then_bb: BlockId(2),
                else_bb: BlockId(1),
            },
        };
        let mut body_insts = Vec::new();
        for (fidx, (_, fty, _)) in sinfo.fields.iter().enumerate() {
            if owned_drop_kind_for_ty(fty, env).is_some() {
                let idx_v = VReg(next_vreg);
                next_vreg += 1;
                body_insts.push(MirInst::ConstInt(idx_v, fidx as i64));
                let fv = VReg(next_vreg);
                next_vreg += 1;
                body_insts.push(MirInst::Call {
                    dst: Some(fv),
                    callee: "__obj_get".to_string(),
                    args: vec![h_v, idx_v],
                });
                emit_drop_call_for_ty(&mut body_insts, &mut next_vreg, fv, fty, env);
            }
        }
        let kv = VReg(next_vreg);
        next_vreg += 1;
        body_insts.push(MirInst::ConstInt(kv, 4));
        let res = VReg(next_vreg);
        next_vreg += 1;
        body_insts.push(MirInst::Call {
            dst: Some(res),
            callee: "__drop_handle".to_string(),
            args: vec![kv, h_v],
        });
        let bb1 = BasicBlock {
            id: BlockId(1),
            insts: body_insts,
            term: Terminator::Return(Some(res)),
        };
        let ret0 = VReg(next_vreg);
        let bb2 = BasicBlock {
            id: BlockId(2),
            insts: vec![MirInst::ConstInt(ret0, 0)],
            term: Terminator::Return(Some(ret0)),
        };
        out.push(MirFunction {
            name: format!("__tk_drop_struct_{}", sanitize_ident(sname)),
            params: vec![MirParam {
                local: h_lid,
                name: "h".to_string(),
                ty: MirType::I64,
                mode: ParamMode::Borrow,
                noalias: false,
            }],
            ret_ty: MirType::I64,
            locals: vec![MirLocal {
                id: h_lid,
                name: "h".to_string(),
                ty: MirType::I64,
                mutable: false,
                is_inout_ptr: false,
            }],
            blocks: vec![bb0, bb1, bb2],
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
            codegen_hints: CodegenHints::default(),
            abi_param_tys: Vec::new(),
            abi_ret_ty: None,
        });
    }

    for (ename, variants) in &env.enums {
        if !enum_needs_drop_glue(ename, env) {
            continue;
        }
        enum_set.insert(ename.clone());
        let mut next_vreg = 0u32;
        let h_lid = LocalId(0);
        let h_v = VReg(next_vreg);
        next_vreg += 1;
        let tag_v = VReg(next_vreg);
        next_vreg += 1;

        let free_bb_id = BlockId(1);
        let null_bb_id = BlockId(2);
        let dispatch_bb_id = BlockId(3);
        let mut blocks = Vec::new();
        let mut targets = Vec::new();
        let mut variant_blocks = Vec::new();
        let mut next_bb = 4u32;

        for (tag_idx, vname) in variants.iter().enumerate() {
            let Some(ptys) = env.enum_variant_types.get(&(ename.clone(), vname.clone())) else {
                continue;
            };
            if !ptys
                .iter()
                .any(|t| owned_drop_kind_for_ty(t, env).is_some())
            {
                continue;
            }
            let bb_id = BlockId(next_bb);
            next_bb += 1;
            targets.push((tag_idx as i64, bb_id));
            let mut v_insts = Vec::new();
            for (fidx, fty) in ptys.iter().enumerate() {
                if owned_drop_kind_for_ty(fty, env).is_some() {
                    let idx_v = VReg(next_vreg);
                    next_vreg += 1;
                    v_insts.push(MirInst::ConstInt(idx_v, fidx as i64));
                    let fv = VReg(next_vreg);
                    next_vreg += 1;
                    v_insts.push(MirInst::Call {
                        dst: Some(fv),
                        callee: "__enum_field".to_string(),
                        args: vec![h_v, idx_v],
                    });
                    emit_drop_call_for_ty(&mut v_insts, &mut next_vreg, fv, fty, env);
                }
            }
            variant_blocks.push(BasicBlock {
                id: bb_id,
                insts: v_insts,
                term: Terminator::Jump(free_bb_id),
            });
        }

        let zero_v = VReg(next_vreg);
        next_vreg += 1;
        let is_zero = VReg(next_vreg);
        next_vreg += 1;
        blocks.push(BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst::LoadLocal(h_v, h_lid),
                MirInst::ConstInt(zero_v, 0),
                MirInst::BinOp(is_zero, MirBinOp::Eq, h_v, zero_v),
            ],
            term: Terminator::Branch {
                cond: is_zero,
                then_bb: null_bb_id,
                else_bb: dispatch_bb_id,
            },
        });
        let kv = VReg(next_vreg);
        next_vreg += 1;
        let res = VReg(next_vreg);
        blocks.push(BasicBlock {
            id: free_bb_id,
            insts: vec![
                MirInst::ConstInt(kv, 5),
                MirInst::Call {
                    dst: Some(res),
                    callee: "__drop_handle".to_string(),
                    args: vec![kv, h_v],
                },
            ],
            term: Terminator::Return(Some(res)),
        });
        blocks.push(BasicBlock {
            id: null_bb_id,
            insts: Vec::new(),
            term: Terminator::Return(Some(zero_v)),
        });
        blocks.push(BasicBlock {
            id: dispatch_bb_id,
            insts: vec![MirInst::Call {
                dst: Some(tag_v),
                callee: "__enum_tag".to_string(),
                args: vec![h_v],
            }],
            term: Terminator::SwitchInt {
                scrutinee: tag_v,
                targets,
                otherwise: free_bb_id,
            },
        });
        blocks.extend(variant_blocks);

        out.push(MirFunction {
            name: format!("__tk_drop_enum_{}", sanitize_ident(ename)),
            params: vec![MirParam {
                local: h_lid,
                name: "h".to_string(),
                ty: MirType::I64,
                mode: ParamMode::Borrow,
                noalias: false,
            }],
            ret_ty: MirType::I64,
            locals: vec![MirLocal {
                id: h_lid,
                name: "h".to_string(),
                ty: MirType::I64,
                mutable: false,
                is_inout_ptr: false,
            }],
            blocks,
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
            codegen_hints: CodegenHints::default(),
            abi_param_tys: Vec::new(),
            abi_ret_ty: None,
        });
    }

    (out, struct_set, enum_set)
}

type CmdAttrMeta = (Option<String>, Option<String>, Option<String>);

#[allow(clippy::too_many_arguments)]
fn lower_fn(
    f: &FnDecl,
    env_lookup_name: &str,
    env: &TypeEnv,
    report: &TypeCheckReport,
    mod_name: &str,
    struct_decls: &BTreeMap<String, Vec<tektite_syntax::ast::FieldDecl>>,
    struct_cmds: &BTreeMap<String, CmdAttrMeta>,
    instrument: bool,
    type_subst: &BTreeMap<String, Ty>,
    mono_queue: &mut Vec<(String, String, BTreeMap<String, Ty>)>,
    mono_seen: &mut BTreeSet<String>,
    lifted_closures: &mut Vec<MirFunction>,
    closure_counter: &mut usize,
) -> MirFunction {
    let analysis = report.fn_summaries.get(env_lookup_name);
    let fn_info = env.functions.get(env_lookup_name);
    let abi_ret_ty = fn_info.map(|fi| fi.ret_ty.substitute(type_subst));
    let ret_ty = abi_ret_ty.as_ref().map_or(MirType::Void, MirType::from_ty);

    let mut builder = MirBuilder {
        env,
        mod_name,
        struct_decls,
        struct_cmds,
        type_subst,
        mono_queue,
        mono_seen,
        lifted_closures,
        closure_counter,
        locals: Vec::new(),
        name_to_local: BTreeMap::new(),
        vec_elem_tys: BTreeMap::new(),
        map_key_tys: BTreeMap::new(),
        map_val_tys: BTreeMap::new(),
        local_full_tys: BTreeMap::new(),
        vreg_types: BTreeMap::new(),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            insts: Vec::new(),
            term: Terminator::Return(None),
        }],
        cur_bb: BlockId(0),
        next_vreg: 0,
        elided_bounds_spans: analysis
            .map(|a| a.elided_bounds_spans.clone())
            .unwrap_or_default(),
        cow_decisions: Vec::new(),
        has_loop: false,
        loop_stack: Vec::new(),
        defer_stack: Vec::new(),
        closures: BTreeMap::new(),
        instrument,
        is_export: analysis.and_then(|a| a.export).is_some(),
        drop_scopes: Vec::new(),
        escaped_locals: BTreeSet::new(),
        effect_handlers: Vec::new(),
        active_effect_tags: Vec::new(),
    };

    let mut params = Vec::new();
    let mut abi_param_tys = Vec::with_capacity(f.sig.params.len());
    for (idx, p) in f.sig.params.iter().enumerate() {
        let resolved_pty = fn_info
            .and_then(|fi| fi.params.get(idx))
            .map(|(_, _, t)| t.substitute(type_subst));
        abi_param_tys.push(resolved_pty.clone().unwrap_or(Ty::I64));
        let ty = resolved_pty.as_ref().map_or(MirType::I64, MirType::from_ty);
        let is_inout = p.mode == ParamMode::Inout;
        let lid = builder.alloc_local(&p.name, ty.clone(), is_inout, is_inout);
        if let Some(ft) = &resolved_pty {
            builder.local_full_tys.insert(lid, ft.clone());
        }
        if let Some(Ty::Vec(elem)) = &resolved_pty {
            builder.vec_elem_tys.insert(lid, MirType::from_ty(elem));
        } else if let Some(Ty::Map(key, val)) = &resolved_pty {
            builder.map_key_tys.insert(lid, MirType::from_ty(key));
            builder.map_val_tys.insert(lid, MirType::from_ty(val));
        }
        let noalias =
            matches!(p.mode, ParamMode::Inout | ParamMode::Sink) || matches!(ty, MirType::Slice(_));
        if is_inout {
            builder.cow_decisions.push(CowDecision {
                variable: p.name.clone(),
                strategy: CowStrategy::InPlaceProven,
                reason: "MVS `inout` parameter has statically proven exclusive access".to_string(),
            });
        }
        params.push(MirParam {
            local: lid,
            name: p.name.clone(),
            ty,
            mode: p.mode,
            noalias,
        });
    }

    // Lower `where` clauses into `Assume` instructions
    let mut assumptions = Vec::new();
    for clause in &f.sig.where_clauses {
        assumptions.push(format!("{:?}", clause.kind));
        let (v, _) = builder.lower_expr(clause);
        builder.push_inst(MirInst::Assume(v));
    }

    if instrument {
        let fn_name_v = builder.new_vreg(MirType::I64);
        builder.push_inst(MirInst::ConstStr(fn_name_v, f.sig.name.clone()));
        let line_v = builder.new_vreg(MirType::I64);
        builder.push_inst(MirInst::ConstInt(line_v, i64::from(f.sig.span.start)));
        let dst = builder.new_vreg(MirType::I64);
        builder.push_inst(MirInst::Call {
            dst: Some(dst),
            callee: "__frame_push".to_string(),
            args: vec![fn_name_v, line_v],
        });
    }

    let dataframe_plans = extract_dataframe_plans(&f.body);

    // If this function is a fused Parquet VWAP pipeline (like `compute_vwap`),
    // lower it directly to the fused morsel runtime hook!
    if f.sig.name == "compute_vwap"
        && dataframe_plans.len() == 1
        && f.sig.params.len() == 3
        && let (Some(in_l), Some(out_l), Some(min_l)) = (
            builder.name_to_local.get(&f.sig.params[0].name).copied(),
            builder.name_to_local.get(&f.sig.params[1].name).copied(),
            builder.name_to_local.get(&f.sig.params[2].name).copied(),
        )
    {
        let min_v = builder.new_vreg(MirType::F64);
        builder.push_inst(MirInst::LoadLocal(min_v, min_l));
        let dst = builder.new_vreg(MirType::I64);
        builder.push_inst(MirInst::ParquetVwap {
            dst,
            in_path: in_l,
            out_path: out_l,
            min_px: min_v,
        });
        builder.set_term(Terminator::Return(None));
    } else {
        builder.lower_block(&f.body);
        if instrument {
            let dst = builder.new_vreg(MirType::I64);
            builder.push_inst(MirInst::Call {
                dst: Some(dst),
                callee: "__frame_pop".to_string(),
                args: Vec::new(),
            });
        }
        builder.emit_defers();
    }

    let pure = analysis.map_or(f.sig.needs.is_empty(), |a| a.pure);
    let bounds_checks_elided = analysis.map_or(0, |a| a.bounds_checks_elided);
    let bounds_checks_total = analysis.map_or(0, |a| a.bounds_checks_total);
    let simd_vectorizable = pure
        && builder.has_loop
        && (bounds_checks_total == 0 || bounds_checks_elided == bounds_checks_total);

    MirFunction {
        name: f.sig.name.clone(),
        params,
        ret_ty,
        locals: builder.locals,
        blocks: builder.blocks,
        export: analysis.and_then(|a| a.export),
        pure,
        bounds_checks_elided,
        bounds_checks_total,
        simd_vectorizable,
        cow_decisions: builder.cow_decisions,
        dataframe_plans,
        assumptions,
        source_file: String::new(),
        source_line: 0,
        codegen_hints: CodegenHints::default(),
        abi_param_tys,
        abi_ret_ty,
    }
}

struct MirBuilder<'a> {
    env: &'a TypeEnv,
    mod_name: &'a str,
    struct_decls: &'a BTreeMap<String, Vec<tektite_syntax::ast::FieldDecl>>,
    struct_cmds: &'a BTreeMap<String, CmdAttrMeta>,
    type_subst: &'a BTreeMap<String, Ty>,
    mono_queue: &'a mut Vec<(String, String, BTreeMap<String, Ty>)>,
    mono_seen: &'a mut BTreeSet<String>,
    lifted_closures: &'a mut Vec<MirFunction>,
    closure_counter: &'a mut usize,
    locals: Vec<MirLocal>,
    name_to_local: BTreeMap<String, LocalId>,
    vec_elem_tys: BTreeMap<LocalId, MirType>,
    map_key_tys: BTreeMap<LocalId, MirType>,
    map_val_tys: BTreeMap<LocalId, MirType>,
    local_full_tys: BTreeMap<LocalId, Ty>,
    vreg_types: BTreeMap<VReg, MirType>,
    blocks: Vec<BasicBlock>,
    cur_bb: BlockId,
    next_vreg: u32,
    elided_bounds_spans: BTreeSet<Span>,
    cow_decisions: Vec<CowDecision>,
    has_loop: bool,
    /// `(continue_bb, break_bb, drop_scope_depth, defer_depth, optional_str_arena_mark_local)`
    loop_stack: Vec<(BlockId, BlockId, usize, usize, Option<LocalId>)>,
    defer_stack: Vec<DeferBody>,
    closures: BTreeMap<String, (Vec<String>, tektite_syntax::ast::ClosureBody)>,
    instrument: bool,
    is_export: bool,
    /// Lexically scoped owned handles (`(LocalId, drop_kind)`) for deterministic RAII cleanup.
    drop_scopes: Vec<Vec<(LocalId, i64)>>,
    /// Locals whose ownership escaped (returned, aliased, or stored inside another container).
    escaped_locals: BTreeSet<LocalId>,
    /// Active compile-time `with Effect = Handler` mappings for zero-overhead static dispatch.
    effect_handlers: Vec<(String, String)>,
    /// Active runtime scoped effect tags (`1 = MemFs`, `2 = Loopback`, `3 = Deterministic`) to pop on exit/return.
    active_effect_tags: Vec<i64>,
}

impl<'a> MirBuilder<'a> {
    fn new_vreg(&mut self, ty: MirType) -> VReg {
        let v = VReg(self.next_vreg);
        self.next_vreg += 1;
        self.vreg_types.insert(v, ty);
        v
    }

    fn alloc_local(
        &mut self,
        name: &str,
        ty: MirType,
        mutable: bool,
        is_inout_ptr: bool,
    ) -> LocalId {
        let id = LocalId(self.locals.len() as u32);
        self.locals.push(MirLocal {
            id,
            name: name.to_string(),
            ty,
            mutable,
            is_inout_ptr,
        });
        self.name_to_local.insert(name.to_string(), id);
        id
    }

    fn new_block(&mut self) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock {
            id,
            insts: Vec::new(),
            term: Terminator::Return(None),
        });
        id
    }

    fn push_inst(&mut self, inst: MirInst) {
        self.blocks[self.cur_bb.0 as usize].insts.push(inst);
    }

    fn set_term(&mut self, term: Terminator) {
        self.blocks[self.cur_bb.0 as usize].term = term;
    }

    fn classify_owned_expr(&self, expr: &Expr, local_ty: &MirType) -> Option<i64> {
        if self.is_export {
            return None;
        }
        match &expr.kind {
            ExprKind::Array(_) => Some(1),
            ExprKind::StructLit { .. } => Some(4),
            ExprKind::Call { callee, .. } => {
                if let ExprKind::Ident(fname) = &callee.kind {
                    match fname.as_str() {
                        "vec_new" | "vec_with_capacity" => return Some(1),
                        "map_new" | "map_with_capacity" => return Some(2),
                        "smap_new" => return Some(6),
                        "svec_new" | "io_read_lines" | "sha256_files" | "fs_readdir"
                        | "fs_walk" | "env_list" => {
                            return Some(7);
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
                        | "zip_finish"
                        | "zip_read_bytes" => return Some(3),
                        "bytebuf_new" | "bytebuf_from_str" | "bytebuf_read_file" => return Some(8),
                        "intarr_new" => return Some(9),
                        _ => {}
                    }
                }
                match local_ty {
                    MirType::Struct(_) => Some(4),
                    MirType::ByteBuf => Some(8),
                    MirType::IntArr => Some(9),
                    _ => None,
                }
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => {
                if let ExprKind::Ident(ns) = &receiver.kind {
                    if ns == "ByteBuf"
                        && matches!(method.as_str(), "new" | "from_str" | "read_file")
                    {
                        return Some(8);
                    }
                    if ns == "IntArr" && method == "new" {
                        return Some(9);
                    }
                    if ns == "Vec" && matches!(method.as_str(), "new" | "with_capacity") {
                        return Some(1);
                    }
                    if ns == "Map" && matches!(method.as_str(), "new" | "with_capacity") {
                        return Some(2);
                    }
                }
                if let ExprKind::Ident(ename) = &receiver.kind
                    && self.env.enum_has_payload.contains(ename)
                {
                    return Some(5);
                }
                if let ExprKind::Ident(sname) = &receiver.kind
                    && self.env.structs.contains_key(sname)
                    && matches!(method.as_str(), "parse" | "parse_argv")
                {
                    return Some(4);
                }
                match method.as_str() {
                    "map" | "filter" => Some(1),
                    "slice" if matches!(local_ty, MirType::Bytes) => Some(3),
                    "unwrap" | "unwrap_or" | "unwrap_err" => {
                        self.owned_kind_for_mir_ty(expr, local_ty)
                    }
                    _ => None,
                }
            }
            ExprKind::Try(_)
            | ExprKind::If { .. }
            | ExprKind::Match { .. }
            | ExprKind::Block(_) => self.owned_kind_for_mir_ty(expr, local_ty),
            _ => None,
        }
    }

    fn expr_is_pure_scalar(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Null => true,
            ExprKind::Ident(name) => {
                if let Some(&lid) = self.name_to_local.get(name) {
                    matches!(
                        self.locals[lid.0 as usize].ty,
                        MirType::I64
                            | MirType::U64
                            | MirType::F64
                            | MirType::F32
                            | MirType::Bool
                            | MirType::I32
                            | MirType::U32
                            | MirType::U16
                            | MirType::U8
                    )
                } else {
                    self.env.const_scalars.contains_key(name)
                }
            }
            ExprKind::Unary { op, expr } => {
                matches!(op, UnaryOp::Not | UnaryOp::Neg) && self.expr_is_pure_scalar(expr)
            }
            ExprKind::Binary { op, lhs, rhs } => {
                !matches!(op, BinaryOp::Div | BinaryOp::Rem | BinaryOp::Coalesce)
                    && self.expr_is_pure_scalar(lhs)
                    && self.expr_is_pure_scalar(rhs)
            }
            _ => false,
        }
    }

    fn bitcast_to_i64_slot(&mut self, v: VReg, ty: &MirType) -> VReg {
        if *ty == MirType::F64 {
            let bits = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::F64ToBits(bits, v));
            bits
        } else {
            v
        }
    }

    fn persist_for_container_slot(&mut self, v: VReg, ty: &MirType) -> VReg {
        if *ty == MirType::Str {
            let dst = self.new_vreg(MirType::Str);
            self.push_inst(MirInst::Call {
                dst: Some(dst),
                callee: "str_persist".to_string(),
                args: vec![v],
            });
            dst
        } else {
            self.bitcast_to_i64_slot(v, ty)
        }
    }

    fn bitcast_from_i64_slot(&mut self, raw: VReg, ty: &MirType) -> VReg {
        if *ty == MirType::F64 {
            let f = self.new_vreg(MirType::F64);
            self.push_inst(MirInst::I64ToF64Bits(f, raw));
            f
        } else {
            raw
        }
    }

    fn receiver_vec_elem_ty(&self, receiver: &Expr) -> MirType {
        if let ExprKind::Ident(name) = &receiver.kind
            && let Some(&lid) = self.name_to_local.get(name)
            && let Some(t) = self.vec_elem_tys.get(&lid)
        {
            return t.clone();
        }
        if let Some(Ty::Vec(inner)) = self.infer_expr_full_ty(receiver) {
            let mt = MirType::from_ty(&inner);
            if mt != MirType::Void {
                return mt;
            }
        }
        MirType::I64
    }

    fn receiver_map_kv_tys(&self, receiver: &Expr) -> (MirType, MirType) {
        if let ExprKind::Ident(name) = &receiver.kind
            && let Some(&lid) = self.name_to_local.get(name)
        {
            let kt = self.map_key_tys.get(&lid).cloned();
            let vt = self.map_val_tys.get(&lid).cloned();
            if kt.is_some() || vt.is_some() {
                return (kt.unwrap_or(MirType::I64), vt.unwrap_or(MirType::I64));
            }
        }
        if let Some(Ty::Map(k, v)) = self.infer_expr_full_ty(receiver) {
            return (MirType::from_ty(&k), MirType::from_ty(&v));
        }
        (MirType::I64, MirType::I64)
    }

    fn try_lower_str_key_map_ctor(
        &mut self,
        resolved_decl: Option<&Ty>,
        value: &Expr,
    ) -> Option<(VReg, MirType, Option<i64>)> {
        let Some(Ty::Map(k, _)) = resolved_decl else {
            return None;
        };
        if MirType::from_ty(k) != MirType::Str {
            return None;
        }
        if let ExprKind::MethodCall {
            receiver,
            method,
            args,
            ..
        } = &value.kind
            && let ExprKind::Ident(ns) = &receiver.kind
            && ns == "Map"
            && !self.name_to_local.contains_key(ns)
        {
            let callee = match method.as_str() {
                "new" => "skeymap_new",
                "with_capacity" => "skeymap_with_capacity",
                _ => return None,
            };
            let lowered_args: Vec<VReg> =
                args.iter().map(|a| self.lower_expr(&a.value).0).collect();
            let dst = self.new_vreg(MirType::Map);
            self.push_inst(MirInst::Call {
                dst: Some(dst),
                callee: callee.to_string(),
                args: lowered_args,
            });
            return Some((dst, MirType::Map, Some(10)));
        }
        None
    }

    fn owned_kind_for_mir_ty(&self, expr: &Expr, local_ty: &MirType) -> Option<i64> {
        match local_ty {
            MirType::Vec => Some(1),
            MirType::Map => {
                if let Some(Ty::Map(k, _)) = self.infer_expr_full_ty(expr)
                    && matches!(k.as_ref(), Ty::Str)
                {
                    Some(10)
                } else {
                    Some(2)
                }
            }
            MirType::Bytes => Some(3),
            MirType::Struct(_) => Some(4),
            MirType::Enum(ename) if self.env.enum_has_payload.contains(ename) => Some(5),
            MirType::StrMap => Some(6),
            MirType::StrVec => Some(7),
            MirType::ByteBuf => Some(8),
            MirType::IntArr => Some(9),
            _ => None,
        }
    }

    fn infer_expr_full_ty(&self, expr: &Expr) -> Option<Ty> {
        match &expr.kind {
            ExprKind::Int(_) => Some(Ty::I64),
            ExprKind::Float(_) => Some(Ty::F64),
            ExprKind::Bool(_) => Some(Ty::Bool),
            ExprKind::Str(_) | ExprKind::FStr(_) => Some(Ty::Str),
            ExprKind::Ident(name) => self
                .name_to_local
                .get(name)
                .and_then(|lid| self.local_full_tys.get(lid).cloned()),
            ExprKind::Binary {
                op: BinaryOp::Coalesce,
                lhs,
                rhs,
            } => match self.infer_expr_full_ty(lhs) {
                Some(Ty::Option(inner) | Ty::Result(inner, _)) if *inner != Ty::Unknown => {
                    Some(*inner)
                }
                Some(other) if !matches!(other, Ty::Unknown | Ty::Option(_) | Ty::Result(_, _)) => {
                    Some(other)
                }
                _ => self.infer_expr_full_ty(rhs),
            },
            ExprKind::Match { scrutinee, arms } => {
                let scr_ty = self.infer_expr_full_ty(scrutinee);
                for arm in arms {
                    if let MatchArmBody::Expr(e) = &arm.body {
                        if let ExprKind::Ident(id) = &e.kind
                            && let Pattern::Variant { path, args, .. } = &arm.pattern
                        {
                            for (i, a) in args.iter().enumerate() {
                                if let Pattern::Ident(aname, _) = a
                                    && aname == id
                                    && let Some(pty) = self.resolve_variant_payload_full_ty(
                                        path,
                                        i,
                                        scr_ty.as_ref(),
                                    )
                                {
                                    return Some(pty);
                                }
                            }
                        }
                        if let Some(t) = self.infer_expr_full_ty(e)
                            && t != Ty::Unknown
                        {
                            return Some(t);
                        }
                    }
                }
                None
            }
            ExprKind::Call { callee, args, .. } => {
                if let ExprKind::Ident(fname) = &callee.kind {
                    match fname.as_str() {
                        "Some" => {
                            let inner = args
                                .first()
                                .and_then(|a| self.infer_expr_full_ty(&a.value))
                                .unwrap_or(Ty::Unknown);
                            Some(Ty::Option(Box::new(inner)))
                        }
                        "Ok" => {
                            let inner = args
                                .first()
                                .and_then(|a| self.infer_expr_full_ty(&a.value))
                                .unwrap_or(Ty::Unknown);
                            Some(Ty::Result(Box::new(inner), Box::new(Ty::Unknown)))
                        }
                        "Err" => {
                            let err = args
                                .first()
                                .and_then(|a| self.infer_expr_full_ty(&a.value))
                                .unwrap_or(Ty::Unknown);
                            Some(Ty::Result(Box::new(Ty::Unknown), Box::new(err)))
                        }
                        _ => self
                            .env
                            .functions
                            .get(fname)
                            .map(|fi| fi.ret_ty.substitute(self.type_subst)),
                    }
                } else {
                    None
                }
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => {
                if let ExprKind::Ident(ns) = &receiver.kind
                    && !self.name_to_local.contains_key(ns)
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
                    && let Some(fi) = self
                        .env
                        .functions
                        .get(&format!("{ns}__{method}"))
                        .or_else(|| self.env.functions.get(method))
                {
                    return Some(fi.ret_ty.substitute(self.type_subst));
                }
                match method.as_str() {
                    "unwrap" | "unwrap_or" => match self.infer_expr_full_ty(receiver)? {
                        Ty::Option(inner) | Ty::Result(inner, _) => Some(*inner),
                        _ => None,
                    },
                    "unwrap_err" => match self.infer_expr_full_ty(receiver)? {
                        Ty::Result(_, err) => Some(*err),
                        _ => None,
                    },
                    _ => None,
                }
            }
            ExprKind::Try(inner) => match self.infer_expr_full_ty(inner)? {
                Ty::Result(ok, _) | Ty::Option(ok) => Some(*ok),
                _ => None,
            },
            _ => None,
        }
    }

    fn mark_escaped_expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Ident(name) => {
                if let Some(&lid) = self.name_to_local.get(name) {
                    self.escaped_locals.insert(lid);
                }
            }
            ExprKind::StructLit { fields, .. } | ExprKind::Record(fields) => {
                for (_, v) in fields {
                    self.mark_escaped_expr(v);
                }
            }
            ExprKind::Array(xs) | ExprKind::Tuple(xs) => {
                for x in xs {
                    self.mark_escaped_expr(x);
                }
            }
            ExprKind::Field { base, field } => {
                // If an owned/RAII field (e.g. `StrVec`, `StrMap`, `Vec`, `Map`, nested RAII struct)
                // is copied out into another struct literal, collection, or return value, mark the
                // owning base struct escaped so scope exit does not free the shared handle (GAP-005).
                let sname_opt = match self.infer_expr_full_ty(base) {
                    Some(Ty::Struct(s)) => Some(s),
                    _ => match &base.kind {
                        ExprKind::Ident(name) => self.name_to_local.get(name).and_then(|lid| {
                            match &self.locals[lid.0 as usize].ty {
                                MirType::Struct(s) => Some(s.clone()),
                                _ => None,
                            }
                        }),
                        _ => None,
                    },
                };
                let field_escapes_owner = sname_opt.is_some_and(|sname| {
                    self.env
                        .structs
                        .get(&sname)
                        .and_then(|s| s.fields.iter().find(|(n, _, _)| n == field))
                        .is_some_and(|(_, fty, _)| {
                            matches!(
                                fty,
                                Ty::Vec(_)
                                    | Ty::Map(_, _)
                                    | Ty::Unknown
                                    | Ty::Struct(_)
                                    | Ty::Enum(_)
                            )
                        })
                });
                if field_escapes_owner {
                    self.mark_escaped_expr(base);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                if let ExprKind::Ident(fname) = &callee.kind
                    && matches!(
                        fname.as_str(),
                        "Some" | "Ok" | "Err" | "i64" | "u64" | "i32" | "u32" | "usize" | "isize"
                    )
                {
                    for a in args {
                        self.mark_escaped_expr(&a.value);
                    }
                }
            }
            ExprKind::MethodCall { receiver, args, .. } => {
                if let ExprKind::Ident(ename) = &receiver.kind
                    && self.env.enum_has_payload.contains(ename)
                {
                    for a in args {
                        self.mark_escaped_expr(&a.value);
                    }
                }
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Try(inner)
            | ExprKind::Unwrap(inner) => self.mark_escaped_expr(inner),
            ExprKind::If {
                then_block,
                else_block,
                ..
            } => {
                self.mark_escaped_block(then_block);
                self.mark_escaped_block(else_block);
            }
            ExprKind::Match { arms, .. } => {
                for a in arms {
                    match &a.body {
                        MatchArmBody::Expr(e) => self.mark_escaped_expr(e),
                        MatchArmBody::Block(b) => self.mark_escaped_block(b),
                    }
                }
            }
            ExprKind::Block(b) => self.mark_escaped_block(b),
            _ => {}
        }
    }

    fn owned_kind_of_local(&self, lid: LocalId) -> Option<i64> {
        if self.escaped_locals.contains(&lid) {
            return None;
        }
        for scope in self.drop_scopes.iter().rev() {
            for &(id, kind) in scope.iter().rev() {
                if id == lid {
                    return Some(kind);
                }
            }
        }
        None
    }

    fn transfer_owned_from_expr(&mut self, expr: &Expr) -> Option<i64> {
        if let ExprKind::Ident(name) = &expr.kind
            && let Some(&src_lid) = self.name_to_local.get(name)
            && let Some(kind) = self.owned_kind_of_local(src_lid)
        {
            self.escaped_locals.insert(src_lid);
            return Some(kind);
        }
        None
    }

    fn emit_loop_unwind(&mut self, drop_depth: usize, defer_depth: usize) {
        if self.defer_stack.len() > defer_depth {
            let defers: Vec<DeferBody> = self.defer_stack[defer_depth..]
                .iter()
                .rev()
                .cloned()
                .collect();
            for d in defers {
                match d {
                    DeferBody::Expr(e) => {
                        let _ = self.lower_expr(&e);
                    }
                    DeferBody::Block(b) => {
                        self.lower_block(&b);
                    }
                }
            }
        }
        if self.drop_scopes.len() > drop_depth {
            let scopes: Vec<Vec<(LocalId, i64)>> = self.drop_scopes[drop_depth..]
                .iter()
                .rev()
                .cloned()
                .collect();
            for scope in &scopes {
                self.emit_drop_list(scope);
            }
        }
    }

    fn emit_drop_for_local(&mut self, lid: LocalId, kind: i64) {
        let lv = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::LoadLocal(lv, lid));
        let dst = self.new_vreg(MirType::I64);
        match &self.locals[lid.0 as usize].ty {
            MirType::Struct(sname) if struct_needs_drop_glue(sname, self.env) => {
                let callee = format!("__tk_drop_struct_{}", sanitize_ident(sname));
                self.push_inst(MirInst::Call {
                    dst: Some(dst),
                    callee,
                    args: vec![lv],
                });
            }
            MirType::Enum(ename) if enum_needs_drop_glue(ename, self.env) => {
                let callee = format!("__tk_drop_enum_{}", sanitize_ident(ename));
                self.push_inst(MirInst::Call {
                    dst: Some(dst),
                    callee,
                    args: vec![lv],
                });
            }
            _ => {
                let kv = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(kv, kind));
                self.push_inst(MirInst::Call {
                    dst: Some(dst),
                    callee: "__drop_handle".to_string(),
                    args: vec![kv, lv],
                });
            }
        }
    }

    fn emit_drop_list_except(&mut self, items: &[(LocalId, i64)], skip: Option<LocalId>) {
        for &(lid, kind) in items.iter().rev() {
            if self.escaped_locals.contains(&lid) || skip == Some(lid) {
                continue;
            }
            self.emit_drop_for_local(lid, kind);
        }
    }

    fn emit_drop_list(&mut self, items: &[(LocalId, i64)]) {
        self.emit_drop_list_except(items, None);
    }

    fn emit_all_raii_drops(&mut self) {
        self.emit_all_raii_drops_except(None);
    }

    fn emit_all_raii_drops_except(&mut self, skip: Option<LocalId>) {
        let scopes: Vec<Vec<(LocalId, i64)>> = self.drop_scopes.iter().rev().cloned().collect();
        for scope in &scopes {
            self.emit_drop_list_except(scope, skip);
        }
    }

    fn emit_defers(&mut self) {
        let defers: Vec<DeferBody> = self.defer_stack.iter().rev().cloned().collect();
        for d in defers {
            match d {
                DeferBody::Expr(e) => {
                    let _ = self.lower_expr(&e);
                }
                DeferBody::Block(b) => {
                    self.lower_block(&b);
                }
            }
        }
    }

    fn lower_block(&mut self, block: &Block) {
        let defer_depth = self.defer_stack.len();
        let saved_names = self.name_to_local.clone();
        self.drop_scopes.push(Vec::new());
        for stmt in &block.stmts {
            self.lower_stmt(stmt);
        }
        // Emit block-scoped defers at normal block fallthrough
        while self.defer_stack.len() > defer_depth {
            if let Some(d) = self.defer_stack.pop() {
                match d {
                    DeferBody::Expr(e) => {
                        let _ = self.lower_expr(&e);
                    }
                    DeferBody::Block(b) => {
                        self.lower_block(&b);
                    }
                }
            }
        }
        if let Some(owned) = self.drop_scopes.pop() {
            self.emit_drop_list(&owned);
        }
        self.name_to_local = saved_names;
    }

    fn mark_escaped_block(&mut self, b: &Block) {
        if let Some(last) = b.stmts.last() {
            self.mark_escaped_stmt(last);
        }
    }

    fn mark_escaped_stmt(&mut self, s: &Stmt) {
        match &s.kind {
            StmtKind::Expr(e) => self.mark_escaped_expr(e),
            StmtKind::If {
                then_block,
                else_branch,
                ..
            } => {
                self.mark_escaped_block(then_block);
                if let Some(eb) = else_branch {
                    match eb.as_ref() {
                        ElseBranch::Block(b) => self.mark_escaped_block(b),
                        ElseBranch::If(inner) => self.mark_escaped_stmt(inner),
                    }
                }
            }
            StmtKind::Match { arms, .. } => {
                for a in arms {
                    match &a.body {
                        MatchArmBody::Expr(e) => self.mark_escaped_expr(e),
                        MatchArmBody::Block(b) => self.mark_escaped_block(b),
                    }
                }
            }
            _ => {}
        }
    }

    fn lower_if_value(
        &mut self,
        cond: &Expr,
        then_block: &Block,
        else_branch: &ElseBranch,
    ) -> (VReg, MirType) {
        let (cv, _) = self.lower_expr(cond);
        let then_bb = self.new_block();
        let else_bb = self.new_block();
        let merge_bb = self.new_block();
        let res_lid = self.alloc_local("__if_expr", MirType::I64, true, false);
        self.set_term(Terminator::Branch {
            cond: cv,
            then_bb,
            else_bb,
        });

        self.cur_bb = then_bb;
        let (tv, tty) = self.lower_block_value(then_block);
        if tty != MirType::Void {
            self.locals[res_lid.0 as usize].ty = tty.clone();
            self.push_inst(MirInst::StoreLocal(res_lid, tv));
        }
        if matches!(
            self.blocks[self.cur_bb.0 as usize].term,
            Terminator::Return(None)
        ) {
            self.set_term(Terminator::Jump(merge_bb));
        }

        self.cur_bb = else_bb;
        let (ev, ety) = match else_branch {
            ElseBranch::Block(eb) => self.lower_block_value(eb),
            ElseBranch::If(inner) => match &inner.kind {
                StmtKind::If {
                    cond: ic,
                    then_block: it,
                    else_branch: Some(ie),
                } => self.lower_if_value(ic, it, ie),
                _ => {
                    self.lower_stmt(inner);
                    let r = self.new_vreg(MirType::Void);
                    (r, MirType::Void)
                }
            },
        };
        if ety != MirType::Void {
            if tty == MirType::Void {
                self.locals[res_lid.0 as usize].ty = ety.clone();
            }
            self.push_inst(MirInst::StoreLocal(res_lid, ev));
        }
        if matches!(
            self.blocks[self.cur_bb.0 as usize].term,
            Terminator::Return(None)
        ) {
            self.set_term(Terminator::Jump(merge_bb));
        }

        self.cur_bb = merge_bb;
        let final_ty = self.locals[res_lid.0 as usize].ty.clone();
        let out = self.new_vreg(final_ty.clone());
        self.push_inst(MirInst::LoadLocal(out, res_lid));
        (out, final_ty)
    }

    fn lower_block_value(&mut self, block: &Block) -> (VReg, MirType) {
        let defer_depth = self.defer_stack.len();
        let saved_names = self.name_to_local.clone();
        self.drop_scopes.push(Vec::new());
        let len = block.stmts.len();
        let (val, ty) = if len == 0 {
            let r = self.new_vreg(MirType::Void);
            (r, MirType::Void)
        } else {
            for stmt in &block.stmts[..len - 1] {
                self.lower_stmt(stmt);
            }
            match &block.stmts[len - 1].kind {
                StmtKind::Expr(e) => {
                    let res = self.lower_expr(e);
                    self.mark_escaped_expr(e);
                    res
                }
                StmtKind::If {
                    cond,
                    then_block,
                    else_branch: Some(eb),
                } => {
                    let res = self.lower_if_value(cond, then_block, eb);
                    self.mark_escaped_stmt(&block.stmts[len - 1]);
                    res
                }
                StmtKind::Match { scrutinee, arms } => {
                    let res = self.lower_match(scrutinee, arms, true);
                    self.mark_escaped_stmt(&block.stmts[len - 1]);
                    res
                }
                _ => {
                    self.lower_stmt(&block.stmts[len - 1]);
                    let r = self.new_vreg(MirType::Void);
                    (r, MirType::Void)
                }
            }
        };
        while self.defer_stack.len() > defer_depth {
            if let Some(d) = self.defer_stack.pop() {
                match d {
                    DeferBody::Expr(e) => {
                        let _ = self.lower_expr(&e);
                    }
                    DeferBody::Block(b) => {
                        self.lower_block(&b);
                    }
                }
            }
        }
        if let Some(owned) = self.drop_scopes.pop() {
            self.emit_drop_list(&owned);
        }
        self.name_to_local = saved_names;
        (val, ty)
    }

    fn lower_match(
        &mut self,
        scrutinee: &Expr,
        arms: &[MatchArm],
        wants_value: bool,
    ) -> (VReg, MirType) {
        let (sv, _) = self.lower_expr(scrutinee);
        let scr_full_ty = self.infer_expr_full_ty(scrutinee);
        let merge_bb = self.new_block();
        let res_lid = if wants_value {
            Some(self.alloc_local("__match_expr", MirType::I64, true, false))
        } else {
            None
        };
        let mut res_ty = MirType::Void;

        // Check if we can emit an O(1) `Terminator::SwitchInt` jump table!
        let mut can_switch = arms.iter().all(|a| a.guard.is_none());
        let mut is_payload_enum = false;
        let mut seen_cases: BTreeSet<i64> = BTreeSet::new();
        let mut switch_cases: Vec<(i64, usize)> = Vec::new();
        let mut default_arm_idx: Option<usize> = None;

        if can_switch {
            for (idx, arm) in arms.iter().enumerate() {
                if default_arm_idx.is_some() {
                    // Arms after a wildcard/ident default are unreachable; ignore them in switch.
                    break;
                }
                match &arm.pattern {
                    Pattern::Int(v, _) => {
                        if seen_cases.insert(*v as i64) {
                            switch_cases.push((*v as i64, idx));
                        }
                    }
                    Pattern::Bool(b, _) => {
                        let val = i64::from(*b);
                        if seen_cases.insert(val) {
                            switch_cases.push((val, idx));
                        }
                    }
                    Pattern::Null(_) => {
                        if seen_cases.insert(0) {
                            switch_cases.push((0, idx));
                        }
                    }
                    Pattern::Variant { path, args, .. } => {
                        if args.is_empty()
                            && let Some(val) = self.lookup_const_scalar_path(path)
                        {
                            if seen_cases.insert(val) {
                                switch_cases.push((val, idx));
                            }
                        } else {
                            if self.is_payload_enum_path(path) {
                                is_payload_enum = true;
                            }
                            if let Some(tag) = self.lookup_enum_tag(path) {
                                if seen_cases.insert(tag) {
                                    switch_cases.push((tag, idx));
                                }
                            } else {
                                can_switch = false;
                                break;
                            }
                        }
                    }
                    Pattern::Wildcard(_) => {
                        default_arm_idx = Some(idx);
                    }
                    Pattern::Ident(name, _) => {
                        if let Some(&(_, val)) = self.env.const_scalars.get(name) {
                            if seen_cases.insert(val) {
                                switch_cases.push((val, idx));
                            }
                        } else if self.env.const_strs.contains_key(name) {
                            can_switch = false;
                            break;
                        } else {
                            default_arm_idx = Some(idx);
                        }
                    }
                    Pattern::Str(_, _) => {
                        can_switch = false;
                        break;
                    }
                }
            }
        }

        if can_switch && switch_cases.len() >= 2 {
            let switch_v = if is_payload_enum {
                let tv = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::Call {
                    dst: Some(tv),
                    callee: "__enum_tag".to_string(),
                    args: vec![sv],
                });
                tv
            } else {
                sv
            };

            let mut targets: Vec<(i64, BlockId)> = Vec::with_capacity(switch_cases.len());
            let mut arm_blocks: Vec<(BlockId, usize)> = Vec::with_capacity(switch_cases.len());
            for (case_val, arm_idx) in switch_cases {
                let bb = self.new_block();
                targets.push((case_val, bb));
                arm_blocks.push((bb, arm_idx));
            }
            let otherwise_bb = if default_arm_idx.is_some() {
                self.new_block()
            } else {
                merge_bb
            };
            self.set_term(Terminator::SwitchInt {
                scrutinee: switch_v,
                targets,
                otherwise: otherwise_bb,
            });

            for (bb, arm_idx) in arm_blocks {
                let arm = &arms[arm_idx];
                self.cur_bb = bb;
                if is_payload_enum && let Pattern::Variant { path, args, .. } = &arm.pattern {
                    for (i, arg_pat) in args.iter().enumerate() {
                        if let Pattern::Ident(aname, _) = arg_pat {
                            let pty =
                                self.lookup_enum_payload_mir_ty(path, i, scr_full_ty.as_ref());
                            let pfull =
                                self.resolve_variant_payload_full_ty(path, i, scr_full_ty.as_ref());
                            let idx_v = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(idx_v, i as i64));
                            let fv = if matches!(pty, MirType::F64 | MirType::F32) {
                                let raw = self.new_vreg(MirType::I64);
                                self.push_inst(MirInst::Call {
                                    dst: Some(raw),
                                    callee: "__enum_field".to_string(),
                                    args: vec![sv, idx_v],
                                });
                                let fval = self.new_vreg(MirType::F64);
                                self.push_inst(MirInst::I64ToF64Bits(fval, raw));
                                fval
                            } else {
                                let fv = self.new_vreg(pty.clone());
                                self.push_inst(MirInst::Call {
                                    dst: Some(fv),
                                    callee: "__enum_field".to_string(),
                                    args: vec![sv, idx_v],
                                });
                                fv
                            };
                            let lid = self.alloc_local(aname, pty, false, false);
                            if let Some(ft) = pfull {
                                self.local_full_tys.insert(lid, ft);
                            }
                            self.push_inst(MirInst::StoreLocal(lid, fv));
                        }
                    }
                }
                let (av, aty) = match &arm.body {
                    MatchArmBody::Expr(e) => {
                        let r = self.lower_expr(e);
                        self.mark_escaped_expr(e);
                        r
                    }
                    MatchArmBody::Block(b) => {
                        if wants_value {
                            self.lower_block_value(b)
                        } else {
                            self.lower_block(b);
                            (self.new_vreg(MirType::Void), MirType::Void)
                        }
                    }
                };
                if let Some(rlid) = res_lid
                    && aty != MirType::Void
                {
                    if res_ty == MirType::Void {
                        res_ty = aty.clone();
                        self.locals[rlid.0 as usize].ty = aty;
                    }
                    self.push_inst(MirInst::StoreLocal(rlid, av));
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }
            }

            if let Some(def_idx) = default_arm_idx {
                let arm = &arms[def_idx];
                self.cur_bb = otherwise_bb;
                if let Pattern::Ident(name, _) = &arm.pattern {
                    let lid = self.alloc_local(name, MirType::I64, false, false);
                    self.push_inst(MirInst::StoreLocal(lid, sv));
                }
                let (av, aty) = match &arm.body {
                    MatchArmBody::Expr(e) => {
                        let r = self.lower_expr(e);
                        self.mark_escaped_expr(e);
                        r
                    }
                    MatchArmBody::Block(b) => {
                        if wants_value {
                            self.lower_block_value(b)
                        } else {
                            self.lower_block(b);
                            (self.new_vreg(MirType::Void), MirType::Void)
                        }
                    }
                };
                if let Some(rlid) = res_lid
                    && aty != MirType::Void
                {
                    if res_ty == MirType::Void {
                        self.locals[rlid.0 as usize].ty = aty;
                    }
                    self.push_inst(MirInst::StoreLocal(rlid, av));
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }
            }

            self.cur_bb = merge_bb;
        } else {
            // General fallback for guarded or string-pattern matches
            for arm in arms {
                let body_bb = self.new_block();
                let next_bb = self.new_block();
                let pat_match = self.lower_pattern_check(sv, &arm.pattern, scr_full_ty.as_ref());
                let final_cond = match (pat_match, &arm.guard) {
                    (Some(pm), Some(g)) => {
                        let (gv, _) = self.lower_expr(g);
                        let both = self.new_vreg(MirType::Bool);
                        self.push_inst(MirInst::BinOp(both, MirBinOp::And, pm, gv));
                        Some(both)
                    }
                    (Some(pm), None) => Some(pm),
                    (None, Some(g)) => Some(self.lower_expr(g).0),
                    (None, None) => None,
                };
                if let Some(cond) = final_cond {
                    self.set_term(Terminator::Branch {
                        cond,
                        then_bb: body_bb,
                        else_bb: next_bb,
                    });
                } else {
                    self.set_term(Terminator::Jump(body_bb));
                }

                self.cur_bb = body_bb;
                let (av, aty) = match &arm.body {
                    MatchArmBody::Expr(e) => {
                        let r = self.lower_expr(e);
                        self.mark_escaped_expr(e);
                        r
                    }
                    MatchArmBody::Block(b) => {
                        if wants_value {
                            self.lower_block_value(b)
                        } else {
                            self.lower_block(b);
                            (self.new_vreg(MirType::Void), MirType::Void)
                        }
                    }
                };
                if let Some(rlid) = res_lid
                    && aty != MirType::Void
                {
                    if res_ty == MirType::Void {
                        res_ty = aty.clone();
                        self.locals[rlid.0 as usize].ty = aty;
                    }
                    self.push_inst(MirInst::StoreLocal(rlid, av));
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }
                self.cur_bb = next_bb;
            }
            self.set_term(Terminator::Jump(merge_bb));
            self.cur_bb = merge_bb;
        }

        if let Some(rlid) = res_lid {
            let final_ty = self.locals[rlid.0 as usize].ty.clone();
            let out = self.new_vreg(final_ty.clone());
            self.push_inst(MirInst::LoadLocal(out, rlid));
            (out, final_ty)
        } else {
            let r = self.new_vreg(MirType::Void);
            (r, MirType::Void)
        }
    }

    fn lower_stmt(&mut self, stmt: &Stmt) {
        if self.instrument {
            let loc_v = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::ConstInt(loc_v, i64::from(stmt.span.start)));
            let dst = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::Call {
                dst: Some(dst),
                callee: "__cov_hit".to_string(),
                args: vec![loc_v],
            });
        }
        match &stmt.kind {
            StmtKind::Let { name, ty, value } => {
                if let ExprKind::Closure { params, body } = &value.kind {
                    self.closures
                        .insert(name.clone(), (params.clone(), body.clone()));
                    return;
                }
                let resolved_decl = ty.as_ref().map(|te| {
                    self.env
                        .resolve_type_with_generics(te, &self.type_subst.keys().cloned().collect())
                        .substitute(self.type_subst)
                });
                let (v, vty, skey_drop) = if let Some((sv, sty, dk)) =
                    self.try_lower_str_key_map_ctor(resolved_decl.as_ref(), value)
                {
                    (sv, sty, dk)
                } else {
                    let (lv, lvty) = self.lower_expr(value);
                    (lv, lvty, None)
                };
                let transferred = self.transfer_owned_from_expr(value);
                self.mark_escaped_expr(value);
                let local_ty = resolved_decl.as_ref().map_or(vty, MirType::from_ty);
                let drop_kind = skey_drop
                    .or(transferred)
                    .or_else(|| self.classify_owned_expr(value, &local_ty));
                let lid = self.alloc_local(name, local_ty, false, false);
                if let Some(ft) = resolved_decl
                    .as_ref()
                    .cloned()
                    .or_else(|| self.infer_expr_full_ty(value))
                {
                    self.local_full_tys.insert(lid, ft);
                }
                if let Some(Ty::Vec(elem)) = &resolved_decl {
                    self.vec_elem_tys.insert(lid, MirType::from_ty(elem));
                } else if let Some(Ty::Map(key, val)) = &resolved_decl {
                    self.map_key_tys.insert(lid, MirType::from_ty(key));
                    self.map_val_tys.insert(lid, MirType::from_ty(val));
                } else if let ExprKind::Array(elems) = &value.kind
                    && let Some(first) = elems.first()
                    && let Some(ft) = self.infer_expr_full_ty(first)
                {
                    self.vec_elem_tys.insert(lid, MirType::from_ty(&ft));
                }
                self.push_inst(MirInst::StoreLocal(lid, v));
                if let Some(kind) = drop_kind
                    && let Some(scope) = self.drop_scopes.last_mut()
                {
                    scope.push((lid, kind));
                }
            }
            StmtKind::Var { name, ty, value } => {
                let resolved_decl = ty.as_ref().map(|te| {
                    self.env
                        .resolve_type_with_generics(te, &self.type_subst.keys().cloned().collect())
                        .substitute(self.type_subst)
                });
                let (v, vty, skey_drop) = if let Some((sv, sty, dk)) =
                    self.try_lower_str_key_map_ctor(resolved_decl.as_ref(), value)
                {
                    (sv, sty, dk)
                } else {
                    let (lv, lvty) = self.lower_expr(value);
                    (lv, lvty, None)
                };
                let transferred = self.transfer_owned_from_expr(value);
                self.mark_escaped_expr(value);
                let local_ty = resolved_decl.as_ref().map_or(vty, MirType::from_ty);
                let drop_kind = skey_drop
                    .or(transferred)
                    .or_else(|| self.classify_owned_expr(value, &local_ty));
                let lid = self.alloc_local(name, local_ty.clone(), true, false);
                if let Some(ft) = resolved_decl
                    .as_ref()
                    .cloned()
                    .or_else(|| self.infer_expr_full_ty(value))
                {
                    self.local_full_tys.insert(lid, ft);
                }
                if let Some(Ty::Vec(elem)) = &resolved_decl {
                    self.vec_elem_tys.insert(lid, MirType::from_ty(elem));
                } else if let Some(Ty::Map(key, val)) = &resolved_decl {
                    self.map_key_tys.insert(lid, MirType::from_ty(key));
                    self.map_val_tys.insert(lid, MirType::from_ty(val));
                } else if let ExprKind::Array(elems) = &value.kind
                    && let Some(first) = elems.first()
                    && let Some(ft) = self.infer_expr_full_ty(first)
                {
                    self.vec_elem_tys.insert(lid, MirType::from_ty(&ft));
                }
                self.push_inst(MirInst::StoreLocal(lid, v));
                if let Some(kind) = drop_kind
                    && let Some(scope) = self.drop_scopes.last_mut()
                {
                    scope.push((lid, kind));
                }
                if matches!(local_ty, MirType::Ptr | MirType::Slice(_)) {
                    self.cow_decisions.push(CowDecision {
                        variable: name.clone(),
                        strategy: CowStrategy::InPlaceProven,
                        reason: "locally owned `var` container with refcount == 1".to_string(),
                    });
                }
            }
            StmtKind::Assign { target, value, .. } => {
                let (v, vty) = self.lower_expr(value);
                if let ExprKind::Ident(name) = &target.kind
                    && let Some(&lid) = self.name_to_local.get(name)
                {
                    if self.locals[lid.0 as usize].is_inout_ptr {
                        let ptr = self.new_vreg(MirType::Ptr);
                        self.push_inst(MirInst::LoadLocal(ptr, lid));
                        self.push_inst(MirInst::StorePtr(ptr, v));
                    } else {
                        // Drop old owned handle before overwriting `var`!
                        let old_kind = self.owned_kind_of_local(lid);
                        let is_self_assign =
                            matches!(&value.kind, ExprKind::Ident(rhs_name) if rhs_name == name);
                        if !is_self_assign {
                            if let Some(kind) = old_kind {
                                self.emit_drop_for_local(lid, kind);
                            }
                            let transferred = self.transfer_owned_from_expr(value);
                            self.mark_escaped_expr(value);
                            if old_kind.is_none() {
                                let new_kind =
                                    transferred.or_else(|| self.classify_owned_expr(value, &vty));
                                if let Some(kind) = new_kind
                                    && let Some(scope) = self.drop_scopes.last_mut()
                                {
                                    self.escaped_locals.remove(&lid);
                                    scope.push((lid, kind));
                                }
                            }
                        }
                        self.push_inst(MirInst::StoreLocal(lid, v));
                    }
                } else if let ExprKind::Field { base, field } = &target.kind {
                    self.mark_escaped_expr(value);
                    let (bv, bty) = self.lower_expr(base);
                    if let MirType::Struct(sname) = bty
                        && let Some(sinfo) = self.env.structs.get(&sname)
                        && let Some(fidx) = sinfo.fields.iter().position(|(n, _, _)| n == field)
                    {
                        let idx_v = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(idx_v, fidx as i64));
                        let slot_v = self.bitcast_to_i64_slot(v, &vty);
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "__obj_set".to_string(),
                            args: vec![bv, idx_v, slot_v],
                        });
                    }
                } else if let ExprKind::Index { base, index } = &target.kind {
                    self.mark_escaped_expr(value);
                    let (bv, bty) = self.lower_expr(base);
                    let (iv, _) = self.lower_expr(index);
                    if let MirType::Slice(ref elem_ty) = bty
                        && let ExprKind::Ident(bname) = &base.kind
                        && let Some(&slice_lid) = self.name_to_local.get(bname)
                    {
                        self.push_inst(MirInst::SliceStore {
                            slice: slice_lid,
                            idx: iv,
                            val: v,
                            elem_ty: (**elem_ty).clone(),
                            bounds_elided: self.elided_bounds_spans.contains(&target.span),
                        });
                    } else {
                        let (setter, slot_v) = match bty {
                            MirType::ByteBuf => (Some("buf_set"), v),
                            MirType::IntArr => (Some("arr_set"), v),
                            MirType::Vec => {
                                (Some("vec_set"), self.persist_for_container_slot(v, &vty))
                            }
                            MirType::Map => {
                                let (kty, _) = self.receiver_map_kv_tys(base);
                                let callee = if kty == MirType::Str {
                                    "skeymap_set"
                                } else {
                                    "map_set"
                                };
                                (Some(callee), self.persist_for_container_slot(v, &vty))
                            }
                            _ => (None, v),
                        };
                        if let Some(callee) = setter {
                            let dst = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(dst),
                                callee: callee.to_string(),
                                args: vec![bv, iv, slot_v],
                            });
                        }
                    }
                }
            }
            StmtKind::Return(opt) => {
                if let Some(ret_e) = opt {
                    self.mark_escaped_expr(ret_e);
                }
                let v = opt.as_ref().map(|e| self.lower_expr(e).0);
                self.emit_defers();
                for tag in self.active_effect_tags.clone().into_iter().rev() {
                    let tv = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(tv, tag));
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "__effect_pop".to_string(),
                        args: vec![tv],
                    });
                }
                self.emit_all_raii_drops();
                if self.instrument {
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "__frame_pop".to_string(),
                        args: Vec::new(),
                    });
                }
                self.set_term(Terminator::Return(v));
                let cont = self.new_block();
                self.cur_bb = cont;
            }
            StmtKind::Defer(body) => {
                self.defer_stack.push(body.clone());
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                let (cv, _) = self.lower_expr(cond);
                let then_bb = self.new_block();
                let else_bb = self.new_block();
                let merge_bb = self.new_block();
                self.set_term(Terminator::Branch {
                    cond: cv,
                    then_bb,
                    else_bb,
                });

                self.cur_bb = then_bb;
                self.lower_block(then_block);
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }

                self.cur_bb = else_bb;
                if let Some(eb) = else_branch {
                    match eb.as_ref() {
                        ElseBranch::Block(b) => self.lower_block(b),
                        ElseBranch::If(nested) => self.lower_stmt(nested),
                    }
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }
                self.cur_bb = merge_bb;
            }
            StmtKind::Match { scrutinee, arms } => {
                let _ = self.lower_match(scrutinee, arms, false);
            }
            StmtKind::While { cond, body, .. } => {
                self.has_loop = true;
                let str_mark_lid =
                    if loop_body_is_str_arena_safe(body, &self.locals, &self.name_to_local) {
                        let mv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(mv),
                            callee: "str_arena_mark".to_string(),
                            args: Vec::new(),
                        });
                        let mlid = self.alloc_local("__str_loop_mark", MirType::I64, true, false);
                        self.push_inst(MirInst::StoreLocal(mlid, mv));
                        Some(mlid)
                    } else {
                        None
                    };
                let head_bb = self.new_block();
                let body_bb = self.new_block();
                let exit_bb = self.new_block();
                self.set_term(Terminator::Jump(head_bb));

                self.cur_bb = head_bb;
                let (cv, _) = self.lower_expr(cond);
                self.set_term(Terminator::Branch {
                    cond: cv,
                    then_bb: body_bb,
                    else_bb: exit_bb,
                });

                self.cur_bb = body_bb;
                self.loop_stack.push((
                    head_bb,
                    exit_bb,
                    self.drop_scopes.len(),
                    self.defer_stack.len(),
                    str_mark_lid,
                ));
                self.lower_block(body);
                self.loop_stack.pop();
                if let Some(mlid) = str_mark_lid {
                    let mv = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::LoadLocal(mv, mlid));
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "str_arena_reset".to_string(),
                        args: vec![mv],
                    });
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(head_bb));
                }
                self.cur_bb = exit_bb;
            }
            StmtKind::For {
                binding,
                value_binding,
                iter,
                body,
                ..
            } => {
                self.has_loop = true;
                if let Some(val_bind) = value_binding {
                    // Tuple-destructuring loop `for (k, v) in smap { ... }` over sorted `StrMap`!
                    let (map_v, _) = self.lower_expr(iter);
                    let len_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(len_v),
                        callee: "smap_len".to_string(),
                        args: vec![map_v],
                    });
                    let idx_lid = self.alloc_local("__smap_idx", MirType::I64, true, false);
                    let z = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(z, 0));
                    self.push_inst(MirInst::StoreLocal(idx_lid, z));

                    let head_bb = self.new_block();
                    let body_bb = self.new_block();
                    let step_bb = self.new_block();
                    let exit_bb = self.new_block();
                    self.set_term(Terminator::Jump(head_bb));

                    self.cur_bb = head_bb;
                    let cur_i = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::LoadLocal(cur_i, idx_lid));
                    let cond = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(cond, MirBinOp::Lt, cur_i, len_v));
                    self.set_term(Terminator::Branch {
                        cond,
                        then_bb: body_bb,
                        else_bb: exit_bb,
                    });

                    self.cur_bb = body_bb;
                    let k_v = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::Call {
                        dst: Some(k_v),
                        callee: "smap_key_at".to_string(),
                        args: vec![map_v, cur_i],
                    });
                    let v_v = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::Call {
                        dst: Some(v_v),
                        callee: "smap_val_at".to_string(),
                        args: vec![map_v, cur_i],
                    });
                    let k_lid = self.alloc_local(binding, MirType::Str, false, false);
                    let v_lid = self.alloc_local(val_bind, MirType::Str, false, false);
                    self.push_inst(MirInst::StoreLocal(k_lid, k_v));
                    self.push_inst(MirInst::StoreLocal(v_lid, v_v));

                    self.loop_stack.push((
                        step_bb,
                        exit_bb,
                        self.drop_scopes.len(),
                        self.defer_stack.len(),
                        None,
                    ));
                    self.lower_block(body);
                    self.loop_stack.pop();
                    if matches!(
                        self.blocks[self.cur_bb.0 as usize].term,
                        Terminator::Return(None)
                    ) {
                        self.set_term(Terminator::Jump(step_bb));
                    }

                    self.cur_bb = step_bb;
                    let cur_i2 = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::LoadLocal(cur_i2, idx_lid));
                    let one = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(one, 1));
                    let next_i = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::BinOp(next_i, MirBinOp::IAdd, cur_i2, one));
                    self.push_inst(MirInst::StoreLocal(idx_lid, next_i));
                    self.set_term(Terminator::Jump(head_bb));

                    self.cur_bb = exit_bb;
                    return;
                }
                match &iter.kind {
                    ExprKind::Range {
                        start,
                        end,
                        inclusive,
                    } => {
                        let (start_v, _) = self.lower_expr(start);
                        let (end_v, _) = self.lower_expr(end);
                        let idx_lid = self.alloc_local(binding, MirType::I64, true, false);
                        self.push_inst(MirInst::StoreLocal(idx_lid, start_v));
                        let str_mark_lid =
                            if loop_body_is_str_arena_safe(body, &self.locals, &self.name_to_local)
                            {
                                let mv = self.new_vreg(MirType::I64);
                                self.push_inst(MirInst::Call {
                                    dst: Some(mv),
                                    callee: "str_arena_mark".to_string(),
                                    args: Vec::new(),
                                });
                                let mlid =
                                    self.alloc_local("__str_loop_mark", MirType::I64, true, false);
                                self.push_inst(MirInst::StoreLocal(mlid, mv));
                                Some(mlid)
                            } else {
                                None
                            };

                        let head_bb = self.new_block();
                        let body_bb = self.new_block();
                        let step_bb = self.new_block();
                        let exit_bb = self.new_block();
                        self.set_term(Terminator::Jump(head_bb));

                        self.cur_bb = head_bb;
                        let cur_i = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(cur_i, idx_lid));
                        let cond = self.new_vreg(MirType::Bool);
                        let cmp = if *inclusive {
                            MirBinOp::Le
                        } else {
                            MirBinOp::Lt
                        };
                        self.push_inst(MirInst::BinOp(cond, cmp, cur_i, end_v));
                        self.set_term(Terminator::Branch {
                            cond,
                            then_bb: body_bb,
                            else_bb: exit_bb,
                        });

                        self.cur_bb = body_bb;
                        self.loop_stack.push((
                            step_bb,
                            exit_bb,
                            self.drop_scopes.len(),
                            self.defer_stack.len(),
                            str_mark_lid,
                        ));
                        self.lower_block(body);
                        self.loop_stack.pop();
                        if let Some(mlid) = str_mark_lid {
                            let mv = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::LoadLocal(mv, mlid));
                            let dst = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(dst),
                                callee: "str_arena_reset".to_string(),
                                args: vec![mv],
                            });
                        }
                        if matches!(
                            self.blocks[self.cur_bb.0 as usize].term,
                            Terminator::Return(None)
                        ) {
                            self.set_term(Terminator::Jump(step_bb));
                        }

                        self.cur_bb = step_bb;
                        let cur_i2 = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(cur_i2, idx_lid));
                        let one = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(one, 1));
                        let next_i = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::BinOp(next_i, MirBinOp::IAdd, cur_i2, one));
                        self.push_inst(MirInst::StoreLocal(idx_lid, next_i));
                        self.set_term(Terminator::Jump(head_bb));

                        self.cur_bb = exit_bb;
                    }
                    ExprKind::Ident(slice_name)
                        if self.name_to_local.get(slice_name).is_some_and(|&lid| {
                            matches!(self.locals[lid.0 as usize].ty, MirType::Slice(_))
                        }) =>
                    {
                        if let Some(&slice_lid) = self.name_to_local.get(slice_name) {
                            let elem_ty = match &self.locals[slice_lid.0 as usize].ty {
                                MirType::Slice(inner) => (**inner).clone(),
                                _ => MirType::F64,
                            };
                            let idx_lid = self.alloc_local(
                                &format!("__idx_{binding}"),
                                MirType::I64,
                                true,
                                false,
                            );
                            let zero = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(zero, 0));
                            self.push_inst(MirInst::StoreLocal(idx_lid, zero));
                            let elem_lid = self.alloc_local(binding, elem_ty.clone(), false, false);

                            let len_v = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::SliceLen(len_v, slice_lid));

                            let head_bb = self.new_block();
                            let body_bb = self.new_block();
                            let step_bb = self.new_block();
                            let exit_bb = self.new_block();
                            self.set_term(Terminator::Jump(head_bb));

                            self.cur_bb = head_bb;
                            let cur_i = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::LoadLocal(cur_i, idx_lid));
                            let cond = self.new_vreg(MirType::Bool);
                            self.push_inst(MirInst::BinOp(cond, MirBinOp::Lt, cur_i, len_v));
                            self.set_term(Terminator::Branch {
                                cond,
                                then_bb: body_bb,
                                else_bb: exit_bb,
                            });

                            self.loop_stack.push((
                                step_bb,
                                exit_bb,
                                self.drop_scopes.len(),
                                self.defer_stack.len(),
                                None,
                            ));
                            self.cur_bb = body_bb;
                            let loaded = self.new_vreg(elem_ty.clone());
                            self.push_inst(MirInst::SliceLoad {
                                dst: loaded,
                                slice: slice_lid,
                                idx: cur_i,
                                elem_ty,
                                bounds_elided: true,
                            });
                            self.push_inst(MirInst::StoreLocal(elem_lid, loaded));
                            self.lower_block(body);
                            self.loop_stack.pop();
                            if matches!(
                                self.blocks[self.cur_bb.0 as usize].term,
                                Terminator::Return(None)
                            ) {
                                self.set_term(Terminator::Jump(step_bb));
                            }

                            self.cur_bb = step_bb;
                            let cur_i2 = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::LoadLocal(cur_i2, idx_lid));
                            let one = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(one, 1));
                            let next_i = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::BinOp(next_i, MirBinOp::IAdd, cur_i2, one));
                            self.push_inst(MirInst::StoreLocal(idx_lid, next_i));
                            self.set_term(Terminator::Jump(head_bb));

                            self.cur_bb = exit_bb;
                        } else {
                            self.lower_block(body);
                        }
                    }
                    ExprKind::Ident(cname)
                        if !self.name_to_local.contains_key(cname)
                            && self.env.const_arrays.contains_key(cname) =>
                    {
                        let (elem_ty, vals_len) = {
                            let (et, vs) = &self.env.const_arrays[cname];
                            (MirType::from_ty(et), vs.len())
                        };
                        let idx_lid = self.alloc_local("__carr_idx", MirType::I64, true, false);
                        let z = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z, 0));
                        self.push_inst(MirInst::StoreLocal(idx_lid, z));
                        let len_v = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(len_v, vals_len as i64));

                        let head_bb = self.new_block();
                        let body_bb = self.new_block();
                        let step_bb = self.new_block();
                        let exit_bb = self.new_block();
                        self.set_term(Terminator::Jump(head_bb));

                        self.cur_bb = head_bb;
                        let cur_i = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(cur_i, idx_lid));
                        let cond = self.new_vreg(MirType::Bool);
                        self.push_inst(MirInst::BinOp(cond, MirBinOp::Lt, cur_i, len_v));
                        self.set_term(Terminator::Branch {
                            cond,
                            then_bb: body_bb,
                            else_bb: exit_bb,
                        });

                        self.cur_bb = body_bb;
                        let item_v = self.new_vreg(elem_ty.clone());
                        self.push_inst(MirInst::ConstArrayLoad {
                            dst: item_v,
                            name: cname.clone(),
                            idx: cur_i,
                        });
                        let item_lid = self.alloc_local(binding, elem_ty, false, false);
                        self.push_inst(MirInst::StoreLocal(item_lid, item_v));

                        self.loop_stack.push((
                            step_bb,
                            exit_bb,
                            self.drop_scopes.len(),
                            self.defer_stack.len(),
                            None,
                        ));
                        self.lower_block(body);
                        self.loop_stack.pop();
                        if matches!(
                            self.blocks[self.cur_bb.0 as usize].term,
                            Terminator::Return(None)
                        ) {
                            self.set_term(Terminator::Jump(step_bb));
                        }

                        self.cur_bb = step_bb;
                        let cur_i2 = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(cur_i2, idx_lid));
                        let one = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(one, 1));
                        let next_i = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::BinOp(next_i, MirBinOp::IAdd, cur_i2, one));
                        self.push_inst(MirInst::StoreLocal(idx_lid, next_i));
                        self.set_term(Terminator::Jump(head_bb));

                        self.cur_bb = exit_bb;
                    }
                    _ => {
                        // `for item in coll { ... }` over `StrVec`, `Vec`, `ByteBuf`, or `IntArr`!
                        let (coll_v, coll_ty) = self.lower_expr(iter);
                        let temp_iter_drop = if !matches!(&iter.kind, ExprKind::Ident(_)) {
                            self.classify_owned_expr(iter, &coll_ty).map(|kind| {
                                let tmp_lid = self.alloc_local(
                                    "__for_iter_tmp",
                                    coll_ty.clone(),
                                    false,
                                    false,
                                );
                                self.push_inst(MirInst::StoreLocal(tmp_lid, coll_v));
                                self.drop_scopes.push(vec![(tmp_lid, kind)]);
                                (tmp_lid, kind)
                            })
                        } else {
                            None
                        };
                        let vec_elem = if coll_ty == MirType::Vec
                            && let ExprKind::Ident(vname) = &iter.kind
                            && let Some(&vlid) = self.name_to_local.get(vname)
                        {
                            self.vec_elem_tys
                                .get(&vlid)
                                .cloned()
                                .unwrap_or(MirType::I64)
                        } else {
                            MirType::I64
                        };
                        let iter_ops = match coll_ty {
                            MirType::StrVec => Some(("svec_len", "svec_get", MirType::Str)),
                            MirType::Vec => Some(("vec_len", "vec_get", vec_elem)),
                            MirType::ByteBuf => Some(("buf_len", "buf_get", MirType::I64)),
                            MirType::IntArr => Some(("arr_len", "arr_get", MirType::I64)),
                            _ => None,
                        };
                        if let Some((len_fn, get_fn, item_ty)) = iter_ops {
                            let len_v = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(len_v),
                                callee: len_fn.to_string(),
                                args: vec![coll_v],
                            });
                            let idx_lid = self.alloc_local("__coll_idx", MirType::I64, true, false);
                            let z = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(z, 0));
                            self.push_inst(MirInst::StoreLocal(idx_lid, z));

                            let head_bb = self.new_block();
                            let body_bb = self.new_block();
                            let step_bb = self.new_block();
                            let exit_bb = self.new_block();
                            self.set_term(Terminator::Jump(head_bb));

                            self.cur_bb = head_bb;
                            let cur_i = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::LoadLocal(cur_i, idx_lid));
                            let cond = self.new_vreg(MirType::Bool);
                            self.push_inst(MirInst::BinOp(cond, MirBinOp::Lt, cur_i, len_v));
                            self.set_term(Terminator::Branch {
                                cond,
                                then_bb: body_bb,
                                else_bb: exit_bb,
                            });

                            self.cur_bb = body_bb;
                            let raw_ty = if item_ty == MirType::F64 {
                                MirType::I64
                            } else {
                                item_ty.clone()
                            };
                            let raw_item_v = self.new_vreg(raw_ty);
                            self.push_inst(MirInst::Call {
                                dst: Some(raw_item_v),
                                callee: get_fn.to_string(),
                                args: vec![coll_v, cur_i],
                            });
                            let item_v = self.bitcast_from_i64_slot(raw_item_v, &item_ty);
                            let prev_bind = self.name_to_local.get(binding).copied();
                            let item_lid = self.alloc_local(binding, item_ty, false, false);
                            self.push_inst(MirInst::StoreLocal(item_lid, item_v));

                            self.loop_stack.push((
                                step_bb,
                                exit_bb,
                                self.drop_scopes.len(),
                                self.defer_stack.len(),
                                None,
                            ));
                            self.lower_block(body);
                            self.loop_stack.pop();
                            if let Some(old) = prev_bind {
                                self.name_to_local.insert(binding.clone(), old);
                            } else {
                                self.name_to_local.remove(binding);
                            }
                            if matches!(
                                self.blocks[self.cur_bb.0 as usize].term,
                                Terminator::Return(None)
                            ) {
                                self.set_term(Terminator::Jump(step_bb));
                            }

                            self.cur_bb = step_bb;
                            let cur_i2 = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::LoadLocal(cur_i2, idx_lid));
                            let one = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(one, 1));
                            let next_i = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::BinOp(next_i, MirBinOp::IAdd, cur_i2, one));
                            self.push_inst(MirInst::StoreLocal(idx_lid, next_i));
                            self.set_term(Terminator::Jump(head_bb));

                            self.cur_bb = exit_bb;
                        } else {
                            self.lower_block(body);
                        }
                        if temp_iter_drop.is_some()
                            && let Some(owned) = self.drop_scopes.pop()
                        {
                            self.emit_drop_list(&owned);
                        }
                    }
                }
            }
            StmtKind::Trusted { body: b, .. } => {
                self.lower_block(b);
            }
            StmtKind::With {
                effect,
                handler,
                body: b,
            } => {
                let handler_name = match &handler.kind {
                    ExprKind::Ident(name) => Some(name.as_str()),
                    _ => None,
                };
                let runtime_tag = match handler_name {
                    Some("MemFs") => Some(1i64),
                    Some("Loopback") => Some(2i64),
                    Some("Deterministic") => Some(3i64),
                    _ => None,
                };
                if let Some(tag) = runtime_tag {
                    let tv = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(tv, tag));
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "__effect_push".to_string(),
                        args: vec![tv],
                    });
                    self.active_effect_tags.push(tag);
                    self.lower_block(b);
                    self.active_effect_tags.pop();
                    let pop_tv = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(pop_tv, tag));
                    let pop_dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(pop_dst),
                        callee: "__effect_pop".to_string(),
                        args: vec![pop_tv],
                    });
                } else if let Some(hname) = handler_name {
                    self.effect_handlers
                        .push((effect.clone(), hname.to_string()));
                    self.lower_block(b);
                    self.effect_handlers.pop();
                } else {
                    let _ = self.lower_expr(handler);
                    self.lower_block(b);
                }
            }
            StmtKind::Expr(e) => {
                self.lower_expr(e);
            }
        }
    }

    fn lookup_const_scalar_path(&self, path: &[String]) -> Option<i64> {
        if path.len() == 1 {
            if let Some(&(_, v)) = self.env.const_scalars.get(&path[0]) {
                return Some(v);
            }
        } else if path.len() == 2 {
            let qualified = format!("{}__{}", path[0], path[1]);
            if let Some(&(_, v)) = self.env.const_scalars.get(&qualified) {
                return Some(v);
            }
            if !self.env.enums.contains_key(&path[0])
                && let Some(&(_, v)) = self.env.const_scalars.get(&path[1])
            {
                return Some(v);
            }
        }
        None
    }

    fn lower_pattern_check(
        &mut self,
        scrutinee: VReg,
        pat: &Pattern,
        scr_full_ty: Option<&Ty>,
    ) -> Option<VReg> {
        match pat {
            Pattern::Wildcard(_) => None,
            Pattern::Ident(name, _) => {
                if let Some(&(_, val)) = self.env.const_scalars.get(name) {
                    let c = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(c, val));
                    let eq = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, scrutinee, c));
                    return Some(eq);
                }
                if let Some(s) = self.env.const_strs.get(name).cloned() {
                    let cs = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(cs, s));
                    let eq_i = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(eq_i),
                        callee: "str_eq".to_string(),
                        args: vec![scrutinee, cs],
                    });
                    let zero = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(zero, 0));
                    let eq = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(eq, MirBinOp::Ne, eq_i, zero));
                    return Some(eq);
                }
                // Bind identifier to scrutinee value
                let sty = scr_full_ty.map_or(MirType::I64, MirType::from_ty);
                let lid = self.alloc_local(name, sty, false, false);
                if let Some(ft) = scr_full_ty {
                    self.local_full_tys.insert(lid, ft.clone());
                }
                self.push_inst(MirInst::StoreLocal(lid, scrutinee));
                None
            }
            Pattern::Int(v, _) => {
                let c = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(c, *v as i64));
                let eq = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, scrutinee, c));
                Some(eq)
            }
            Pattern::Bool(b, _) => {
                let c = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::ConstBool(c, *b));
                let eq = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, scrutinee, c));
                Some(eq)
            }
            Pattern::Variant { path, args, .. } => {
                if args.is_empty()
                    && let Some(val) = self.lookup_const_scalar_path(path)
                {
                    let c = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(c, val));
                    let eq = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, scrutinee, c));
                    return Some(eq);
                }
                let tag = self.lookup_enum_tag(path).unwrap_or(0);
                let is_payload_enum = self.is_payload_enum_path(path);
                let tag_v = if is_payload_enum {
                    let tv = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(tv),
                        callee: "__enum_tag".to_string(),
                        args: vec![scrutinee],
                    });
                    for (i, arg_pat) in args.iter().enumerate() {
                        if let Pattern::Ident(aname, _) = arg_pat {
                            let pty = self.lookup_enum_payload_mir_ty(path, i, scr_full_ty);
                            let pfull = self.resolve_variant_payload_full_ty(path, i, scr_full_ty);
                            let idx_v = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(idx_v, i as i64));
                            let fv = if matches!(pty, MirType::F64 | MirType::F32) {
                                let raw = self.new_vreg(MirType::I64);
                                self.push_inst(MirInst::Call {
                                    dst: Some(raw),
                                    callee: "__enum_field".to_string(),
                                    args: vec![scrutinee, idx_v],
                                });
                                let fval = self.new_vreg(MirType::F64);
                                self.push_inst(MirInst::I64ToF64Bits(fval, raw));
                                fval
                            } else {
                                let fv = self.new_vreg(pty.clone());
                                self.push_inst(MirInst::Call {
                                    dst: Some(fv),
                                    callee: "__enum_field".to_string(),
                                    args: vec![scrutinee, idx_v],
                                });
                                fv
                            };
                            let lid = self.alloc_local(aname, pty, false, false);
                            if let Some(ft) = pfull {
                                self.local_full_tys.insert(lid, ft);
                            }
                            self.push_inst(MirInst::StoreLocal(lid, fv));
                        }
                    }
                    tv
                } else {
                    scrutinee
                };
                let c = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(c, tag));
                let eq = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, tag_v, c));
                Some(eq)
            }
            Pattern::Null(_) => {
                let c = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(c, 0));
                let eq = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, scrutinee, c));
                Some(eq)
            }
            Pattern::Str(s, _) => {
                let cs = self.new_vreg(MirType::Str);
                self.push_inst(MirInst::ConstStr(cs, s.clone()));
                let eq_i = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::Call {
                    dst: Some(eq_i),
                    callee: "str_eq".to_string(),
                    args: vec![scrutinee, cs],
                });
                let z = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(z, 0));
                let eq = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(eq, MirBinOp::Ne, eq_i, z));
                Some(eq)
            }
        }
    }

    fn is_payload_enum_path(&self, path: &[String]) -> bool {
        if path.len() >= 2 {
            let ename = &path[path.len() - 2];
            self.env.enum_has_payload.contains(ename)
                || matches!(ename.as_str(), "Option" | "Result")
        } else if path.len() == 1 {
            matches!(path[0].as_str(), "Some" | "None" | "Ok" | "Err")
        } else {
            false
        }
    }

    fn lookup_enum_tag(&self, path: &[String]) -> Option<i64> {
        if path.len() >= 2 {
            let ename = &path[path.len() - 2];
            let vname = &path[path.len() - 1];
            if let Some(variants) = self.env.enums.get(ename) {
                return variants.iter().position(|v| v == vname).map(|i| i as i64);
            }
        } else if path.len() == 1 {
            return match path[0].as_str() {
                "Some" | "Ok" => Some(0),
                "None" | "Err" => Some(1),
                _ => None,
            };
        }
        None
    }

    fn resolve_variant_payload_full_ty(
        &self,
        path: &[String],
        idx: usize,
        scr_full_ty: Option<&Ty>,
    ) -> Option<Ty> {
        let vname = path.last()?.as_str();
        if idx == 0 {
            match scr_full_ty {
                Some(Ty::Option(inner)) if vname == "Some" && **inner != Ty::Unknown => {
                    return Some((**inner).clone());
                }
                Some(Ty::Result(ok, _)) if vname == "Ok" && **ok != Ty::Unknown => {
                    return Some((**ok).clone());
                }
                Some(Ty::Result(_, err)) if vname == "Err" && **err != Ty::Unknown => {
                    return Some((**err).clone());
                }
                _ => {}
            }
        }
        if path.len() >= 2 {
            let ename = &path[path.len() - 2];
            if let Some(ptys) = self
                .env
                .enum_variant_types
                .get(&(ename.clone(), vname.to_string()))
                && let Some(ty) = ptys.get(idx)
            {
                return Some(ty.clone());
            }
        }
        None
    }

    fn lookup_enum_payload_mir_ty(
        &self,
        path: &[String],
        idx: usize,
        scr_full_ty: Option<&Ty>,
    ) -> MirType {
        if let Some(ft) = self.resolve_variant_payload_full_ty(path, idx, scr_full_ty) {
            return MirType::from_ty(&ft);
        }
        MirType::I64
    }

    fn lower_expr(&mut self, expr: &Expr) -> (VReg, MirType) {
        match &expr.kind {
            ExprKind::Int(v) => {
                let r = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(r, *v as i64));
                (r, MirType::I64)
            }
            ExprKind::Float(v) => {
                let r = self.new_vreg(MirType::F64);
                self.push_inst(MirInst::ConstFloat(r, *v));
                (r, MirType::F64)
            }
            ExprKind::Bool(b) => {
                let r = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::ConstBool(r, *b));
                (r, MirType::Bool)
            }
            ExprKind::Null => {
                let r = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(r, 0));
                (r, MirType::I64)
            }
            ExprKind::Str(s) => {
                let r = self.new_vreg(MirType::Str);
                self.push_inst(MirInst::ConstStr(r, s.clone()));
                (r, MirType::Str)
            }
            ExprKind::FStr(parts) => {
                if parts.is_empty() {
                    let r = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(r, String::new()));
                    return (r, MirType::Str);
                }
                if parts.len() == 1 {
                    let seg_v = match &parts[0] {
                        tektite_syntax::ast::FStrPart::Literal(lit) => {
                            let r = self.new_vreg(MirType::Str);
                            self.push_inst(MirInst::ConstStr(r, lit.clone()));
                            r
                        }
                        tektite_syntax::ast::FStrPart::Expr(e) => {
                            let (ev, ety) = self.lower_expr(e);
                            match ety {
                                MirType::Str => ev,
                                MirType::Bool => {
                                    let s = self.new_vreg(MirType::Str);
                                    self.push_inst(MirInst::Call {
                                        dst: Some(s),
                                        callee: "str_from_bool".to_string(),
                                        args: vec![ev],
                                    });
                                    s
                                }
                                MirType::F64 => {
                                    let bits = self.new_vreg(MirType::I64);
                                    self.push_inst(MirInst::F64ToBits(bits, ev));
                                    let s = self.new_vreg(MirType::Str);
                                    self.push_inst(MirInst::Call {
                                        dst: Some(s),
                                        callee: "str_from_f64_bits".to_string(),
                                        args: vec![bits],
                                    });
                                    s
                                }
                                MirType::Bytes => {
                                    let s = self.new_vreg(MirType::Str);
                                    self.push_inst(MirInst::Call {
                                        dst: Some(s),
                                        callee: "bytes_to_str".to_string(),
                                        args: vec![ev],
                                    });
                                    s
                                }
                                _ => {
                                    let s = self.new_vreg(MirType::Str);
                                    self.push_inst(MirInst::Call {
                                        dst: Some(s),
                                        callee: "str_from_i64".to_string(),
                                        args: vec![ev],
                                    });
                                    s
                                }
                            }
                        }
                        tektite_syntax::ast::FStrPart::Formatted(e, spec) => {
                            self.lower_fstr_formatted(e, spec)
                        }
                    };
                    return (seg_v, MirType::Str);
                }
                // Multi-part f-string: fuse all segments into a single thread-local `StrBuf`
                // (1 final `STR_SLAB` insert instead of `2k-1` intermediate `str_concat` allocs!).
                self.lower_fstr_into_sbuf(parts);
                let res = self.new_vreg(MirType::Str);
                self.push_inst(MirInst::Call {
                    dst: Some(res),
                    callee: "sbuf_finish".to_string(),
                    args: Vec::new(),
                });
                (res, MirType::Str)
            }
            ExprKind::Break => {
                if let Some(&(_, exit_bb, drop_depth, defer_depth, str_mark_lid)) =
                    self.loop_stack.last()
                {
                    self.emit_loop_unwind(drop_depth, defer_depth);
                    if let Some(mlid) = str_mark_lid {
                        let mv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(mv, mlid));
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "str_arena_reset".to_string(),
                            args: vec![mv],
                        });
                    }
                    self.set_term(Terminator::Jump(exit_bb));
                    let cont = self.new_block();
                    self.cur_bb = cont;
                }
                let r = self.new_vreg(MirType::Void);
                (r, MirType::Void)
            }
            ExprKind::Continue => {
                if let Some(&(cont_bb, _, drop_depth, defer_depth, str_mark_lid)) =
                    self.loop_stack.last()
                {
                    self.emit_loop_unwind(drop_depth, defer_depth);
                    if let Some(mlid) = str_mark_lid {
                        let mv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(mv, mlid));
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "str_arena_reset".to_string(),
                            args: vec![mv],
                        });
                    }
                    self.set_term(Terminator::Jump(cont_bb));
                    let cont = self.new_block();
                    self.cur_bb = cont;
                }
                let r = self.new_vreg(MirType::Void);
                (r, MirType::Void)
            }
            ExprKind::MacroCall { name, args } if name == "embed_file" => {
                let mut bytes = Vec::new();
                if let Some(first) = args.first()
                    && let ExprKind::Str(rel) = &first.value.kind
                    && let Some(data) = read_confined_embed_bytes(rel)
                {
                    bytes = data;
                }
                let r = self.new_vreg(MirType::Ptr);
                self.push_inst(MirInst::EmbedBytes { dst: r, bytes });
                (r, MirType::Ptr)
            }
            ExprKind::Ident(name) => {
                if name == "None" && !self.name_to_local.contains_key(name) {
                    let tv = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(tv, 1));
                    let z = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(z, 0));
                    let dst = self.new_vreg(MirType::Enum("Option".to_string()));
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "__enum_make".to_string(),
                        args: vec![tv, z, z, z],
                    });
                    return (dst, MirType::Enum("Option".to_string()));
                }
                if let Some(&lid) = self.name_to_local.get(name) {
                    let loc = &self.locals[lid.0 as usize];
                    let ty = loc.ty.clone();
                    if loc.is_inout_ptr {
                        let ptr = self.new_vreg(MirType::Ptr);
                        self.push_inst(MirInst::LoadLocal(ptr, lid));
                        let val = self.new_vreg(ty.clone());
                        self.push_inst(MirInst::LoadPtr(val, ptr, ty.clone()));
                        return (val, ty);
                    }
                    let r = self.new_vreg(ty.clone());
                    self.push_inst(MirInst::LoadLocal(r, lid));
                    (r, ty)
                } else if let Some((cp, cb)) = self.closures.get(name).cloned() {
                    let (h, ty) = self.materialize_closure(&cp, &cb);
                    // Cache the materialized closure handle in a local so repeated
                    // references (e.g. `apply1(f, x); closure_free(f)`) share ONE handle.
                    let lid = self.alloc_local(name, ty.clone(), false, false);
                    self.push_inst(MirInst::StoreLocal(lid, h));
                    (h, ty)
                } else if let Some((cty, val)) = self.env.const_scalars.get(name) {
                    let mty = MirType::from_ty(cty);
                    let r = self.new_vreg(mty.clone());
                    self.push_inst(MirInst::ConstInt(r, *val));
                    (r, mty)
                } else if let Some(s) = self.env.const_strs.get(name) {
                    let r = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(r, s.clone()));
                    (r, MirType::Str)
                } else if self.env.functions.contains_key(name) {
                    let r = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::FnAddr(r, name.clone()));
                    (r, MirType::I64)
                } else {
                    let r = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(r, 0));
                    (r, MirType::I64)
                }
            }
            ExprKind::Field { base, field } => {
                // Qualified module constant `mod_name::CONST`
                if let ExprKind::Ident(ns) = &base.kind
                    && !self.name_to_local.contains_key(ns)
                    && !self.env.structs.contains_key(ns)
                    && !self.env.enums.contains_key(ns)
                    && !self.env.bitstructs.contains_key(ns)
                {
                    if let Some((cty, val)) = self
                        .env
                        .const_scalars
                        .get(&format!("{ns}__{field}"))
                        .or_else(|| self.env.const_scalars.get(field))
                    {
                        let mty = MirType::from_ty(cty);
                        let r = self.new_vreg(mty.clone());
                        self.push_inst(MirInst::ConstInt(r, *val));
                        return (r, mty);
                    }
                    if let Some(s) = self
                        .env
                        .const_strs
                        .get(&format!("{ns}__{field}"))
                        .or_else(|| self.env.const_strs.get(field))
                    {
                        let r = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::ConstStr(r, s.clone()));
                        return (r, MirType::Str);
                    }
                    let qname = format!("{ns}__{field}");
                    if self.env.functions.contains_key(&qname) {
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::FnAddr(r, qname));
                        return (r, MirType::I64);
                    }
                    if self.env.functions.contains_key(field) {
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::FnAddr(r, field.clone()));
                        return (r, MirType::I64);
                    }
                }
                // BitStruct.SIZE compile-time constant
                if let ExprKind::Ident(bs_name) = &base.kind
                    && field == "SIZE"
                    && let Some(bs) = self.env.bitstructs.get(bs_name)
                {
                    let r = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(r, bs.size_bytes as i64));
                    return (r, MirType::I64);
                }
                // Enum variant `EnumName.Variant` or `EnumName::Variant`
                if let ExprKind::Ident(ename) = &base.kind
                    && let Some(tag) = self.lookup_enum_tag(&[ename.clone(), field.clone()])
                {
                    if self.env.enum_has_payload.contains(ename) {
                        let tv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(tv, tag));
                        let z0 = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z0, 0));
                        let z1 = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z1, 0));
                        let z2 = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z2, 0));
                        let ety = MirType::Enum(ename.clone());
                        let dst = self.new_vreg(ety.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "__enum_make".to_string(),
                            args: vec![tv, z0, z1, z2],
                        });
                        return (dst, ety);
                    }
                    let ety = MirType::Enum(ename.clone());
                    let r = self.new_vreg(ety.clone());
                    self.push_inst(MirInst::ConstInt(r, tag));
                    return (r, ety);
                }
                if field == "len"
                    && let ExprKind::Ident(name) = &base.kind
                    && !self.name_to_local.contains_key(name)
                    && let Some((_, vals)) = self.env.const_arrays.get(name)
                {
                    let r = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(r, vals.len() as i64));
                    return (r, MirType::I64);
                }
                if field == "len"
                    && let ExprKind::Ident(name) = &base.kind
                    && let Some(&lid) = self.name_to_local.get(name)
                {
                    match self.locals[lid.0 as usize].ty {
                        MirType::ByteBuf => {
                            let lv = self.new_vreg(MirType::ByteBuf);
                            self.push_inst(MirInst::LoadLocal(lv, lid));
                            let r = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(r),
                                callee: "buf_len".to_string(),
                                args: vec![lv],
                            });
                            return (r, MirType::I64);
                        }
                        MirType::IntArr => {
                            let lv = self.new_vreg(MirType::IntArr);
                            self.push_inst(MirInst::LoadLocal(lv, lid));
                            let r = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(r),
                                callee: "arr_len".to_string(),
                                args: vec![lv],
                            });
                            return (r, MirType::I64);
                        }
                        _ => {
                            let r = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::SliceLen(r, lid));
                            return (r, MirType::I64);
                        }
                    }
                }
                let (bv, bty) = self.lower_expr(base);
                // Zero-copy endian-aware bitstruct field load!
                if let MirType::BitStruct(bs_name) = &bty
                    && let Some(bs) = self.env.bitstructs.get(bs_name)
                    && let Some(bf) = bs.fields.iter().find(|f| f.name == *field)
                {
                    let fty = MirType::from_ty(&bf.ty);
                    let r = self.new_vreg(fty.clone());
                    self.push_inst(MirInst::BitStructFieldLoad {
                        dst: r,
                        base_ptr: bv,
                        byte_offset: bf.byte_offset,
                        byte_size: bf.byte_size,
                        big_endian: bs.endian == Endianness::Big,
                    });
                    return (r, fty);
                }
                if let MirType::Struct(sname) = bty {
                    let is_repr_c =
                        self.is_export && self.env.structs.get(&sname).is_some_and(|s| s.is_repr_c);
                    let (fidx, fty) = self
                        .env
                        .structs
                        .get(&sname)
                        .and_then(|s| {
                            s.fields
                                .iter()
                                .enumerate()
                                .find(|(_, (n, _, _))| n == field)
                                .map(|(i, (_, t, _))| {
                                    let mty = if matches!(t, Ty::Path) {
                                        MirType::Str
                                    } else {
                                        MirType::from_ty(t)
                                    };
                                    (i, mty)
                                })
                        })
                        .unwrap_or((0, MirType::I64));
                    if is_repr_c {
                        let r = self.new_vreg(fty.clone());
                        self.push_inst(MirInst::StructField {
                            dst: r,
                            base: bv,
                            struct_name: sname,
                            field: field.clone(),
                            field_index: fidx,
                        });
                        return (r, fty);
                    }
                    let idx_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(idx_v, fidx as i64));
                    let r = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(r),
                        callee: "__obj_get".to_string(),
                        args: vec![bv, idx_v],
                    });
                    let out_v = self.bitcast_from_i64_slot(r, &fty);
                    return (out_v, fty);
                }
                let r = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(r, 0));
                (r, MirType::I64)
            }
            ExprKind::Index { base, index } => {
                if let ExprKind::Ident(name) = &base.kind
                    && !self.name_to_local.contains_key(name)
                    && let Some((elem_ty, _)) = self.env.const_arrays.get(name)
                {
                    let (idx_v, _) = self.lower_expr(index);
                    let mty = MirType::from_ty(elem_ty);
                    let r = self.new_vreg(mty.clone());
                    self.push_inst(MirInst::ConstArrayLoad {
                        dst: r,
                        name: name.clone(),
                        idx: idx_v,
                    });
                    return (r, mty);
                }
                if let ExprKind::Range { start, end, .. } = &index.kind {
                    let (sl_v, sl_ty) = self.lower_expr(base);
                    if let MirType::Slice(_) = &sl_ty {
                        let (sv, _) = self.lower_expr(start);
                        let (ev, _) = self.lower_expr(end);
                        let r = self.new_vreg(sl_ty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "slice_sub".to_string(),
                            args: vec![sl_v, sv, ev],
                        });
                        return (r, sl_ty);
                    }
                }
                if let ExprKind::Ident(name) = &base.kind
                    && let Some(&slice_lid) = self.name_to_local.get(name)
                {
                    let (idx_v, _) = self.lower_expr(index);
                    match &self.locals[slice_lid.0 as usize].ty {
                        MirType::ByteBuf => {
                            let lv = self.new_vreg(MirType::ByteBuf);
                            self.push_inst(MirInst::LoadLocal(lv, slice_lid));
                            let r = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(r),
                                callee: "buf_get".to_string(),
                                args: vec![lv, idx_v],
                            });
                            return (r, MirType::I64);
                        }
                        MirType::IntArr => {
                            let lv = self.new_vreg(MirType::IntArr);
                            self.push_inst(MirInst::LoadLocal(lv, slice_lid));
                            let r = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(r),
                                callee: "arr_get".to_string(),
                                args: vec![lv, idx_v],
                            });
                            return (r, MirType::I64);
                        }
                        MirType::Vec => {
                            let elem_ty = self
                                .vec_elem_tys
                                .get(&slice_lid)
                                .cloned()
                                .unwrap_or(MirType::I64);
                            let lv = self.new_vreg(MirType::Vec);
                            self.push_inst(MirInst::LoadLocal(lv, slice_lid));
                            let raw_ty = if elem_ty == MirType::F64 {
                                MirType::I64
                            } else {
                                elem_ty.clone()
                            };
                            let raw_r = self.new_vreg(raw_ty);
                            self.push_inst(MirInst::Call {
                                dst: Some(raw_r),
                                callee: "vec_get".to_string(),
                                args: vec![lv, idx_v],
                            });
                            let r = self.bitcast_from_i64_slot(raw_r, &elem_ty);
                            return (r, elem_ty);
                        }
                        MirType::Map => {
                            let key_ty = self
                                .map_key_tys
                                .get(&slice_lid)
                                .cloned()
                                .unwrap_or(MirType::I64);
                            let val_ty = self
                                .map_val_tys
                                .get(&slice_lid)
                                .cloned()
                                .unwrap_or(MirType::I64);
                            let lv = self.new_vreg(MirType::Map);
                            self.push_inst(MirInst::LoadLocal(lv, slice_lid));
                            let raw_ty = if val_ty == MirType::F64 {
                                MirType::I64
                            } else {
                                val_ty.clone()
                            };
                            let raw_r = self.new_vreg(raw_ty);
                            let (callee, call_args) = if key_ty == MirType::Str {
                                ("skeymap_get", vec![lv, idx_v])
                            } else {
                                let z = self.new_vreg(MirType::I64);
                                self.push_inst(MirInst::ConstInt(z, 0));
                                ("map_get", vec![lv, idx_v, z])
                            };
                            self.push_inst(MirInst::Call {
                                dst: Some(raw_r),
                                callee: callee.to_string(),
                                args: call_args,
                            });
                            let r = self.bitcast_from_i64_slot(raw_r, &val_ty);
                            return (r, val_ty);
                        }
                        other => {
                            let elem_ty = match other {
                                MirType::Slice(inner) => (**inner).clone(),
                                _ => MirType::I64,
                            };
                            let r = self.new_vreg(elem_ty.clone());
                            self.push_inst(MirInst::SliceLoad {
                                dst: r,
                                slice: slice_lid,
                                idx: idx_v,
                                elem_ty: elem_ty.clone(),
                                bounds_elided: self.elided_bounds_spans.contains(&expr.span),
                            });
                            return (r, elem_ty);
                        }
                    }
                }
                let r = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(r, 0));
                (r, MirType::I64)
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Inout => {
                    if let ExprKind::Ident(name) = &inner.kind
                        && let Some(&lid) = self.name_to_local.get(name)
                    {
                        let r = self.new_vreg(MirType::Ptr);
                        if self.locals[lid.0 as usize].is_inout_ptr {
                            self.push_inst(MirInst::LoadLocal(r, lid));
                        } else {
                            self.push_inst(MirInst::AddrOfLocal(r, lid));
                        }
                        return (r, MirType::Ptr);
                    }
                    self.lower_expr(inner)
                }
                UnaryOp::Sink => self.lower_expr(inner),
                UnaryOp::Not | UnaryOp::Neg => {
                    let (iv, ity) = self.lower_expr(inner);
                    let mop = match op {
                        UnaryOp::Not => MirUnaryOp::Not,
                        UnaryOp::Neg => {
                            if ity == MirType::F64 {
                                MirUnaryOp::FNeg
                            } else {
                                MirUnaryOp::INeg
                            }
                        }
                        _ => unreachable!(),
                    };
                    let r = self.new_vreg(ity.clone());
                    self.push_inst(MirInst::UnaryOp(r, mop, iv));
                    (r, ity)
                }
            },
            ExprKind::Binary { op, lhs, rhs } => {
                // Short-circuit `&&` / `||` whenever `rhs` is not a pure scalar expression
                // (e.g. contains memory loads, slice indexing, calls, division, or control flow).
                // This preserves standard short-circuit semantics AND lets C11/LLVM eliminate
                // bounds checks when the LHS is a bounds guard (`best_ask < 256 && ask_qty[best_ask] == 0`),
                // while keeping pure scalar comparisons (`x >= 0 && x < n`) branchless.
                if matches!(op, BinaryOp::And | BinaryOp::Or) && !self.expr_is_pure_scalar(rhs) {
                    let is_and = *op == BinaryOp::And;
                    let res_lid = self.alloc_local(
                        if is_and { "__sc_and" } else { "__sc_or" },
                        MirType::Bool,
                        true,
                        false,
                    );
                    let init_v = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::ConstBool(init_v, !is_and));
                    self.push_inst(MirInst::StoreLocal(res_lid, init_v));
                    let (lv, _) = self.lower_expr(lhs);
                    let rhs_bb = self.new_block();
                    let merge_bb = self.new_block();
                    if is_and {
                        self.set_term(Terminator::Branch {
                            cond: lv,
                            then_bb: rhs_bb,
                            else_bb: merge_bb,
                        });
                    } else {
                        self.set_term(Terminator::Branch {
                            cond: lv,
                            then_bb: merge_bb,
                            else_bb: rhs_bb,
                        });
                    }
                    self.cur_bb = rhs_bb;
                    let (rv, _) = self.lower_expr(rhs);
                    self.push_inst(MirInst::StoreLocal(res_lid, rv));
                    if matches!(
                        self.blocks[self.cur_bb.0 as usize].term,
                        Terminator::Return(None)
                    ) {
                        self.set_term(Terminator::Jump(merge_bb));
                    }
                    self.cur_bb = merge_bb;
                    let out = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::LoadLocal(out, res_lid));
                    return (out, MirType::Bool);
                }
                // Short-circuiting null / Option / Result coalescing `lhs ?? rhs`
                if *op == BinaryOp::Coalesce {
                    let (lv, lty) = self.lower_expr(lhs);
                    let lhs_full = self.infer_expr_full_ty(lhs);
                    let rhs_full = self.infer_expr_full_ty(rhs);
                    let is_opt_or_res =
                        matches!(
                            &lty,
                            MirType::Enum(n) if n == "Option" || n == "Result"
                        ) || matches!(&lhs_full, Some(Ty::Option(_) | Ty::Result(_, _)));
                    let mut out_ty = match &lhs_full {
                        Some(Ty::Option(inner) | Ty::Result(inner, _))
                            if **inner != Ty::Unknown =>
                        {
                            MirType::from_ty(inner)
                        }
                        _ => rhs_full.as_ref().map_or_else(
                            || {
                                if is_opt_or_res {
                                    MirType::I64
                                } else {
                                    lty.clone()
                                }
                            },
                            MirType::from_ty,
                        ),
                    };
                    let res_lid = self.alloc_local("__coalesce", out_ty.clone(), true, false);
                    let some_bb = self.new_block();
                    let none_bb = self.new_block();
                    let merge_bb = self.new_block();
                    if is_opt_or_res {
                        let tag = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(tag),
                            callee: "__enum_tag".to_string(),
                            args: vec![lv],
                        });
                        let z = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z, 0));
                        let is_ok = self.new_vreg(MirType::Bool);
                        self.push_inst(MirInst::BinOp(is_ok, MirBinOp::Eq, tag, z));
                        self.set_term(Terminator::Branch {
                            cond: is_ok,
                            then_bb: some_bb,
                            else_bb: none_bb,
                        });
                    } else {
                        let z = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z, 0));
                        let non_null = self.new_vreg(MirType::Bool);
                        self.push_inst(MirInst::BinOp(non_null, MirBinOp::Ne, lv, z));
                        self.set_term(Terminator::Branch {
                            cond: non_null,
                            then_bb: some_bb,
                            else_bb: none_bb,
                        });
                    }
                    // Fallback branch first so we know exact `rty` if `out_ty` was default I64
                    self.cur_bb = none_bb;
                    let (rv, rty) = self.lower_expr(rhs);
                    if out_ty == MirType::I64 && rty != MirType::I64 && rty != MirType::Void {
                        out_ty = rty.clone();
                        self.locals[res_lid.0 as usize].ty = out_ty.clone();
                    }
                    self.push_inst(MirInst::StoreLocal(res_lid, rv));
                    if matches!(
                        self.blocks[self.cur_bb.0 as usize].term,
                        Terminator::Return(None)
                    ) {
                        self.set_term(Terminator::Jump(merge_bb));
                    }
                    // Unwrap branch
                    self.cur_bb = some_bb;
                    if is_opt_or_res {
                        let idx_v = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(idx_v, 0));
                        let payload = if matches!(out_ty, MirType::F64 | MirType::F32) {
                            let raw = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(raw),
                                callee: "__enum_field".to_string(),
                                args: vec![lv, idx_v],
                            });
                            let fv = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::I64ToF64Bits(fv, raw));
                            fv
                        } else {
                            let pv = self.new_vreg(out_ty.clone());
                            self.push_inst(MirInst::Call {
                                dst: Some(pv),
                                callee: "__enum_field".to_string(),
                                args: vec![lv, idx_v],
                            });
                            pv
                        };
                        self.push_inst(MirInst::StoreLocal(res_lid, payload));
                    } else {
                        self.push_inst(MirInst::StoreLocal(res_lid, lv));
                    }
                    self.set_term(Terminator::Jump(merge_bb));
                    self.cur_bb = merge_bb;
                    let out = self.new_vreg(out_ty.clone());
                    self.push_inst(MirInst::LoadLocal(out, res_lid));
                    return (out, out_ty);
                }
                // Recognize `haystack[start..end] == needle` slice-range equality!
                if *op == BinaryOp::Eq
                    && let ExprKind::Index { base, index } = &lhs.kind
                    && let ExprKind::Ident(hname) = &base.kind
                    && let ExprKind::Range { start, end, .. } = &index.kind
                    && let ExprKind::Ident(nname) = &rhs.kind
                    && let (Some(&hlid), Some(&nlid)) =
                        (self.name_to_local.get(hname), self.name_to_local.get(nname))
                {
                    let (sv, _) = self.lower_expr(start);
                    let (ev, _) = self.lower_expr(end);
                    let dst = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::SliceRangeEq {
                        dst,
                        haystack: hlid,
                        start: sv,
                        end: ev,
                        needle: nlid,
                    });
                    return (dst, MirType::Bool);
                }

                let (lv, lty) = self.lower_expr(lhs);
                let (rv, rty) = self.lower_expr(rhs);
                if lty == MirType::Str
                    && rty == MirType::Str
                    && matches!(op, BinaryOp::Eq | BinaryOp::Ne)
                {
                    let eq_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(eq_v),
                        callee: "str_eq".to_string(),
                        args: vec![lv, rv],
                    });
                    let z = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(z, 0));
                    let cmp = self.new_vreg(MirType::Bool);
                    let mop = if *op == BinaryOp::Eq {
                        MirBinOp::Ne
                    } else {
                        MirBinOp::Eq
                    };
                    self.push_inst(MirInst::BinOp(cmp, mop, eq_v, z));
                    return (cmp, MirType::Bool);
                }
                let is_float = lty == MirType::F64 || rty == MirType::F64;
                let is_unsigned = !is_float && (lty == MirType::U64 || rty == MirType::U64);
                let int_ty = if is_unsigned {
                    MirType::U64
                } else {
                    MirType::I64
                };
                let (mop, out_ty) = match op {
                    BinaryOp::Add if is_float => (MirBinOp::FAdd, MirType::F64),
                    BinaryOp::Sub if is_float => (MirBinOp::FSub, MirType::F64),
                    BinaryOp::Mul if is_float => (MirBinOp::FMul, MirType::F64),
                    BinaryOp::Div if is_float => (MirBinOp::FDiv, MirType::F64),
                    BinaryOp::Add => (MirBinOp::IAdd, int_ty),
                    BinaryOp::Sub => (MirBinOp::ISub, int_ty),
                    BinaryOp::Mul => (MirBinOp::IMul, int_ty),
                    BinaryOp::Div if is_unsigned => (MirBinOp::UDiv, MirType::U64),
                    BinaryOp::Rem if is_unsigned => (MirBinOp::URem, MirType::U64),
                    BinaryOp::Div => (MirBinOp::IDiv, MirType::I64),
                    BinaryOp::Rem => (MirBinOp::IRem, MirType::I64),
                    BinaryOp::Eq if is_float => (MirBinOp::FEq, MirType::Bool),
                    BinaryOp::Ne if is_float => (MirBinOp::FNe, MirType::Bool),
                    BinaryOp::Lt if is_float => (MirBinOp::FLt, MirType::Bool),
                    BinaryOp::Le if is_float => (MirBinOp::FLe, MirType::Bool),
                    BinaryOp::Gt if is_float => (MirBinOp::FGt, MirType::Bool),
                    BinaryOp::Ge if is_float => (MirBinOp::FGe, MirType::Bool),
                    BinaryOp::Eq => (MirBinOp::Eq, MirType::Bool),
                    BinaryOp::Ne => (MirBinOp::Ne, MirType::Bool),
                    BinaryOp::Lt if is_unsigned => (MirBinOp::ULt, MirType::Bool),
                    BinaryOp::Le if is_unsigned => (MirBinOp::ULe, MirType::Bool),
                    BinaryOp::Gt if is_unsigned => (MirBinOp::UGt, MirType::Bool),
                    BinaryOp::Ge if is_unsigned => (MirBinOp::UGe, MirType::Bool),
                    BinaryOp::Lt => (MirBinOp::Lt, MirType::Bool),
                    BinaryOp::Le => (MirBinOp::Le, MirType::Bool),
                    BinaryOp::Gt => (MirBinOp::Gt, MirType::Bool),
                    BinaryOp::Ge => (MirBinOp::Ge, MirType::Bool),
                    BinaryOp::And => (MirBinOp::And, MirType::Bool),
                    BinaryOp::Or => (MirBinOp::Or, MirType::Bool),
                    BinaryOp::BitAnd => (MirBinOp::BitAnd, int_ty),
                    BinaryOp::BitOr => (MirBinOp::BitOr, int_ty),
                    BinaryOp::BitXor => (MirBinOp::BitXor, int_ty),
                    BinaryOp::Shl => (MirBinOp::Shl, int_ty),
                    BinaryOp::Shr if is_unsigned => (MirBinOp::UShr, MirType::U64),
                    BinaryOp::Shr => (MirBinOp::Shr, MirType::I64),
                    BinaryOp::Coalesce => unreachable!("handled above"),
                };
                let r = self.new_vreg(out_ty.clone());
                self.push_inst(MirInst::BinOp(r, mop, lv, rv));
                (r, out_ty)
            }
            ExprKind::Call {
                callee,
                type_args,
                args,
            } => {
                if let ExprKind::Ident(fname) = &callee.kind {
                    if matches!(
                        fname.as_str(),
                        "bytebuf_new" | "bytebuf_from_str" | "bytebuf_read_file" | "intarr_new"
                    ) {
                        let (mapped, rty) = match fname.as_str() {
                            "bytebuf_new" => ("buf_new", MirType::ByteBuf),
                            "bytebuf_from_str" => ("buf_from_str", MirType::ByteBuf),
                            "bytebuf_read_file" => ("buf_read_file", MirType::ByteBuf),
                            _ => ("arr_new", MirType::IntArr),
                        };
                        let lowered_args: Vec<VReg> =
                            args.iter().map(|a| self.lower_expr(&a.value).0).collect();
                        let dst = self.new_vreg(rty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: mapped.to_string(),
                            args: lowered_args,
                        });
                        return (dst, rty);
                    }
                    if fname == "assert"
                        && let Some(arg) = args.first()
                    {
                        let (cv, _) = self.lower_expr(&arg.value);
                        self.push_inst(MirInst::Assert {
                            cond: cv,
                            line: i64::from(expr.span.start),
                        });
                        let r = self.new_vreg(MirType::Void);
                        return (r, MirType::Void);
                    }
                    if fname == "assert_eq" && args.len() >= 2 {
                        let (lv, _) = self.lower_expr(&args[0].value);
                        let (rv, _) = self.lower_expr(&args[1].value);
                        self.push_inst(MirInst::AssertEq {
                            lhs: lv,
                            rhs: rv,
                            line: i64::from(expr.span.start),
                        });
                        let r = self.new_vreg(MirType::Void);
                        return (r, MirType::Void);
                    }
                    if matches!(
                        fname.as_str(),
                        "assert_ne"
                            | "assert_gt"
                            | "assert_lt"
                            | "assert_str_eq"
                            | "assert_contains"
                            | "assert_snapshot"
                    ) && args.len() >= 2
                    {
                        let (lv, _) = self.lower_expr(&args[0].value);
                        let (rv, _) = self.lower_expr(&args[1].value);
                        let off_v = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(off_v, i64::from(expr.span.start)));
                        let callee_name = match fname.as_str() {
                            "assert_ne" => "__assert_ne_i64",
                            "assert_gt" => "__assert_gt_i64",
                            "assert_lt" => "__assert_lt_i64",
                            "assert_str_eq" => "__assert_str_eq",
                            "assert_contains" => "__assert_contains",
                            _ => "__assert_snapshot",
                        };
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: callee_name.to_string(),
                            args: vec![lv, rv, off_v],
                        });
                        let r = self.new_vreg(MirType::Void);
                        return (r, MirType::Void);
                    }
                    if (fname == "embed_str" || fname == "embed_file")
                        && args.len() == 1
                        && let ExprKind::Str(rel_path) = &args[0].value.kind
                    {
                        let embedded = read_confined_embed_bytes(rel_path)
                            .and_then(|b| String::from_utf8(b).ok())
                            .unwrap_or_default();
                        let r = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::ConstStr(r, embedded));
                        return (r, MirType::Str);
                    }
                    if fname == "embed_asset"
                        && args.len() == 1
                        && let ExprKind::Str(rel_path) = &args[0].value.kind
                    {
                        let (mime, etag, raw, gzip, brotli) = compile_time_embed_asset(rel_path);
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstAsset {
                            dst: r,
                            path: rel_path.clone(),
                            mime,
                            etag,
                            raw,
                            gzip,
                            brotli,
                        });
                        return (r, MirType::I64);
                    }
                    if fname == "embed_wasm"
                        && args.len() == 1
                        && let ExprKind::Str(rel_path) = &args[0].value.kind
                    {
                        let (mime, etag, raw, gzip, brotli) = compile_time_embed_wasm(rel_path);
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstAsset {
                            dst: r,
                            path: rel_path.clone(),
                            mime,
                            etag,
                            raw,
                            gzip,
                            brotli,
                        });
                        return (r, MirType::I64);
                    }
                    if fname == "stdout_write"
                        && args.len() == 1
                        && let ExprKind::FStr(parts) = &args[0].value.kind
                        && !parts.is_empty()
                    {
                        // Stream `stdout_write(f"...")` straight through thread-local `StrBuf`
                        // into buffered stdout with ZERO `STR_SLAB` allocations!
                        self.lower_fstr_into_sbuf(parts);
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "sbuf_write_stdout".to_string(),
                            args: Vec::new(),
                        });
                        return (dst, MirType::I64);
                    }
                    if fname == "f64"
                        && let Some(arg) = args.first()
                    {
                        let (av, aty) = self.lower_expr(&arg.value);
                        if aty == MirType::F64 {
                            return (av, MirType::F64);
                        }
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::CastIntToFloat(r, av));
                        return (r, MirType::F64);
                    }
                    if matches!(fname.as_str(), "u64" | "i64" | "usize" | "i32" | "u32")
                        && let Some(arg) = args.first()
                    {
                        let target_ty = if matches!(fname.as_str(), "u64" | "usize" | "u32") {
                            MirType::U64
                        } else {
                            MirType::I64
                        };
                        let (av, aty) = self.lower_expr(&arg.value);
                        if aty == MirType::F64 {
                            let r = self.new_vreg(target_ty.clone());
                            self.push_inst(MirInst::CastFloatToInt(r, av));
                            return (r, target_ty);
                        }
                        return (av, target_ty);
                    }
                    if matches!(fname.as_str(), "Some" | "Ok" | "Err") {
                        let (ename, tag) = match fname.as_str() {
                            "Some" => ("Option", 0i64),
                            "Ok" => ("Result", 0i64),
                            _ => ("Result", 1i64),
                        };
                        let tv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(tv, tag));
                        let mut call_args = vec![tv];
                        for i in 0..3 {
                            if let Some(a) = args.get(i) {
                                self.mark_escaped_expr(&a.value);
                                let (av, aty) = self.lower_expr(&a.value);
                                if matches!(aty, MirType::F64 | MirType::F32) {
                                    let bits = self.new_vreg(MirType::I64);
                                    self.push_inst(MirInst::F64ToBits(bits, av));
                                    call_args.push(bits);
                                } else {
                                    call_args.push(av);
                                }
                            } else {
                                let z = self.new_vreg(MirType::I64);
                                self.push_inst(MirInst::ConstInt(z, 0));
                                call_args.push(z);
                            }
                        }
                        let ty = MirType::Enum(ename.to_string());
                        let dst = self.new_vreg(ty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "__enum_make".to_string(),
                            args: call_args,
                        });
                        return (dst, ty);
                    }
                    if fname == "arr_as_mut_slice"
                        && let Some(arg) = args.first()
                    {
                        let (av, _) = self.lower_expr(&arg.value);
                        let ty = MirType::Slice(Box::new(MirType::I64));
                        let r = self.new_vreg(ty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "arr_as_slice".to_string(),
                            args: vec![av],
                        });
                        return (r, ty);
                    }
                    if fname == "buf_as_mut_slice"
                        && let Some(arg) = args.first()
                    {
                        let (av, _) = self.lower_expr(&arg.value);
                        let ty = MirType::Slice(Box::new(MirType::U8));
                        let r = self.new_vreg(ty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "buf_as_slice".to_string(),
                            args: vec![av],
                        });
                        return (r, ty);
                    }
                    if fname == "f64_to_bits"
                        && let Some(arg) = args.first()
                    {
                        let (av, aty) = self.lower_expr(&arg.value);
                        let fv = if aty == MirType::F64 {
                            av
                        } else {
                            let c = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::CastIntToFloat(c, av));
                            c
                        };
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::F64ToBits(r, fv));
                        return (r, MirType::I64);
                    }
                    if fname == "f64_from_bits"
                        && let Some(arg) = args.first()
                    {
                        let (av, _) = self.lower_expr(&arg.value);
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, av));
                        return (r, MirType::F64);
                    }
                    if fname == "str_to_i64" && args.len() == 1 {
                        let (sv, _) = self.lower_expr(&args[0].value);
                        let defv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(defv, 0));
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "str_to_i64".to_string(),
                            args: vec![sv, defv],
                        });
                        return (r, MirType::I64);
                    }
                    if fname == "json_get_f64" && args.len() == 3 {
                        let (jv, _) = self.lower_expr(&args[0].value);
                        let (kv, _) = self.lower_expr(&args[1].value);
                        let (dv, dty) = self.lower_expr(&args[2].value);
                        let fv = if dty == MirType::F64 {
                            dv
                        } else {
                            let c = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::CastIntToFloat(c, dv));
                            c
                        };
                        let dbits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::F64ToBits(dbits, fv));
                        let rbits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(rbits),
                            callee: "json_get_f64_bits".to_string(),
                            args: vec![jv, kv, dbits],
                        });
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, rbits));
                        return (r, MirType::F64);
                    }
                    if fname == "parquet_writer_push_f64" && args.len() == 3 {
                        let (wv, _) = self.lower_expr(&args[0].value);
                        let (cv, _) = self.lower_expr(&args[1].value);
                        let (vv, vty) = self.lower_expr(&args[2].value);
                        let fv = if vty == MirType::F64 {
                            vv
                        } else {
                            let c = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::CastIntToFloat(c, vv));
                            c
                        };
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::F64ToBits(bits, fv));
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "parquet_writer_push_f64_bits".to_string(),
                            args: vec![wv, cv, bits],
                        });
                        return (r, MirType::I64);
                    }
                    if fname == "sqlite_bind_f64" && args.len() == 3 {
                        let (sv, _) = self.lower_expr(&args[0].value);
                        let (iv, _) = self.lower_expr(&args[1].value);
                        let (vv, vty) = self.lower_expr(&args[2].value);
                        let fv = if vty == MirType::F64 {
                            vv
                        } else {
                            let c = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::CastIntToFloat(c, vv));
                            c
                        };
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::F64ToBits(bits, fv));
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "sqlite_bind_f64_bits".to_string(),
                            args: vec![sv, iv, bits],
                        });
                        return (r, MirType::I64);
                    }
                    if fname == "sqlite_col_f64" && args.len() == 2 {
                        let (sv, _) = self.lower_expr(&args[0].value);
                        let (iv, _) = self.lower_expr(&args[1].value);
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(bits),
                            callee: "sqlite_col_f64_bits".to_string(),
                            args: vec![sv, iv],
                        });
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, bits));
                        return (r, MirType::F64);
                    }
                    if fname == "arr_dot_f64_range" && args.len() == 5 {
                        let (av, _) = self.lower_expr(&args[0].value);
                        let (ao, _) = self.lower_expr(&args[1].value);
                        let (bv, _) = self.lower_expr(&args[2].value);
                        let (bo, _) = self.lower_expr(&args[3].value);
                        let (lv, _) = self.lower_expr(&args[4].value);
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(bits),
                            callee: "arr_dot_f64_range_bits".to_string(),
                            args: vec![av, ao, bv, bo, lv],
                        });
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, bits));
                        return (r, MirType::F64);
                    }
                    if fname == "buf_parse_f64_range" && args.len() >= 3 {
                        let (bv, _) = self.lower_expr(&args[0].value);
                        let (ov, _) = self.lower_expr(&args[1].value);
                        let (lv, _) = self.lower_expr(&args[2].value);
                        let def_bits = if let Some(arg3) = args.get(3) {
                            let (dv, dty) = self.lower_expr(&arg3.value);
                            let dfv = if dty == MirType::F64 {
                                dv
                            } else {
                                let c = self.new_vreg(MirType::F64);
                                self.push_inst(MirInst::CastIntToFloat(c, dv));
                                c
                            };
                            let b = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::F64ToBits(b, dfv));
                            b
                        } else {
                            let z = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(z, 0));
                            z
                        };
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(bits),
                            callee: "buf_parse_f64_range_bits".to_string(),
                            args: vec![bv, ov, lv, def_bits],
                        });
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, bits));
                        return (r, MirType::F64);
                    }
                    if fname == "buf_push_f64" && args.len() == 2 {
                        let (bv, _) = self.lower_expr(&args[0].value);
                        let (av, aty) = self.lower_expr(&args[1].value);
                        let fv = if aty == MirType::F64 {
                            av
                        } else {
                            let c = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::CastIntToFloat(c, av));
                            c
                        };
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::F64ToBits(bits, fv));
                        let r = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "buf_push_f64_bits".to_string(),
                            args: vec![bv, bits],
                        });
                        return (r, MirType::I64);
                    }
                    if fname == "str_from_f64"
                        && let Some(arg) = args.first()
                    {
                        let (av, aty) = self.lower_expr(&arg.value);
                        let fv = if aty == MirType::F64 {
                            av
                        } else {
                            let c = self.new_vreg(MirType::F64);
                            self.push_inst(MirInst::CastIntToFloat(c, av));
                            c
                        };
                        let bits = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::F64ToBits(bits, fv));
                        let r = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::Call {
                            dst: Some(r),
                            callee: "str_from_f64_bits".to_string(),
                            args: vec![bits],
                        });
                        return (r, MirType::Str);
                    }
                    if fname == "fn_addr" && args.len() == 1 {
                        let (v, _) = self.lower_expr(&args[0].value);
                        return (v, MirType::I64);
                    }
                    if fname == "df_col_f64" && args.len() == 3 {
                        let (a0, _) = self.lower_expr(&args[0].value);
                        let (a1, _) = self.lower_expr(&args[1].value);
                        let (a2, _) = self.lower_expr(&args[2].value);
                        let raw = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(raw),
                            callee: "df_col_f64_bits".to_string(),
                            args: vec![a0, a1, a2],
                        });
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, raw));
                        return (r, MirType::F64);
                    }
                    if fname == "str_to_f64"
                        && let Some(arg0) = args.first()
                    {
                        let (sv, _) = self.lower_expr(&arg0.value);
                        let def_bits = if let Some(arg1) = args.get(1) {
                            let (dv, dty) = self.lower_expr(&arg1.value);
                            let dfv = if dty == MirType::F64 {
                                dv
                            } else {
                                let c = self.new_vreg(MirType::F64);
                                self.push_inst(MirInst::CastIntToFloat(c, dv));
                                c
                            };
                            let b = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::F64ToBits(b, dfv));
                            b
                        } else {
                            let z = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(z, 0));
                            z
                        };
                        let raw = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(raw),
                            callee: "str_to_f64_bits".to_string(),
                            args: vec![sv, def_bits],
                        });
                        let r = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(r, raw));
                        return (r, MirType::F64);
                    }
                    if matches!(
                        fname.as_str(),
                        "vec_push"
                            | "vec_set"
                            | "map_set"
                            | "skeymap_set"
                            | "smap_set_i64"
                            | "arr_push"
                            | "arr_set"
                            | "buf_push_i64"
                            | "buf_write_u64_le"
                            | "chan_send"
                            | "sync_chan_send"
                    ) {
                        for a in args.iter().skip(1) {
                            self.mark_escaped_expr(&a.value);
                        }
                    }
                    // If a local owned handle (`Map`/`Vec`/`StrMap`/`StrVec`/`ByteBuf`/`IntArr`) is
                    // transferred into a `sink` parameter, mark it escaped so RAII does not double-free.
                    if let Some(fi) = self.env.functions.get(fname).cloned() {
                        for (a, (mode, _, _)) in args.iter().zip(fi.params.iter()) {
                            if *mode == ParamMode::Sink
                                && let ExprKind::Ident(aname) = &a.value.kind
                                && let Some(&lid) = self.name_to_local.get(aname)
                                && self.owned_kind_of_local(lid).is_some()
                            {
                                self.escaped_locals.insert(lid);
                            }
                        }
                    }
                    let (lowered_pairs, inout_writebacks) =
                        self.lower_call_args_with_inout_writeback(args);
                    let lowered_args: Vec<VReg> = lowered_pairs.iter().map(|(v, _)| *v).collect();
                    // Zero-overhead inlined call to a local closure (`let f = |x| ...; f(21)`)
                    if let Some((c_params, c_body)) = self.closures.get(fname).cloned() {
                        let mut saved = Vec::new();
                        for (pname, arg_v) in c_params.iter().zip(lowered_args.iter()) {
                            let prev = self.name_to_local.get(pname).copied();
                            saved.push((pname.clone(), prev));
                            let lid = self.alloc_local(pname, MirType::I64, false, false);
                            self.push_inst(MirInst::StoreLocal(lid, *arg_v));
                        }
                        let res = match &c_body {
                            tektite_syntax::ast::ClosureBody::Expr(e) => self.lower_expr(e),
                            tektite_syntax::ast::ClosureBody::Block(b) => {
                                let (rv, rty) = self.lower_block_value(b);
                                if rty == MirType::Void {
                                    let z = self.new_vreg(MirType::I64);
                                    self.push_inst(MirInst::ConstInt(z, 0));
                                    (z, MirType::I64)
                                } else {
                                    (rv, rty)
                                }
                            }
                        };
                        for (pname, prev) in saved {
                            if let Some(old) = prev {
                                self.name_to_local.insert(pname, old);
                            } else {
                                self.name_to_local.remove(&pname);
                            }
                        }
                        return res;
                    }
                    // Native OS thread spawn (`thread_spawn(|| ...)` or `thread_spawn(fn, arg)`)
                    if fname == "thread_spawn" {
                        if lowered_args.len() == 1 {
                            let is_inline = matches!(&args[0].value.kind, ExprKind::Closure { .. });
                            let own_v = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(own_v, i64::from(is_inline)));
                            let dst = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(dst),
                                callee: "__thread_spawn_closure".to_string(),
                                args: vec![lowered_args[0], own_v],
                            });
                            return (dst, MirType::I64);
                        } else if lowered_args.len() >= 2 {
                            let dst = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(dst),
                                callee: "__thread_spawn_fn".to_string(),
                                args: vec![lowered_args[0], lowered_args[1]],
                            });
                            return (dst, MirType::I64);
                        }
                    }
                    // Explicit closure invocation helpers (`call_closure`, `call_closure1`, `call_closure2`)
                    if matches!(
                        fname.as_str(),
                        "call_closure" | "call_closure1" | "call_closure2"
                    ) && !lowered_args.is_empty()
                    {
                        let n_user = lowered_args.len() - 1;
                        let target = match n_user {
                            0 => "__closure_call0",
                            1 => "__closure_call1",
                            2 => "__closure_call2",
                            _ => "__closure_call3",
                        };
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: target.to_string(),
                            args: lowered_args,
                        });
                        return (dst, MirType::I64);
                    }
                    // Indirect call to a first-class closure value stored in a local/param (`f(x)`)
                    if !self.env.functions.contains_key(fname)
                        && !self.closures.contains_key(fname)
                        && let Some(&lid) = self.name_to_local.get(fname)
                    {
                        let fv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::LoadLocal(fv, lid));
                        let mut call_args = Vec::with_capacity(1 + lowered_args.len());
                        call_args.push(fv);
                        call_args.extend_from_slice(&lowered_args);
                        let target = match lowered_args.len() {
                            0 => "__closure_call0",
                            1 => "__closure_call1",
                            2 => "__closure_call2",
                            _ => "__closure_call3",
                        };
                        let dst = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: target.to_string(),
                            args: call_args,
                        });
                        return (dst, MirType::I64);
                    }
                    // On-demand monomorphization for generic function calls (`fn foo<T>(...)`)
                    if let Some(fi) = self.env.functions.get(fname)
                        && !fi.generic_params.is_empty()
                    {
                        let mut subst: BTreeMap<String, Ty> = BTreeMap::new();
                        let outer_generics: BTreeSet<String> =
                            self.type_subst.keys().cloned().collect();
                        for (gp, ta) in fi.generic_params.iter().zip(type_args.iter()) {
                            let resolved = self
                                .env
                                .resolve_type_with_generics(ta, &outer_generics)
                                .substitute(self.type_subst);
                            subst.insert(gp.clone(), resolved);
                        }
                        for ((_, _, pty), (_, arg_mty)) in
                            fi.params.iter().zip(lowered_pairs.iter())
                        {
                            let approx = mir_to_approx_ty(arg_mty);
                            pty.unify_type_params(&approx, &mut subst);
                        }
                        let suffix = fi
                            .generic_params
                            .iter()
                            .map(|g| {
                                let t = subst.get(g).cloned().unwrap_or(Ty::I64);
                                sanitize_ident(&t.to_string())
                            })
                            .collect::<Vec<_>>()
                            .join("_");
                        let mangled = format!("{fname}__mono_{suffix}");
                        if self.mono_seen.insert(mangled.clone()) {
                            self.mono_queue
                                .push((mangled.clone(), fname.clone(), subst.clone()));
                        }
                        let ret_ty = MirType::from_ty(&fi.ret_ty.substitute(&subst));
                        let dst = if ret_ty == MirType::Void {
                            None
                        } else {
                            Some(self.new_vreg(ret_ty.clone()))
                        };
                        self.push_inst(MirInst::Call {
                            dst,
                            callee: mangled,
                            args: lowered_args,
                        });
                        self.emit_inout_field_writebacks(inout_writebacks);
                        return (dst.unwrap_or_else(|| self.new_vreg(MirType::Void)), ret_ty);
                    }
                    let ret_ty = self
                        .env
                        .functions
                        .get(fname)
                        .map(|fi| MirType::from_ty(&fi.ret_ty))
                        .unwrap_or_else(|| builtin_return_mir_type(fname));
                    let dst = if ret_ty == MirType::Void {
                        None
                    } else {
                        Some(self.new_vreg(ret_ty.clone()))
                    };
                    self.push_inst(MirInst::Call {
                        dst,
                        callee: fname.clone(),
                        args: lowered_args,
                    });
                    self.emit_inout_field_writebacks(inout_writebacks);
                    return (dst.unwrap_or_else(|| self.new_vreg(MirType::Void)), ret_ty);
                }
                let r = self.new_vreg(MirType::Void);
                (r, MirType::Void)
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
                ..
            } => {
                if method == "len"
                    && args.is_empty()
                    && let ExprKind::Ident(name) = &receiver.kind
                    && !self.name_to_local.contains_key(name)
                    && let Some((_, vals)) = self.env.const_arrays.get(name)
                {
                    let r = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(r, vals.len() as i64));
                    return (r, MirType::I64);
                }
                if let ExprKind::Ident(ns) = &receiver.kind
                    && !self.name_to_local.contains_key(ns)
                {
                    let static_ctor = match (ns.as_str(), method.as_str()) {
                        ("ByteBuf", "new") => Some(("buf_new", MirType::ByteBuf)),
                        ("ByteBuf", "from_str") => Some(("buf_from_str", MirType::ByteBuf)),
                        ("ByteBuf", "read_file") => Some(("buf_read_file", MirType::ByteBuf)),
                        ("IntArr", "new") => Some(("arr_new", MirType::IntArr)),
                        ("Vec", "new") => Some(("vec_new", MirType::Vec)),
                        ("Vec", "with_capacity") => Some(("vec_with_capacity", MirType::Vec)),
                        ("Map", "new") => Some(("map_new", MirType::Map)),
                        ("Map", "with_capacity") => Some(("map_with_capacity", MirType::Map)),
                        _ => None,
                    };
                    if let Some((mapped, rty)) = static_ctor {
                        let lowered_args: Vec<VReg> =
                            args.iter().map(|a| self.lower_expr(&a.value).0).collect();
                        let dst = self.new_vreg(rty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: mapped.to_string(),
                            args: lowered_args,
                        });
                        return (dst, rty);
                    }
                }
                if method == "sqrt" && args.is_empty() {
                    let (rv, _) = self.lower_expr(receiver);
                    let dst = self.new_vreg(MirType::F64);
                    self.push_inst(MirInst::Sqrt(dst, rv));
                    return (dst, MirType::F64);
                }
                if method == "abs" && args.is_empty() {
                    let (rv, rty) = self.lower_expr(receiver);
                    if rty == MirType::F64 {
                        let dst = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::Fabs(dst, rv));
                        return (dst, MirType::F64);
                    }
                    // Signed integer `.abs()` lowered via branchless `(x ^ (x >> 63)) - (x >> 63)`
                    let c63 = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(c63, 63));
                    let mask = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::BinOp(mask, MirBinOp::Shr, rv, c63));
                    let xored = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::BinOp(xored, MirBinOp::BitXor, rv, mask));
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::BinOp(dst, MirBinOp::ISub, xored, mask));
                    return (dst, MirType::I64);
                }
                if method == "to_json" && args.is_empty() {
                    let (rv, _) = self.lower_expr(receiver);
                    let key_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstStr(key_v, "value".to_string()));
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "json_kv_i64".to_string(),
                        args: vec![key_v, rv],
                    });
                    return (dst, MirType::I64);
                }
                // `derive(Cli)` struct synthesis: `Args::parse()` / `Args::parse_argv(argv_str)`
                // Supports `cmd(name = ..., version = ..., about = ...)` + per-field
                // `arg(short = ..., env = ..., choices = ..., help = ..., required = true, positional = true, count = true)`.
                if let ExprKind::Ident(sname) = &receiver.kind
                    && let Some(sinfo) = self.env.structs.get(sname).cloned()
                    && matches!(method.as_str(), "parse" | "parse_argv")
                {
                    let cmd_meta = self.struct_cmds.get(sname);
                    let cname = cmd_meta
                        .and_then(|m| m.0.as_deref())
                        .unwrap_or(self.mod_name);
                    let cver = cmd_meta.and_then(|m| m.1.as_deref()).unwrap_or("0.1.0");
                    let cabout = cmd_meta
                        .and_then(|m| m.2.clone())
                        .unwrap_or_else(|| format!("CLI generated from `derive(Cli)` ({sname})"));
                    let app_name = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(app_name, cname.to_string()));
                    let app_ver = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(app_ver, cver.to_string()));
                    let app_about = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(app_about, cabout));
                    let app_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(app_v),
                        callee: "cli_new".to_string(),
                        args: vec![app_name, app_ver, app_about],
                    });

                    let field_decls = self.struct_decls.get(sname).cloned().unwrap_or_default();
                    for (fname, fty, has_default) in &sinfo.fields {
                        let fdecl = field_decls.iter().find(|fd| fd.name == *fname);
                        let cli_attr = fdecl.and_then(|fd| fd.cli_arg.as_ref());
                        let decl_default = fdecl.and_then(|fd| fd.default.as_ref());

                        let name_v = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::ConstStr(name_v, fname.clone()));
                        let short_v = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::ConstStr(
                            short_v,
                            cli_attr.and_then(|a| a.short.clone()).unwrap_or_default(),
                        ));
                        let help_v = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::ConstStr(
                            help_v,
                            cli_attr
                                .and_then(|a| a.help.clone())
                                .unwrap_or_else(|| format!("{fname} ({fty:?})")),
                        ));

                        let is_pos = cli_attr.is_some_and(|a| a.positional);
                        let is_count = cli_attr.is_some_and(|a| a.count);
                        let explicit_req = cli_attr.is_some_and(|a| a.required);
                        let is_required =
                            explicit_req || (!has_default && !matches!(fty, Ty::Bool) && !is_count);

                        if is_pos {
                            let req_v = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(req_v, i64::from(is_required)));
                            self.push_inst(MirInst::Call {
                                dst: None,
                                callee: "cli_pos".to_string(),
                                args: vec![app_v, name_v, help_v, req_v],
                            });
                        } else if is_count {
                            self.push_inst(MirInst::Call {
                                dst: None,
                                callee: "cli_count_flag".to_string(),
                                args: vec![app_v, name_v, short_v, help_v],
                            });
                        } else {
                            match fty {
                                Ty::Bool => {
                                    self.push_inst(MirInst::Call {
                                        dst: None,
                                        callee: "cli_flag".to_string(),
                                        args: vec![app_v, name_v, short_v, help_v],
                                    });
                                }
                                Ty::I8
                                | Ty::I16
                                | Ty::I32
                                | Ty::I64
                                | Ty::U8
                                | Ty::U16
                                | Ty::U32
                                | Ty::U64
                                | Ty::Usize => {
                                    let def_v = if let Some(de) = decl_default {
                                        self.lower_expr(de).0
                                    } else {
                                        let z = self.new_vreg(MirType::I64);
                                        self.push_inst(MirInst::ConstInt(z, 0));
                                        z
                                    };
                                    self.push_inst(MirInst::Call {
                                        dst: None,
                                        callee: "cli_int_opt".to_string(),
                                        args: vec![app_v, name_v, short_v, help_v, def_v],
                                    });
                                    if is_required {
                                        self.push_inst(MirInst::Call {
                                            dst: None,
                                            callee: "cli_required".to_string(),
                                            args: vec![app_v, name_v],
                                        });
                                    }
                                }
                                Ty::Path => {
                                    let def_v = if let Some(de) = decl_default {
                                        self.lower_expr(de).0
                                    } else {
                                        let z = self.new_vreg(MirType::Str);
                                        self.push_inst(MirInst::ConstStr(z, String::new()));
                                        z
                                    };
                                    self.push_inst(MirInst::Call {
                                        dst: None,
                                        callee: "cli_path_opt".to_string(),
                                        args: vec![app_v, name_v, short_v, help_v, def_v],
                                    });
                                    if is_required {
                                        self.push_inst(MirInst::Call {
                                            dst: None,
                                            callee: "cli_required".to_string(),
                                            args: vec![app_v, name_v],
                                        });
                                    }
                                }
                                _ => {
                                    let def_v = if let Some(de) = decl_default {
                                        self.lower_expr(de).0
                                    } else {
                                        let z = self.new_vreg(MirType::Str);
                                        self.push_inst(MirInst::ConstStr(z, String::new()));
                                        z
                                    };
                                    self.push_inst(MirInst::Call {
                                        dst: None,
                                        callee: "cli_opt".to_string(),
                                        args: vec![app_v, name_v, short_v, help_v, def_v],
                                    });
                                    if is_required {
                                        self.push_inst(MirInst::Call {
                                            dst: None,
                                            callee: "cli_required".to_string(),
                                            args: vec![app_v, name_v],
                                        });
                                    }
                                }
                            }
                        }

                        if let Some(env_var) = cli_attr.and_then(|a| a.env.as_ref()) {
                            let ev = self.new_vreg(MirType::Str);
                            self.push_inst(MirInst::ConstStr(ev, env_var.clone()));
                            self.push_inst(MirInst::Call {
                                dst: None,
                                callee: "cli_env".to_string(),
                                args: vec![app_v, name_v, ev],
                            });
                        }
                        if let Some(choices_csv) = cli_attr.and_then(|a| a.choices.as_ref()) {
                            let cv = self.new_vreg(MirType::Str);
                            self.push_inst(MirInst::ConstStr(cv, choices_csv.clone()));
                            self.push_inst(MirInst::Call {
                                dst: None,
                                callee: "cli_choices".to_string(),
                                args: vec![app_v, name_v, cv],
                            });
                        }
                    }

                    let m_v = self.new_vreg(MirType::I64);
                    if method == "parse_argv" {
                        let argv_v = if let Some(a0) = args.first() {
                            self.lower_expr(&a0.value).0
                        } else {
                            let e = self.new_vreg(MirType::Str);
                            self.push_inst(MirInst::ConstStr(e, String::new()));
                            e
                        };
                        self.push_inst(MirInst::Call {
                            dst: Some(m_v),
                            callee: "cli_parse_argv".to_string(),
                            args: vec![app_v, argv_v],
                        });
                    } else {
                        self.push_inst(MirInst::Call {
                            dst: Some(m_v),
                            callee: "cli_parse_or_exit".to_string(),
                            args: vec![app_v],
                        });
                    }

                    let nf = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(nf, sinfo.fields.len() as i64));
                    let sty = MirType::Struct(sname.clone());
                    let obj = self.new_vreg(sty.clone());
                    self.push_inst(MirInst::Call {
                        dst: Some(obj),
                        callee: "__obj_new".to_string(),
                        args: vec![nf],
                    });
                    for (idx, (fname, fty, _)) in sinfo.fields.iter().enumerate() {
                        let k = self.new_vreg(MirType::Str);
                        self.push_inst(MirInst::ConstStr(k, fname.clone()));
                        let (callee, rty) = match fty {
                            Ty::Bool => ("cli_has", MirType::Bool),
                            Ty::I8
                            | Ty::I16
                            | Ty::I32
                            | Ty::I64
                            | Ty::U8
                            | Ty::U16
                            | Ty::U32
                            | Ty::U64
                            | Ty::Usize => ("cli_get_int", MirType::I64),
                            _ => ("cli_get", MirType::Str),
                        };
                        let fv = self.new_vreg(rty);
                        self.push_inst(MirInst::Call {
                            dst: Some(fv),
                            callee: callee.to_string(),
                            args: vec![m_v, k],
                        });
                        let idx_v = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(idx_v, idx as i64));
                        self.push_inst(MirInst::Call {
                            dst: None,
                            callee: "__obj_set".to_string(),
                            args: vec![obj, idx_v, fv],
                        });
                    }
                    return (obj, sty);
                }
                // Enum payload variant constructor `Enum::Variant(a, b)` or `Enum.Variant(a, b)`
                if let ExprKind::Ident(ename) = &receiver.kind
                    && let Some(tag) = self.lookup_enum_tag(&[ename.clone(), method.clone()])
                {
                    if self.env.enum_has_payload.contains(ename) {
                        let tv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(tv, tag));
                        let mut call_args = vec![tv];
                        for i in 0..3 {
                            if let Some(a) = args.get(i) {
                                self.mark_escaped_expr(&a.value);
                                let (av, aty) = self.lower_expr(&a.value);
                                if matches!(aty, MirType::F64 | MirType::F32) {
                                    let bits = self.new_vreg(MirType::I64);
                                    self.push_inst(MirInst::F64ToBits(bits, av));
                                    call_args.push(bits);
                                } else {
                                    call_args.push(av);
                                }
                            } else {
                                let z = self.new_vreg(MirType::I64);
                                self.push_inst(MirInst::ConstInt(z, 0));
                                call_args.push(z);
                            }
                        }
                        let ety = MirType::Enum(ename.clone());
                        let dst = self.new_vreg(ety.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(dst),
                            callee: "__enum_make".to_string(),
                            args: call_args,
                        });
                        return (dst, ety);
                    }
                    let ety = MirType::Enum(ename.clone());
                    let r = self.new_vreg(ety.clone());
                    self.push_inst(MirInst::ConstInt(r, tag));
                    return (r, ety);
                }
                // Compile-time zero-overhead static dispatch for `with Effect = Handler { Effect.op(...) }`
                if let ExprKind::Ident(ns) = &receiver.kind
                    && let Some((_, hname)) =
                        self.effect_handlers.iter().rev().find(|(eff, _)| eff == ns)
                {
                    let hname = hname.clone();
                    let resolved_fn = [format!("{hname}__{method}"), format!("{hname}_{method}")]
                        .into_iter()
                        .find(|cand| self.env.functions.contains_key(cand));
                    if let Some(target_name) = resolved_fn {
                        let call_args: Vec<VReg> =
                            args.iter().map(|a| self.lower_expr(&a.value).0).collect();
                        let ret_ty = self
                            .env
                            .functions
                            .get(&target_name)
                            .map_or(MirType::I64, |fi| MirType::from_ty(&fi.ret_ty));
                        let dst = if ret_ty == MirType::Void {
                            None
                        } else {
                            Some(self.new_vreg(ret_ty.clone()))
                        };
                        self.push_inst(MirInst::Call {
                            dst,
                            callee: target_name,
                            args: call_args,
                        });
                        return (dst.unwrap_or_else(|| self.new_vreg(MirType::Void)), ret_ty);
                    }
                }
                // Qualified module function call `mod_name::pub_fn(args...)`
                if let ExprKind::Ident(ns) = &receiver.kind
                    && !self.name_to_local.contains_key(ns)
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
                    && let Some(target_name) = self
                        .env
                        .functions
                        .get(&format!("{ns}__{method}"))
                        .map(|_| format!("{ns}__{method}"))
                        .or_else(|| self.env.functions.get(method).map(|_| method.clone()))
                {
                    if let Some(fi) = self.env.functions.get(&target_name).cloned() {
                        for (a, (mode, _, _)) in args.iter().zip(fi.params.iter()) {
                            if *mode == ParamMode::Sink
                                && let ExprKind::Ident(aname) = &a.value.kind
                                && let Some(&lid) = self.name_to_local.get(aname)
                                && self.owned_kind_of_local(lid).is_some()
                            {
                                self.escaped_locals.insert(lid);
                            }
                        }
                    }
                    let (lowered_pairs, inout_writebacks) =
                        self.lower_call_args_with_inout_writeback(args);
                    let call_args: Vec<VReg> = lowered_pairs.iter().map(|(v, _)| *v).collect();
                    let ret_ty = self
                        .env
                        .functions
                        .get(&target_name)
                        .map_or(MirType::I64, |fi| MirType::from_ty(&fi.ret_ty));
                    let dst = if ret_ty == MirType::Void {
                        None
                    } else {
                        Some(self.new_vreg(ret_ty.clone()))
                    };
                    self.push_inst(MirInst::Call {
                        dst,
                        callee: target_name,
                        args: call_args,
                    });
                    self.emit_inout_field_writebacks(inout_writebacks);
                    return (dst.unwrap_or_else(|| self.new_vreg(MirType::Void)), ret_ty);
                }
                // `BitStruct.view(buf)` zero-copy view!
                if let ExprKind::Ident(bs_name) = &receiver.kind
                    && method == "view"
                    && self.env.bitstructs.contains_key(bs_name)
                    && let Some(first) = args.first()
                    && let ExprKind::Ident(buf_name) = &first.value.kind
                    && let Some(&slice_lid) = self.name_to_local.get(buf_name)
                {
                    let ty = MirType::BitStruct(bs_name.clone());
                    let dst = self.new_vreg(ty.clone());
                    self.push_inst(MirInst::BitStructView {
                        dst,
                        slice: slice_lid,
                        struct_name: bs_name.clone(),
                    });
                    return (dst, ty);
                }
                if let ExprKind::Ident(ns) = &receiver.kind {
                    match (ns.as_str(), method.as_str()) {
                        ("Clock", "now_ns") => {
                            let dst = self.new_vreg(MirType::U64);
                            self.push_inst(MirInst::ClockNow(dst));
                            return (dst, MirType::U64);
                        }
                        ("Clock", "sleep_ns") => {
                            if let Some(first) = args.first() {
                                let (dv, _) = self.lower_expr(&first.value);
                                self.push_inst(MirInst::ClockSleep(dv));
                            }
                            let r = self.new_vreg(MirType::Void);
                            return (r, MirType::Void);
                        }
                        ("Rand", "next_u64") => {
                            let dst = self.new_vreg(MirType::U64);
                            self.push_inst(MirInst::RandNext(dst));
                            return (dst, MirType::U64);
                        }
                        ("Trace", "begin_span") => {
                            let name = args
                                .first()
                                .and_then(|a| match &a.value.kind {
                                    ExprKind::Str(s) => Some(s.clone()),
                                    _ => None,
                                })
                                .unwrap_or_else(|| "span".to_string());
                            let dst = self.new_vreg(MirType::U64);
                            self.push_inst(MirInst::TraceBegin(dst, name));
                            return (dst, MirType::U64);
                        }
                        ("Trace", "end_span") => {
                            self.push_inst(MirInst::TraceEnd("span".to_string()));
                            let r = self.new_vreg(MirType::Void);
                            return (r, MirType::Void);
                        }
                        ("Stdout", "writeln") => {
                            if let Some(first) = args.first() {
                                match &first.value.kind {
                                    ExprKind::Str(s) => {
                                        self.push_inst(MirInst::PrintStr(s.clone()));
                                    }
                                    _ => {
                                        let (av, aty) = self.lower_expr(&first.value);
                                        if aty == MirType::F64 {
                                            self.push_inst(MirInst::PrintFloat(av));
                                        } else {
                                            self.push_inst(MirInst::PrintInt(av));
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // Static zero-cost dispatch for `impl [Trait for] Struct { fn method(self, ...) }`
                let (rv, rty) = self.lower_expr(receiver);
                if let MirType::Struct(sname) = &rty {
                    let mangled = format!("{sname}__{method}");
                    if let Some(fi) = self.env.functions.get(&mangled) {
                        let mut call_args = vec![rv];
                        for a in args {
                            call_args.push(self.lower_expr(&a.value).0);
                        }
                        let ret_ty = MirType::from_ty(&fi.ret_ty);
                        let dst = if ret_ty == MirType::Void {
                            None
                        } else {
                            Some(self.new_vreg(ret_ty.clone()))
                        };
                        self.push_inst(MirInst::Call {
                            dst,
                            callee: mangled,
                            args: call_args,
                        });
                        return (dst.unwrap_or_else(|| self.new_vreg(MirType::Void)), ret_ty);
                    }
                }
                // Ergonomic stdlib method syntax on Str / Vec / Map / Bytes / Option / Result!
                // Never hijack `mod.fn(...)` calls where `mod` is an imported module namespace
                // (not a local/const) and `fn` is a declared user/stdlib function.
                let is_module_call = matches!(
                    &receiver.kind,
                    ExprKind::Ident(m)
                        if !self.name_to_local.contains_key(m)
                            && !self.env.const_scalars.contains_key(m)
                            && !self.env.const_strs.contains_key(m)
                            && self.env.functions.contains_key(method.as_str())
                );
                if !is_module_call
                    && let Some((res_v, mut res_ty)) =
                        self.lower_stdlib_method(receiver, rv, &rty, method, args)
                {
                    if matches!(&rty, MirType::Enum(e) if e == "Option" || e == "Result") {
                        if matches!(method.as_str(), "unwrap" | "unwrap_or" | "unwrap_err")
                            && let Some(full_ty) = self.infer_expr_full_ty(expr)
                        {
                            let concrete = MirType::from_ty(&full_ty);
                            if concrete != MirType::Void {
                                res_ty = concrete;
                            }
                        }
                        if !matches!(&receiver.kind, ExprKind::Ident(_)) {
                            let kv = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(kv, 5));
                            let dd = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::Call {
                                dst: Some(dd),
                                callee: "__drop_handle".to_string(),
                                args: vec![kv, rv],
                            });
                        }
                    }
                    if let ExprKind::Ident(rname) = &receiver.kind
                        && let Some(&rlid) = self.name_to_local.get(rname)
                    {
                        if rty == MirType::Vec
                            && matches!(method.as_str(), "get" | "pop")
                            && let Some(et) = self.vec_elem_tys.get(&rlid)
                        {
                            res_ty = et.clone();
                        } else if rty == MirType::Map
                            && method == "get"
                            && let Some(vt) = self.map_val_tys.get(&rlid)
                        {
                            res_ty = vt.clone();
                        }
                    }
                    return (res_v, res_ty);
                }
                let r = self.new_vreg(MirType::Void);
                (r, MirType::Void)
            }
            ExprKind::StructLit { name, fields } => {
                if self.is_export && self.env.structs.get(name).is_some_and(|s| s.is_repr_c) {
                    let mut field_vals = Vec::new();
                    for (fname, fexpr) in fields {
                        let (fv, _) = self.lower_expr(fexpr);
                        field_vals.push((fname.clone(), fv));
                    }
                    let ty = MirType::Struct(name.clone());
                    let r = self.new_vreg(ty.clone());
                    self.push_inst(MirInst::StructConstruct {
                        dst: r,
                        struct_name: name.clone(),
                        fields: field_vals,
                    });
                    return (r, ty);
                }
                let nfields = self
                    .env
                    .structs
                    .get(name)
                    .map_or(fields.len(), |s| s.fields.len());
                let n_v = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(n_v, nfields as i64));
                let ty = MirType::Struct(name.clone());
                let obj_v = self.new_vreg(ty.clone());
                self.push_inst(MirInst::Call {
                    dst: Some(obj_v),
                    callee: "__obj_new".to_string(),
                    args: vec![n_v],
                });
                for (pos, (fname, fexpr)) in fields.iter().enumerate() {
                    self.mark_escaped_expr(fexpr);
                    let fidx = self
                        .env
                        .structs
                        .get(name)
                        .and_then(|s| s.fields.iter().position(|(n, _, _)| n == fname))
                        .unwrap_or(pos);
                    let (fv, fty) = self.lower_expr(fexpr);
                    let slot_v = self.bitcast_to_i64_slot(fv, &fty);
                    let idx_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(idx_v, fidx as i64));
                    let tmp = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(tmp),
                        callee: "__obj_set".to_string(),
                        args: vec![obj_v, idx_v, slot_v],
                    });
                }
                (obj_v, ty)
            }
            ExprKind::Array(elems) => {
                // Lower `[e0, e1, ...]` directly into a native heap `Vec<T>` handle!
                let vec_v = self.new_vreg(MirType::Vec);
                self.push_inst(MirInst::Call {
                    dst: Some(vec_v),
                    callee: "vec_new".to_string(),
                    args: Vec::new(),
                });
                for elem in elems {
                    self.mark_escaped_expr(elem);
                    let (ev, ety) = self.lower_expr(elem);
                    let slot_v = self.persist_for_container_slot(ev, &ety);
                    self.push_inst(MirInst::Call {
                        dst: None,
                        callee: "vec_push".to_string(),
                        args: vec![vec_v, slot_v],
                    });
                }
                (vec_v, MirType::Vec)
            }
            ExprKind::Try(inner) => {
                // `?` error propagation: supports both typed `Result<T, E>` (tag 0=Ok, 1=Err)
                // AND legacy integer error codes (`val < 0`), executing `defer` + RAII drops!
                let (val, ty) = self.lower_expr(inner);
                if matches!(&ty, MirType::Enum(e) if e == "Result") {
                    let tag_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(tag_v),
                        callee: "__enum_tag".to_string(),
                        args: vec![val],
                    });
                    let zero = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(zero, 0));
                    let is_err = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(is_err, MirBinOp::Ne, tag_v, zero));
                    let err_bb = self.new_block();
                    let ok_bb = self.new_block();
                    self.set_term(Terminator::Branch {
                        cond: is_err,
                        then_bb: err_bb,
                        else_bb: ok_bb,
                    });
                    self.cur_bb = err_bb;
                    let skip_err_lid = if let ExprKind::Ident(name) = &inner.kind {
                        self.name_to_local.get(name).copied()
                    } else {
                        None
                    };
                    self.emit_defers();
                    self.emit_all_raii_drops_except(skip_err_lid);
                    self.set_term(Terminator::Return(Some(val)));
                    self.cur_bb = ok_bb;
                    let ok_mir_ty = self
                        .infer_expr_full_ty(expr)
                        .map(|t| MirType::from_ty(&t))
                        .unwrap_or(MirType::I64);
                    let ok_val = if matches!(ok_mir_ty, MirType::F64 | MirType::F32) {
                        let raw = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(raw),
                            callee: "__enum_field".to_string(),
                            args: vec![val, zero],
                        });
                        let fval = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(fval, raw));
                        fval
                    } else {
                        let ok_val = self.new_vreg(ok_mir_ty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(ok_val),
                            callee: "__enum_field".to_string(),
                            args: vec![val, zero],
                        });
                        ok_val
                    };
                    if !matches!(&inner.kind, ExprKind::Ident(_)) {
                        let kv = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(kv, 5));
                        let dd = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(dd),
                            callee: "__drop_handle".to_string(),
                            args: vec![kv, val],
                        });
                    }
                    return (ok_val, ok_mir_ty);
                }
                let zero = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(zero, 0));
                let is_err = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(is_err, MirBinOp::Lt, val, zero));
                let err_bb = self.new_block();
                let ok_bb = self.new_block();
                self.set_term(Terminator::Branch {
                    cond: is_err,
                    then_bb: err_bb,
                    else_bb: ok_bb,
                });
                self.cur_bb = err_bb;
                self.emit_defers();
                self.emit_all_raii_drops();
                self.set_term(Terminator::Return(Some(val)));
                self.cur_bb = ok_bb;
                (val, ty)
            }
            ExprKind::Unwrap(inner) => self.lower_expr(inner),
            ExprKind::Catch {
                expr,
                binding,
                handler,
            } => {
                let (val, ty) = self.lower_expr(expr);
                let res_lid = self.alloc_local("__catch_res", ty.clone(), true, false);
                self.push_inst(MirInst::StoreLocal(res_lid, val));
                let zero = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(zero, 0));
                let is_err = self.new_vreg(MirType::Bool);
                self.push_inst(MirInst::BinOp(is_err, MirBinOp::Lt, val, zero));
                let err_bb = self.new_block();
                let merge_bb = self.new_block();
                self.set_term(Terminator::Branch {
                    cond: is_err,
                    then_bb: err_bb,
                    else_bb: merge_bb,
                });
                self.cur_bb = err_bb;
                if let Some(bname) = binding {
                    let blid = self.alloc_local(bname, MirType::I64, false, false);
                    self.push_inst(MirInst::StoreLocal(blid, val));
                }
                match handler {
                    tektite_syntax::ast::CatchHandler::Expr(e) => {
                        let (hv, _) = self.lower_expr(e);
                        self.push_inst(MirInst::StoreLocal(res_lid, hv));
                    }
                    tektite_syntax::ast::CatchHandler::Block(b) => {
                        self.lower_block(b);
                    }
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }
                self.cur_bb = merge_bb;
                let out = self.new_vreg(ty.clone());
                self.push_inst(MirInst::LoadLocal(out, res_lid));
                (out, ty)
            }
            ExprKind::Block(blk) => self.lower_block_value(blk),
            ExprKind::If {
                cond,
                then_block,
                else_block,
            } => {
                let (cv, _) = self.lower_expr(cond);
                let then_bb = self.new_block();
                let else_bb = self.new_block();
                let merge_bb = self.new_block();
                let res_lid = self.alloc_local("__if_expr", MirType::I64, true, false);
                self.set_term(Terminator::Branch {
                    cond: cv,
                    then_bb,
                    else_bb,
                });

                self.cur_bb = then_bb;
                let (tv, tty) = self.lower_block_value(then_block);
                if tty != MirType::Void {
                    self.locals[res_lid.0 as usize].ty = tty.clone();
                    self.push_inst(MirInst::StoreLocal(res_lid, tv));
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }

                self.cur_bb = else_bb;
                let (ev, ety) = self.lower_block_value(else_block);
                if ety != MirType::Void {
                    if tty == MirType::Void {
                        self.locals[res_lid.0 as usize].ty = ety.clone();
                    }
                    self.push_inst(MirInst::StoreLocal(res_lid, ev));
                }
                if matches!(
                    self.blocks[self.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    self.set_term(Terminator::Jump(merge_bb));
                }

                self.cur_bb = merge_bb;
                let final_ty = self.locals[res_lid.0 as usize].ty.clone();
                let out = self.new_vreg(final_ty.clone());
                self.push_inst(MirInst::LoadLocal(out, res_lid));
                (out, final_ty)
            }
            ExprKind::Match { scrutinee, arms } => self.lower_match(scrutinee, arms, true),
            ExprKind::Closure { params, body } => self.materialize_closure(params, body),
            _ => {
                let r = self.new_vreg(MirType::Void);
                (r, MirType::Void)
            }
        }
    }

    /// Closure-convert a capturing closure (`|a, b| ...`) into a lifted top-level `MirFunction`
    /// `__tk_closure_<id>(__env: i64, a: i64, b: i64) -> i64` plus a runtime closure handle
    /// carrying all captured outer locals!
    fn materialize_closure(
        &mut self,
        params: &[String],
        body: &tektite_syntax::ast::ClosureBody,
    ) -> (VReg, MirType) {
        let mut bound: BTreeSet<String> = params.iter().cloned().collect();
        let mut free_names: Vec<String> = Vec::new();
        let mut seen_free: BTreeSet<String> = BTreeSet::new();
        match body {
            tektite_syntax::ast::ClosureBody::Expr(e) => {
                collect_free_idents_expr(
                    e,
                    &bound,
                    &self.name_to_local,
                    &mut seen_free,
                    &mut free_names,
                );
            }
            tektite_syntax::ast::ClosureBody::Block(b) => {
                collect_free_idents_block(
                    b,
                    &mut bound,
                    &self.name_to_local,
                    &mut seen_free,
                    &mut free_names,
                );
            }
        }
        let captures: Vec<(String, LocalId, MirType)> = free_names
            .into_iter()
            .filter_map(|n| {
                let &lid = self.name_to_local.get(&n)?;
                let ty = self.locals[lid.0 as usize].ty.clone();
                Some((n, lid, ty))
            })
            .collect();

        let cid = *self.closure_counter;
        *self.closure_counter += 1;
        let cname = format!("__tk_closure_{cid}");

        // Build the lifted closure MirFunction
        let mut sub = MirBuilder {
            env: self.env,
            mod_name: self.mod_name,
            struct_decls: self.struct_decls,
            struct_cmds: self.struct_cmds,
            type_subst: self.type_subst,
            mono_queue: self.mono_queue,
            mono_seen: self.mono_seen,
            lifted_closures: self.lifted_closures,
            closure_counter: self.closure_counter,
            locals: Vec::new(),
            name_to_local: BTreeMap::new(),
            vec_elem_tys: BTreeMap::new(),
            map_key_tys: BTreeMap::new(),
            map_val_tys: BTreeMap::new(),
            local_full_tys: BTreeMap::new(),
            vreg_types: BTreeMap::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                insts: Vec::new(),
                term: Terminator::Return(None),
            }],
            cur_bb: BlockId(0),
            next_vreg: 0,
            elided_bounds_spans: BTreeSet::new(),
            cow_decisions: Vec::new(),
            has_loop: false,
            loop_stack: Vec::new(),
            defer_stack: Vec::new(),
            closures: BTreeMap::new(),
            instrument: false,
            is_export: false,
            drop_scopes: Vec::new(),
            escaped_locals: BTreeSet::new(),
            effect_handlers: self.effect_handlers.clone(),
            active_effect_tags: Vec::new(),
        };

        let mut mir_params = Vec::with_capacity(1 + params.len());
        let env_lid = sub.alloc_local("__env", MirType::I64, false, false);
        mir_params.push(MirParam {
            local: env_lid,
            name: "__env".to_string(),
            ty: MirType::I64,
            mode: ParamMode::Borrow,
            noalias: false,
        });
        for p in params {
            let plid = sub.alloc_local(p, MirType::I64, false, false);
            mir_params.push(MirParam {
                local: plid,
                name: p.clone(),
                ty: MirType::I64,
                mode: ParamMode::Borrow,
                noalias: false,
            });
        }
        // Unpack captured outer locals from `__env`
        for (cidx, (cap_name, _, cap_ty)) in captures.iter().enumerate() {
            let env_v = sub.new_vreg(MirType::I64);
            sub.push_inst(MirInst::LoadLocal(env_v, env_lid));
            let idx_v = sub.new_vreg(MirType::I64);
            sub.push_inst(MirInst::ConstInt(idx_v, cidx as i64));
            let got = sub.new_vreg(cap_ty.clone());
            sub.push_inst(MirInst::Call {
                dst: Some(got),
                callee: "__closure_env_get".to_string(),
                args: vec![env_v, idx_v],
            });
            let clid = sub.alloc_local(cap_name, cap_ty.clone(), false, false);
            sub.push_inst(MirInst::StoreLocal(clid, got));
        }

        match body {
            tektite_syntax::ast::ClosureBody::Expr(e) => {
                let (rv, _) = sub.lower_expr(e);
                sub.mark_escaped_expr(e);
                sub.emit_defers();
                sub.emit_all_raii_drops();
                sub.set_term(Terminator::Return(Some(rv)));
            }
            tektite_syntax::ast::ClosureBody::Block(b) => {
                let (rv, rty) = sub.lower_block_value(b);
                if matches!(
                    sub.blocks[sub.cur_bb.0 as usize].term,
                    Terminator::Return(None)
                ) {
                    sub.emit_defers();
                    sub.emit_all_raii_drops();
                    let ret_v = if rty == MirType::Void {
                        let z = sub.new_vreg(MirType::I64);
                        sub.push_inst(MirInst::ConstInt(z, 0));
                        z
                    } else {
                        rv
                    };
                    sub.set_term(Terminator::Return(Some(ret_v)));
                }
            }
        }

        let lifted_fn = MirFunction {
            name: cname.clone(),
            params: mir_params,
            ret_ty: MirType::I64,
            locals: sub.locals,
            blocks: sub.blocks,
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
            codegen_hints: CodegenHints::default(),
            abi_param_tys: Vec::new(),
            abi_ret_ty: None,
        };
        self.lifted_closures.push(lifted_fn);

        // Emit closure handle allocation + capture stores in caller
        let fn_v = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::FnAddr(fn_v, cname));
        let arity_v = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::ConstInt(arity_v, params.len() as i64));
        let ncap_v = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::ConstInt(ncap_v, captures.len() as i64));
        let h_v = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::Call {
            dst: Some(h_v),
            callee: "__closure_new".to_string(),
            args: vec![fn_v, arity_v, ncap_v],
        });
        for (cidx, (_, cap_lid, cap_ty)) in captures.iter().enumerate() {
            let cv = self.new_vreg(cap_ty.clone());
            self.push_inst(MirInst::LoadLocal(cv, *cap_lid));
            let iv = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::ConstInt(iv, cidx as i64));
            let _dst = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::Call {
                dst: Some(_dst),
                callee: "__closure_env_set".to_string(),
                args: vec![h_v, iv, cv],
            });
        }
        (h_v, MirType::I64)
    }

    fn eval_closure_inline(
        &mut self,
        closure_expr: &Expr,
        arg_vals: &[VReg],
    ) -> Option<(VReg, MirType)> {
        let (c_params, c_body) = match &closure_expr.kind {
            ExprKind::Closure { params, body } => (params.clone(), body.clone()),
            ExprKind::Ident(cname) => self.closures.get(cname)?.clone(),
            _ => return None,
        };
        let mut saved = Vec::new();
        for (pname, arg_v) in c_params.iter().zip(arg_vals.iter()) {
            let prev = self.name_to_local.get(pname).copied();
            saved.push((pname.clone(), prev));
            let lid = self.alloc_local(pname, MirType::I64, false, false);
            self.push_inst(MirInst::StoreLocal(lid, *arg_v));
        }
        let res = match &c_body {
            tektite_syntax::ast::ClosureBody::Expr(e) => self.lower_expr(e),
            tektite_syntax::ast::ClosureBody::Block(b) => {
                let (rv, rty) = self.lower_block_value(b);
                if rty == MirType::Void {
                    let z = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(z, 0));
                    (z, MirType::I64)
                } else {
                    (rv, rty)
                }
            }
        };
        for (pname, prev) in saved {
            if let Some(old) = prev {
                self.name_to_local.insert(pname, old);
            } else {
                self.name_to_local.remove(&pname);
            }
        }
        Some(res)
    }

    fn lower_fstr_into_sbuf(&mut self, parts: &[tektite_syntax::ast::FStrPart]) {
        enum EvalPart {
            Lit(String),
            Str(VReg),
            Bool(VReg),
            I64(VReg),
        }
        // Evaluate ALL interpolation expressions BEFORE `sbuf_begin()` so nested
        // f-strings inside callee functions never clobber the outer thread-local StrBuf!
        let mut evaluated: Vec<EvalPart> = Vec::with_capacity(parts.len());
        for part in parts {
            match part {
                tektite_syntax::ast::FStrPart::Literal(lit) => {
                    if !lit.is_empty() {
                        evaluated.push(EvalPart::Lit(lit.clone()));
                    }
                }
                tektite_syntax::ast::FStrPart::Expr(e) => {
                    let (ev, ety) = self.lower_expr(e);
                    match ety {
                        MirType::Str => evaluated.push(EvalPart::Str(ev)),
                        MirType::Bool => evaluated.push(EvalPart::Bool(ev)),
                        MirType::F64 => {
                            let bits = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::F64ToBits(bits, ev));
                            let s = self.new_vreg(MirType::Str);
                            self.push_inst(MirInst::Call {
                                dst: Some(s),
                                callee: "str_from_f64_bits".to_string(),
                                args: vec![bits],
                            });
                            evaluated.push(EvalPart::Str(s));
                        }
                        MirType::Bytes => {
                            let s = self.new_vreg(MirType::Str);
                            self.push_inst(MirInst::Call {
                                dst: Some(s),
                                callee: "bytes_to_str".to_string(),
                                args: vec![ev],
                            });
                            evaluated.push(EvalPart::Str(s));
                        }
                        _ => evaluated.push(EvalPart::I64(ev)),
                    }
                }
                tektite_syntax::ast::FStrPart::Formatted(e, spec) => {
                    let s = self.lower_fstr_formatted(e, spec);
                    evaluated.push(EvalPart::Str(s));
                }
            }
        }
        let begin_dst = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::Call {
            dst: Some(begin_dst),
            callee: "sbuf_begin".to_string(),
            args: Vec::new(),
        });
        for part in evaluated {
            match part {
                EvalPart::Lit(lit) => {
                    let r = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(r, lit));
                    let d = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(d),
                        callee: "sbuf_push_str".to_string(),
                        args: vec![r],
                    });
                }
                EvalPart::Str(v) => {
                    let d = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(d),
                        callee: "sbuf_push_str".to_string(),
                        args: vec![v],
                    });
                }
                EvalPart::Bool(v) => {
                    let d = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(d),
                        callee: "sbuf_push_bool".to_string(),
                        args: vec![v],
                    });
                }
                EvalPart::I64(v) => {
                    let d = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(d),
                        callee: "sbuf_push_i64".to_string(),
                        args: vec![v],
                    });
                }
            }
        }
    }

    fn lower_fstr_formatted(&mut self, e: &Expr, spec: &str) -> VReg {
        let (ev, ety) = self.lower_expr(e);
        let (val_v, kind_code) = match ety {
            MirType::F64 => {
                let bits = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::F64ToBits(bits, ev));
                (bits, 1i64)
            }
            MirType::Str => (ev, 2i64),
            MirType::Bool => (ev, 3i64),
            MirType::Bytes => {
                let s = self.new_vreg(MirType::Str);
                self.push_inst(MirInst::Call {
                    dst: Some(s),
                    callee: "bytes_to_str".to_string(),
                    args: vec![ev],
                });
                (s, 2i64)
            }
            _ => (ev, 0i64),
        };
        let kv = self.new_vreg(MirType::I64);
        self.push_inst(MirInst::ConstInt(kv, kind_code));
        let sv = self.new_vreg(MirType::Str);
        self.push_inst(MirInst::ConstStr(sv, spec.to_string()));
        let out = self.new_vreg(MirType::Str);
        self.push_inst(MirInst::Call {
            dst: Some(out),
            callee: "str_fmt_spec".to_string(),
            args: vec![val_v, kv, sv],
        });
        out
    }

    fn lower_stdlib_method(
        &mut self,
        receiver: &Expr,
        rv: VReg,
        rty: &MirType,
        method: &str,
        args: &[tektite_syntax::ast::CallArg],
    ) -> Option<(VReg, MirType)> {
        // Option<T> & Result<T, E> methods (`tag == 0` is Some/Ok, `tag == 1` is None/Err)
        if let MirType::Enum(ename) = rty
            && (ename == "Option" || ename == "Result")
        {
            let zero = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::ConstInt(zero, 0));
            match method {
                "is_some" | "is_ok" => {
                    let tag = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(tag),
                        callee: "__enum_tag".to_string(),
                        args: vec![rv],
                    });
                    let eq = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(eq, MirBinOp::Eq, tag, zero));
                    return Some((eq, MirType::Bool));
                }
                "is_none" | "is_err" => {
                    let tag = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(tag),
                        callee: "__enum_tag".to_string(),
                        args: vec![rv],
                    });
                    let ne = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(ne, MirBinOp::Ne, tag, zero));
                    return Some((ne, MirType::Bool));
                }
                "unwrap" | "unwrap_err" => {
                    let f0 = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(f0),
                        callee: "__enum_field".to_string(),
                        args: vec![rv, zero],
                    });
                    return Some((f0, MirType::I64));
                }
                "unwrap_or" => {
                    let (def_v, def_ty) = args
                        .first()
                        .map(|a| self.lower_expr(&a.value))
                        .unwrap_or_else(|| {
                            let z = self.new_vreg(MirType::I64);
                            self.push_inst(MirInst::ConstInt(z, 0));
                            (z, MirType::I64)
                        });
                    let out_lid = self.alloc_local("__unwrap_or", def_ty.clone(), true, false);
                    let tag = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(tag),
                        callee: "__enum_tag".to_string(),
                        args: vec![rv],
                    });
                    let is_ok = self.new_vreg(MirType::Bool);
                    self.push_inst(MirInst::BinOp(is_ok, MirBinOp::Eq, tag, zero));
                    let ok_bb = self.new_block();
                    let def_bb = self.new_block();
                    let merge_bb = self.new_block();
                    self.set_term(Terminator::Branch {
                        cond: is_ok,
                        then_bb: ok_bb,
                        else_bb: def_bb,
                    });
                    self.cur_bb = ok_bb;
                    let f0 = if matches!(def_ty, MirType::F64 | MirType::F32) {
                        let raw = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::Call {
                            dst: Some(raw),
                            callee: "__enum_field".to_string(),
                            args: vec![rv, zero],
                        });
                        let fval = self.new_vreg(MirType::F64);
                        self.push_inst(MirInst::I64ToF64Bits(fval, raw));
                        fval
                    } else {
                        let f0 = self.new_vreg(def_ty.clone());
                        self.push_inst(MirInst::Call {
                            dst: Some(f0),
                            callee: "__enum_field".to_string(),
                            args: vec![rv, zero],
                        });
                        f0
                    };
                    self.push_inst(MirInst::StoreLocal(out_lid, f0));
                    self.set_term(Terminator::Jump(merge_bb));
                    self.cur_bb = def_bb;
                    self.push_inst(MirInst::StoreLocal(out_lid, def_v));
                    self.set_term(Terminator::Jump(merge_bb));
                    self.cur_bb = merge_bb;
                    let res = self.new_vreg(def_ty.clone());
                    self.push_inst(MirInst::LoadLocal(res, out_lid));
                    return Some((res, def_ty));
                }
                _ => {}
            }
        }

        // Higher-order capturing closure loops on Vec: `v.map(|x| ...)`, `v.filter(|x| ...)`, `v.fold(init, |acc, x| ...)`
        if *rty == MirType::Vec && matches!(method, "map" | "filter" | "fold") {
            let len_v = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::Call {
                dst: Some(len_v),
                callee: "vec_len".to_string(),
                args: vec![rv],
            });
            let idx_lid = self.alloc_local("__ho_idx", MirType::I64, true, false);
            let zero = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::ConstInt(zero, 0));
            self.push_inst(MirInst::StoreLocal(idx_lid, zero));
            let one = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::ConstInt(one, 1));

            let (out_lid, out_ty, closure_arg_idx) = if method == "fold" {
                let (init_v, init_ty) = args
                    .first()
                    .map(|a| self.lower_expr(&a.value))
                    .unwrap_or((zero, MirType::I64));
                let lid = self.alloc_local("__ho_acc", init_ty.clone(), true, false);
                self.push_inst(MirInst::StoreLocal(lid, init_v));
                (lid, init_ty, 1usize)
            } else {
                let new_v = self.new_vreg(MirType::Vec);
                self.push_inst(MirInst::Call {
                    dst: Some(new_v),
                    callee: "vec_new".to_string(),
                    args: Vec::new(),
                });
                let lid = self.alloc_local("__ho_out", MirType::Vec, true, false);
                self.push_inst(MirInst::StoreLocal(lid, new_v));
                (lid, MirType::Vec, 0usize)
            };

            let cond_bb = self.new_block();
            let body_bb = self.new_block();
            let exit_bb = self.new_block();
            self.set_term(Terminator::Jump(cond_bb));

            self.cur_bb = cond_bb;
            let cur_i = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::LoadLocal(cur_i, idx_lid));
            let cmp = self.new_vreg(MirType::Bool);
            self.push_inst(MirInst::BinOp(cmp, MirBinOp::Lt, cur_i, len_v));
            self.set_term(Terminator::Branch {
                cond: cmp,
                then_bb: body_bb,
                else_bb: exit_bb,
            });

            self.cur_bb = body_bb;
            let elem_v = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::Call {
                dst: Some(elem_v),
                callee: "vec_get".to_string(),
                args: vec![rv, cur_i],
            });
            if let Some(cl_arg) = args.get(closure_arg_idx) {
                match method {
                    "map" => {
                        if let Some((mapped, _)) =
                            self.eval_closure_inline(&cl_arg.value, &[elem_v])
                        {
                            let out_v = self.new_vreg(MirType::Vec);
                            self.push_inst(MirInst::LoadLocal(out_v, out_lid));
                            self.push_inst(MirInst::Call {
                                dst: None,
                                callee: "vec_push".to_string(),
                                args: vec![out_v, mapped],
                            });
                        }
                    }
                    "filter" => {
                        if let Some((keep, _)) = self.eval_closure_inline(&cl_arg.value, &[elem_v])
                        {
                            let push_bb = self.new_block();
                            let skip_bb = self.new_block();
                            self.set_term(Terminator::Branch {
                                cond: keep,
                                then_bb: push_bb,
                                else_bb: skip_bb,
                            });
                            self.cur_bb = push_bb;
                            let out_v = self.new_vreg(MirType::Vec);
                            self.push_inst(MirInst::LoadLocal(out_v, out_lid));
                            self.push_inst(MirInst::Call {
                                dst: None,
                                callee: "vec_push".to_string(),
                                args: vec![out_v, elem_v],
                            });
                            self.set_term(Terminator::Jump(skip_bb));
                            self.cur_bb = skip_bb;
                        }
                    }
                    "fold" => {
                        let acc_v = self.new_vreg(out_ty.clone());
                        self.push_inst(MirInst::LoadLocal(acc_v, out_lid));
                        if let Some((next_acc, _)) =
                            self.eval_closure_inline(&cl_arg.value, &[acc_v, elem_v])
                        {
                            self.push_inst(MirInst::StoreLocal(out_lid, next_acc));
                        }
                    }
                    _ => {}
                }
            }
            let next_i = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::BinOp(next_i, MirBinOp::IAdd, cur_i, one));
            self.push_inst(MirInst::StoreLocal(idx_lid, next_i));
            self.set_term(Terminator::Jump(cond_bb));

            self.cur_bb = exit_bb;
            let final_v = self.new_vreg(out_ty.clone());
            self.push_inst(MirInst::LoadLocal(final_v, out_lid));
            return Some((final_v, out_ty));
        }

        // Typed monomorphized `Vec<T>` & `Map<K, V>` dispatch (`i64`, `f64`, `Str`, `bool`, `Struct`, `Enum`)
        if *rty == MirType::Vec {
            let elem_ty = self.receiver_vec_elem_ty(receiver);
            match method {
                "push" => {
                    let mut call_args = vec![rv];
                    if let Some(a0) = args.first() {
                        self.mark_escaped_expr(&a0.value);
                        let (av, aty) = self.lower_expr(&a0.value);
                        call_args.push(self.persist_for_container_slot(av, &aty));
                    }
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "vec_push".to_string(),
                        args: call_args,
                    });
                    return Some((dst, MirType::I64));
                }
                "set" => {
                    let mut call_args = vec![rv];
                    if let Some(a0) = args.first() {
                        call_args.push(self.lower_expr(&a0.value).0);
                    }
                    if let Some(a1) = args.get(1) {
                        self.mark_escaped_expr(&a1.value);
                        let (av, aty) = self.lower_expr(&a1.value);
                        call_args.push(self.persist_for_container_slot(av, &aty));
                    }
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "vec_set".to_string(),
                        args: call_args,
                    });
                    return Some((dst, MirType::I64));
                }
                "get" | "pop" => {
                    let callee = if method == "get" {
                        "vec_get"
                    } else {
                        "vec_pop"
                    };
                    let mut call_args = vec![rv];
                    for a in args {
                        call_args.push(self.lower_expr(&a.value).0);
                    }
                    let raw_ty = if elem_ty == MirType::F64 {
                        MirType::I64
                    } else {
                        elem_ty.clone()
                    };
                    let raw_dst = self.new_vreg(raw_ty);
                    self.push_inst(MirInst::Call {
                        dst: Some(raw_dst),
                        callee: callee.to_string(),
                        args: call_args,
                    });
                    let out_v = self.bitcast_from_i64_slot(raw_dst, &elem_ty);
                    return Some((out_v, elem_ty));
                }
                "sum" if elem_ty == MirType::F64 => {
                    let bits = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(bits),
                        callee: "vec_sum_f64_bits".to_string(),
                        args: vec![rv],
                    });
                    let dst = self.bitcast_from_i64_slot(bits, &MirType::F64);
                    return Some((dst, MirType::F64));
                }
                "sort" if elem_ty == MirType::F64 => {
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "vec_sort_f64".to_string(),
                        args: vec![rv],
                    });
                    return Some((dst, MirType::I64));
                }
                _ => {}
            }
        }
        if *rty == MirType::Map {
            let (key_ty, val_ty) = self.receiver_map_kv_tys(receiver);
            let is_str_key = key_ty == MirType::Str;
            match method {
                "set" | "insert" => {
                    let mut call_args = vec![rv];
                    if let Some(a0) = args.first() {
                        call_args.push(self.lower_expr(&a0.value).0);
                    }
                    if let Some(a1) = args.get(1) {
                        self.mark_escaped_expr(&a1.value);
                        let (av, aty) = self.lower_expr(&a1.value);
                        call_args.push(self.persist_for_container_slot(av, &aty));
                    }
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: if is_str_key { "skeymap_set" } else { "map_set" }.to_string(),
                        args: call_args,
                    });
                    return Some((dst, MirType::I64));
                }
                "get" => {
                    let mut call_args = vec![rv];
                    for (idx, a) in args.iter().enumerate() {
                        let (av, aty) = self.lower_expr(&a.value);
                        if idx == 1 {
                            call_args.push(self.bitcast_to_i64_slot(av, &aty));
                        } else {
                            call_args.push(av);
                        }
                    }
                    if !is_str_key && call_args.len() == 2 {
                        let z = self.new_vreg(MirType::I64);
                        self.push_inst(MirInst::ConstInt(z, 0));
                        call_args.push(z);
                    }
                    let raw_ty = if val_ty == MirType::F64 {
                        MirType::I64
                    } else {
                        val_ty.clone()
                    };
                    let raw_dst = self.new_vreg(raw_ty);
                    self.push_inst(MirInst::Call {
                        dst: Some(raw_dst),
                        callee: if is_str_key { "skeymap_get" } else { "map_get" }.to_string(),
                        args: call_args,
                    });
                    let out_v = self.bitcast_from_i64_slot(raw_dst, &val_ty);
                    return Some((out_v, val_ty));
                }
                "has" | "contains" => {
                    let mut call_args = vec![rv];
                    if let Some(a0) = args.first() {
                        call_args.push(self.lower_expr(&a0.value).0);
                    }
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: if is_str_key { "skeymap_has" } else { "map_has" }.to_string(),
                        args: call_args,
                    });
                    return Some((dst, MirType::I64));
                }
                "del" | "remove" => {
                    let mut call_args = vec![rv];
                    if let Some(a0) = args.first() {
                        call_args.push(self.lower_expr(&a0.value).0);
                    }
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: if is_str_key { "skeymap_del" } else { "map_del" }.to_string(),
                        args: call_args,
                    });
                    return Some((dst, MirType::I64));
                }
                "len" => {
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: if is_str_key { "skeymap_len" } else { "map_len" }.to_string(),
                        args: vec![rv],
                    });
                    return Some((dst, MirType::I64));
                }
                _ => {}
            }
        }

        if matches!(rty, MirType::Str | MirType::I64) && method == "to_f64" {
            let def_bits = if let Some(a0) = args.first() {
                let (dv, dty) = self.lower_expr(&a0.value);
                let dfv = if dty == MirType::F64 {
                    dv
                } else {
                    let c = self.new_vreg(MirType::F64);
                    self.push_inst(MirInst::CastIntToFloat(c, dv));
                    c
                };
                let b = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::F64ToBits(b, dfv));
                b
            } else {
                let z = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::ConstInt(z, 0));
                z
            };
            let raw = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::Call {
                dst: Some(raw),
                callee: "str_to_f64_bits".to_string(),
                args: vec![rv, def_bits],
            });
            let dst = self.new_vreg(MirType::F64);
            self.push_inst(MirInst::I64ToF64Bits(dst, raw));
            return Some((dst, MirType::F64));
        }

        // Direct 1-to-1 stdlib method mapping by receiver MirType
        let (callee, ret_ty): (&str, MirType) = match (rty, method) {
            (MirType::Str, "len") => ("str_len", MirType::I64),
            (MirType::Str, "contains") => ("str_contains", MirType::I64),
            (MirType::Str, "eq") => ("str_eq", MirType::I64),
            (MirType::Str, "concat") => ("str_concat", MirType::Str),
            (MirType::Str, "slice") => ("str_slice", MirType::Str),
            (MirType::Str, "trim") => ("str_trim", MirType::Str),
            (MirType::Str, "starts_with") => ("str_starts_with", MirType::I64),
            (MirType::Str, "ends_with") => ("str_ends_with", MirType::I64),
            (MirType::Str, "split_count") => ("str_split_count", MirType::I64),
            (MirType::Str, "split_get") => ("str_split_get", MirType::Str),
            (MirType::Str, "to_i64") => ("str_to_i64", MirType::I64),
            (MirType::Str, "replace") => ("str_replace", MirType::Str),
            (MirType::Str, "to_lower") => ("str_to_lower", MirType::Str),
            (MirType::Str, "to_upper") => ("str_to_upper", MirType::Str),
            (MirType::Str, "index_of") => ("str_index_of", MirType::I64),
            (MirType::Str, "byte_at") => ("str_byte_at", MirType::I64),
            (MirType::Str, "pad_left") => ("str_pad_left", MirType::Str),
            (MirType::Str, "pad_right") => ("str_pad_right", MirType::Str),
            (MirType::Str, "blake3") => ("str_blake3_i64", MirType::I64),
            (MirType::Str, "hash") => ("str_hash_i64", MirType::I64),
            (MirType::Str, "as_bytes") => ("str_as_bytes", MirType::Slice(Box::new(MirType::U8))),
            (MirType::Str, "print") => ("str_print", MirType::I64),

            (MirType::Vec, "push") => ("vec_push", MirType::I64),
            (MirType::Vec, "get") => ("vec_get", MirType::I64),
            (MirType::Vec, "set") => ("vec_set", MirType::I64),
            (MirType::Vec, "len") => ("vec_len", MirType::I64),
            (MirType::Vec, "sum") => ("vec_sum", MirType::I64),
            (MirType::Vec, "sort") => ("vec_sort", MirType::I64),
            (MirType::Vec, "pop") => ("vec_pop", MirType::I64),

            (MirType::Map, "set") => ("map_set", MirType::I64),
            (MirType::Map, "get") => ("map_get", MirType::I64),
            (MirType::Map, "has") => ("map_has", MirType::I64),
            (MirType::Map, "del") => ("map_del", MirType::I64),
            (MirType::Map, "len") => ("map_len", MirType::I64),

            (MirType::StrMap, "set") => ("smap_set", MirType::I64),
            (MirType::StrMap, "set_i64") => ("smap_set_i64", MirType::I64),
            (MirType::StrMap, "inc") => ("smap_inc", MirType::I64),
            (MirType::StrMap, "get") => ("smap_get", MirType::Str),
            (MirType::StrMap, "get_i64") => ("smap_get_i64", MirType::I64),
            (MirType::StrMap, "has") => ("smap_has", MirType::I64),
            (MirType::StrMap, "del") => ("smap_del", MirType::I64),
            (MirType::StrMap, "len") => ("smap_len", MirType::I64),
            (MirType::StrMap, "key_at") => ("smap_key_at", MirType::Str),
            (MirType::StrMap, "val_at") => ("smap_val_at", MirType::Str),
            (MirType::StrMap, "val_i64_at") => ("smap_val_i64_at", MirType::I64),

            (MirType::StrVec, "push") => ("svec_push", MirType::I64),
            (MirType::StrVec, "get") => ("svec_get", MirType::Str),
            (MirType::StrVec, "set") => ("svec_set", MirType::I64),
            (MirType::StrVec, "len") => ("svec_len", MirType::I64),
            (MirType::StrVec, "sort") => ("svec_sort", MirType::I64),
            (MirType::StrVec, "sort_numeric") => ("svec_sort_numeric", MirType::I64),
            (MirType::StrVec, "reverse") => ("svec_reverse", MirType::I64),
            (MirType::StrVec, "dedup") => ("svec_dedup", MirType::I64),
            (MirType::StrVec, "join") => ("svec_join", MirType::Str),
            (MirType::StrVec, "write_stdout") => ("svec_write_stdout", MirType::I64),

            (MirType::Bytes, "len") => ("bytes_len", MirType::I64),
            (MirType::Bytes, "push_u8") => ("bytes_push_u8", MirType::I64),
            (MirType::Bytes, "push_u16_le") => ("bytes_push_u16_le", MirType::I64),
            (MirType::Bytes, "push_u16_be") => ("bytes_push_u16_be", MirType::I64),
            (MirType::Bytes, "push_u32_le") => ("bytes_push_u32_le", MirType::I64),
            (MirType::Bytes, "push_u32_be") => ("bytes_push_u32_be", MirType::I64),
            (MirType::Bytes, "push_u64_le") => ("bytes_push_u64_le", MirType::I64),
            (MirType::Bytes, "push_u64_be") => ("bytes_push_u64_be", MirType::I64),
            (MirType::Bytes, "push_bytes") => ("bytes_push_bytes", MirType::I64),
            (MirType::Bytes, "get_u8") => ("bytes_get_u8", MirType::I64),
            (MirType::Bytes, "set_u8") => ("bytes_set_u8", MirType::I64),
            (MirType::Bytes, "read_u16_le") => ("bytes_read_u16_le", MirType::I64),
            (MirType::Bytes, "read_u16_be") => ("bytes_read_u16_be", MirType::I64),
            (MirType::Bytes, "read_u32_le") => ("bytes_read_u32_le", MirType::I64),
            (MirType::Bytes, "read_u32_be") => ("bytes_read_u32_be", MirType::I64),
            (MirType::Bytes, "read_u64_le") => ("bytes_read_u64_le", MirType::I64),
            (MirType::Bytes, "read_u64_be") => ("bytes_read_u64_be", MirType::I64),
            (MirType::Bytes, "slice") => ("bytes_slice", MirType::Bytes),
            (MirType::Bytes, "eq") => ("bytes_eq", MirType::I64),
            (MirType::Bytes, "to_str") => ("bytes_to_str", MirType::Str),

            (MirType::ByteBuf, "len") => ("buf_len", MirType::I64),
            (MirType::ByteBuf, "get") => ("buf_get", MirType::I64),
            (MirType::ByteBuf, "set") => ("buf_set", MirType::I64),
            (MirType::ByteBuf, "push") => ("buf_push", MirType::I64),
            (MirType::ByteBuf, "clear") => ("buf_clear", MirType::I64),
            (MirType::ByteBuf, "resize") => ("buf_resize", MirType::I64),
            (MirType::ByteBuf, "fill") => ("buf_fill", MirType::I64),
            (MirType::ByteBuf, "push_buf") => ("buf_push_buf", MirType::I64),
            (MirType::ByteBuf, "push_str") => ("buf_push_str", MirType::I64),
            (MirType::ByteBuf, "push_i64") => ("buf_push_i64", MirType::I64),
            (MirType::ByteBuf, "push_hex_u8") => ("buf_push_hex_u8", MirType::I64),
            (MirType::ByteBuf, "read_u32_le") => ("buf_read_u32_le", MirType::I64),
            (MirType::ByteBuf, "read_u32_be") => ("buf_read_u32_be", MirType::I64),
            (MirType::ByteBuf, "read_u64_le") => ("buf_read_u64_le", MirType::I64),
            (MirType::ByteBuf, "write_u32_le") => ("buf_write_u32_le", MirType::I64),
            (MirType::ByteBuf, "write_u32_be") => ("buf_write_u32_be", MirType::I64),
            (MirType::ByteBuf, "write_u64_le") => ("buf_write_u64_le", MirType::I64),
            (MirType::ByteBuf, "find_byte") => ("buf_find_byte", MirType::I64),
            (MirType::ByteBuf, "find_any3") => ("buf_find_any3", MirType::I64),
            (MirType::ByteBuf, "rfind_byte") => ("buf_rfind_byte", MirType::I64),
            (MirType::ByteBuf, "count_byte") => ("buf_count_byte", MirType::I64),
            (MirType::ByteBuf, "cmp") => ("buf_cmp", MirType::I64),
            (MirType::ByteBuf, "find_sub") => ("buf_find_sub", MirType::I64),
            (MirType::ByteBuf, "reverse_range") => ("buf_reverse_range", MirType::I64),
            (MirType::ByteBuf, "crc32") => ("buf_crc32", MirType::I64),
            (MirType::ByteBuf, "crc32_range") => ("buf_crc32_range", MirType::I64),
            (MirType::ByteBuf, "to_str") => ("buf_to_str", MirType::Str),
            (MirType::ByteBuf, "as_slice" | "as_mut_slice") => {
                ("buf_as_slice", MirType::Slice(Box::new(MirType::U8)))
            }
            (MirType::Slice(inner), "slice") => ("slice_sub", MirType::Slice(inner.clone())),
            (MirType::Slice(_), "len") => ("slice_len_val", MirType::I64),
            (MirType::Slice(_), "find_byte") => ("slice_find_byte", MirType::I64),
            (MirType::Slice(_), "find_any3") => ("slice_find_any3", MirType::I64),
            (MirType::Slice(_), "parse_i64") => ("slice_parse_i64", MirType::I64),
            (MirType::Slice(_), "crc32") => ("slice_crc32", MirType::I64),
            (MirType::Slice(_), "eq_str") => ("slice_eq_str", MirType::I64),
            (MirType::Slice(_), "starts_with_str") => ("slice_starts_with_str", MirType::I64),
            (MirType::Slice(_), "to_str") => ("slice_to_str", MirType::Str),
            (MirType::ByteBuf, "write_stdout") => ("buf_write_stdout", MirType::I64),
            (MirType::ByteBuf, "write_file") => {
                let mut call_args = Vec::with_capacity(2);
                if let Some(a0) = args.first() {
                    call_args.push(self.lower_expr(&a0.value).0);
                } else {
                    let z = self.new_vreg(MirType::Str);
                    self.push_inst(MirInst::ConstStr(z, String::new()));
                    call_args.push(z);
                }
                call_args.push(rv);
                let dst = self.new_vreg(MirType::I64);
                self.push_inst(MirInst::Call {
                    dst: Some(dst),
                    callee: "buf_write_file".to_string(),
                    args: call_args,
                });
                return Some((dst, MirType::I64));
            }

            (MirType::IntArr, "len") => ("arr_len", MirType::I64),
            (MirType::IntArr, "get") => ("arr_get", MirType::I64),
            (MirType::IntArr, "set") => ("arr_set", MirType::I64),
            (MirType::IntArr, "push") => ("arr_push", MirType::I64),
            (MirType::IntArr, "resize") => ("arr_resize", MirType::I64),
            (MirType::IntArr, "clear") => ("arr_clear", MirType::I64),
            (MirType::IntArr, "sort") => ("arr_sort", MirType::I64),
            (MirType::IntArr, "as_slice" | "as_mut_slice") => {
                ("arr_as_slice", MirType::Slice(Box::new(MirType::I64)))
            }
            // Unambiguous handle-method fallbacks when a legacy function returned `i64`
            (MirType::I64, "contains") => ("str_contains", MirType::I64),
            (MirType::I64, "trim") => ("str_trim", MirType::Str),
            (MirType::I64, "starts_with") => ("str_starts_with", MirType::I64),
            (MirType::I64, "ends_with") => ("str_ends_with", MirType::I64),
            (MirType::I64, "split_count") => ("str_split_count", MirType::I64),
            (MirType::I64, "split_get") => ("str_split_get", MirType::Str),
            (MirType::I64, "to_i64") => ("str_to_i64", MirType::I64),
            (MirType::I64, "replace") => ("str_replace", MirType::Str),
            (MirType::I64, "to_str") => ("bytes_to_str", MirType::Str),
            (MirType::I64, "print") => ("str_print", MirType::I64),
            _ => return None,
        };

        let mut call_args = vec![rv];
        for a in args {
            if matches!(
                callee,
                "vec_push"
                    | "vec_set"
                    | "map_set"
                    | "skeymap_set"
                    | "arr_push"
                    | "arr_set"
                    | "smap_set_i64"
            ) {
                self.mark_escaped_expr(&a.value);
            }
            call_args.push(self.lower_expr(&a.value).0);
        }
        if callee == "map_get" && call_args.len() == 2 {
            let z = self.new_vreg(MirType::I64);
            self.push_inst(MirInst::ConstInt(z, 0));
            call_args.push(z);
        }
        let dst = self.new_vreg(ret_ty.clone());
        self.push_inst(MirInst::Call {
            dst: Some(dst),
            callee: callee.to_string(),
            args: call_args,
        });
        Some((dst, ret_ty))
    }

    /// Lower call arguments, turning any `inout <struct.field>` projection into a temporary
    /// copy-in local whose address is passed to the callee and written back after the call (GAP-010).
    #[allow(clippy::type_complexity)]
    fn lower_call_args_with_inout_writeback(
        &mut self,
        args: &[tektite_syntax::ast::CallArg],
    ) -> (Vec<(VReg, MirType)>, Vec<(Expr, LocalId, MirType)>) {
        let mut lowered = Vec::with_capacity(args.len());
        let mut writebacks = Vec::new();
        for a in args {
            if let ExprKind::Unary {
                op: UnaryOp::Inout,
                expr: inner,
            } = &a.value.kind
                && matches!(inner.kind, ExprKind::Field { .. })
            {
                let (fv, fty) = self.lower_expr(inner);
                let tmp_name = format!("__inout_field_{}", self.locals.len());
                let tmp_lid = self.alloc_local(&tmp_name, fty.clone(), true, false);
                self.push_inst(MirInst::StoreLocal(tmp_lid, fv));
                let ptr_v = self.new_vreg(MirType::Ptr);
                self.push_inst(MirInst::AddrOfLocal(ptr_v, tmp_lid));
                lowered.push((ptr_v, MirType::Ptr));
                writebacks.push(((**inner).clone(), tmp_lid, fty));
            } else {
                lowered.push(self.lower_expr(&a.value));
            }
        }
        (lowered, writebacks)
    }

    fn emit_inout_field_writebacks(&mut self, writebacks: Vec<(Expr, LocalId, MirType)>) {
        for (field_expr, tmp_lid, fty) in writebacks {
            if let ExprKind::Field { base, field } = &field_expr.kind {
                let updated = self.new_vreg(fty.clone());
                self.push_inst(MirInst::LoadLocal(updated, tmp_lid));
                let (bv, bty) = self.lower_expr(base);
                if let MirType::Struct(sname) = bty
                    && let Some(sinfo) = self.env.structs.get(&sname)
                    && let Some(fidx) = sinfo.fields.iter().position(|(n, _, _)| n == field)
                {
                    let idx_v = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::ConstInt(idx_v, fidx as i64));
                    let slot_v = self.bitcast_to_i64_slot(updated, &fty);
                    let dst = self.new_vreg(MirType::I64);
                    self.push_inst(MirInst::Call {
                        dst: Some(dst),
                        callee: "__obj_set".to_string(),
                        args: vec![bv, idx_v, slot_v],
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tektite_diag::DiagBag;
    use tektite_hir::lower;
    use tektite_span::SourceMap;
    use tektite_syntax::parse;
    use tektite_types::{CapabilityPolicy, check_module};

    #[test]
    fn dataframe_fusion_and_projection_pushdown_on_example_02() {
        let src = include_str!("../../../examples/02_dataframe_parquet.tek");
        let mut sm = SourceMap::new();
        let fid = sm.add_file("02_dataframe_parquet.tek", src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("df_example", &ast, &mut diags);
        let (env, report) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        let mir = lower_to_mir(&hir, &env, &report);

        let compute_vwap = mir.find_fn("compute_vwap").expect("compute_vwap exists");
        assert_eq!(compute_vwap.dataframe_plans.len(), 1);
        let plan = &compute_vwap.dataframe_plans[0];
        assert_eq!(plan.morsel_size, 2048);
        assert!(plan.uses_selection_vector);
        assert!(plan.projected_columns.iter().any(|c| c == "px"));
        assert!(plan.projected_columns.iter().any(|c| c == "qty"));
        assert!(plan.projected_columns.iter().any(|c| c == "symbol"));
        assert!(!plan.projected_columns.iter().any(|c| c == "ts"));
    }

    #[test]
    fn dns_mqtt_if_converts_both_diamonds() {
        let src = r#"
fn mqtt_packet_type(b: i64) -> i64 { return b / 16 }
fn mqtt_qos(b: i64) -> i64 { return (b / 2) % 4 }
fn dns_ok(flags: i64) -> bool { return ((flags / 32768) % 2) == 1 && (flags % 16) == 0 }
fn main() -> i64 needs { Stdout } {
    var acc: i64 = 0
    for i in 0..5000000 {
        let dns_flags = 32768 + (i % 16)
        if dns_ok(dns_flags) { acc = acc + 3 }
        let mqtt_ctrl = (i * 19) % 256
        if mqtt_packet_type(mqtt_ctrl) == 3 {
            acc = acc + mqtt_qos(mqtt_ctrl) + 1
        }
    }
    Stdout.writeln(acc)
    return 0
}
"#;
        let mut sm = SourceMap::new();
        let fid = sm.add_file("dns_mqtt.tek", src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("dns_mqtt", &ast, &mut diags);
        let (env, report) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        let mir = lower_to_mir(&hir, &env, &report);
        let main_fn = mir.find_fn("main").expect("main");
        let branch_count = main_fn
            .blocks
            .iter()
            .filter(|b| matches!(b.term, Terminator::Branch { .. }))
            .count();
        assert_eq!(
            branch_count, 1,
            "expected ONLY the loop-header branch (both inner `if` diamonds flattened!), got {branch_count} branches:\n{:#?}",
            main_fn.blocks
        );
    }

    #[test]
    fn mir_verifier_and_ssa_passes_tco_licm_gvn_unroll() {
        let src = r#"
total
pub fn gcd_tail(a: i64, b: i64) -> i64
    where a >= 0 && b >= 0
    decreases b
{
    if b == 0 {
        return a
    }
    return gcd_tail(b, a % b)
}

pub fn loop_work(n: i64, k: i64) -> i64 {
    var acc: i64 = 0
    var i: i64 = 0
    while i < n {
        let scale = (k * 7) + 13
        let scale2 = (k * 7) + 13
        acc = acc + (i ^ scale) + scale2
        i = i + 1
    }
    return acc
}
"#;
        let mut sm = SourceMap::new();
        let fid = sm.add_file("ssa_opt.tek", src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("ssa_opt", &ast, &mut diags);
        let (env, report) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));

        let unopt = lower_to_mir_unoptimized(&hir, &env, &report);
        assert!(
            verify::verify_module(&unopt).is_ok(),
            "unopt MIR failed verify: {:?}",
            verify::verify_module(&unopt)
        );
        let opt = lower_to_mir(&hir, &env, &report);
        assert!(
            verify::verify_module(&opt).is_ok(),
            "opt MIR failed verify: {:?}",
            verify::verify_module(&opt)
        );

        let gcd = opt.find_fn("gcd_tail").expect("gcd_tail");
        let has_self_call = gcd.blocks.iter().any(|b| {
            b.insts
                .iter()
                .any(|i| matches!(i, MirInst::Call { callee, .. } if callee == "gcd_tail"))
        });
        assert!(!has_self_call, "TCO should eliminate self-recursive call");

        let lw = opt.find_fn("loop_work").expect("loop_work");
        assert!(
            lw.blocks.len() > unopt.find_fn("loop_work").unwrap().blocks.len(),
            "expected LICM preheader and/or 4x unrolled loop blocks"
        );
    }

    #[test]
    fn mir_verifier_rejects_broken_dominance_and_duplicate_vreg() {
        let broken = MirFunction {
            name: "broken".to_string(),
            params: Vec::new(),
            ret_ty: MirType::I64,
            locals: Vec::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                insts: vec![
                    MirInst::ConstInt(VReg(0), 1),
                    MirInst::ConstInt(VReg(0), 2),
                    MirInst::BinOp(VReg(1), MirBinOp::IAdd, VReg(0), VReg(99)),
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
            codegen_hints: CodegenHints::default(),
            abi_param_tys: Vec::new(),
            abi_ret_ty: None,
        };
        let errs = verify::verify_function(&broken).expect_err("expected verify errors");
        assert!(
            errs.len() >= 2,
            "expected duplicate def + undef use errors: {errs:?}"
        );
    }

    #[test]
    fn const_scalar_match_patterns_lower_to_switch_int() {
        let src = r#"
const OP_0: i64 = 0
const OP_1: i64 = 1
const OP_2: i64 = 2
const OP_3: i64 = 3
const OP_4: i64 = 4
const OP_5: i64 = 5
const OP_6: i64 = 6
const OP_7: i64 = 7
const OP_8: i64 = 8
const OP_9: i64 = 9

pub fn dispatch(op: i64, a: i64, b: i64) -> i64 {
    return match op {
        OP_0 => a + b,
        OP_1 => a - b,
        OP_2 => a * b,
        OP_3 => a ^ b,
        OP_4 => a & b,
        OP_5 => a | b,
        OP_6 => a + 1,
        OP_7 => a - 1,
        OP_8 => b + 1,
        OP_9 => b - 1,
        _ => 0,
    }
}
"#;
        let mut sm = SourceMap::new();
        let fid = sm.add_file("const_switch.tek", src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("const_switch", &ast, &mut diags);
        let (env, report) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        let mir = lower_to_mir(&hir, &env, &report);
        let f = mir.find_fn("dispatch").expect("dispatch");
        let switch_cases = f
            .blocks
            .iter()
            .find_map(|b| match &b.term {
                Terminator::SwitchInt { targets, .. } => Some(targets.len()),
                _ => None,
            })
            .expect("expected const-pattern match to emit Terminator::SwitchInt jump table");
        assert_eq!(switch_cases, 10);
    }
}
