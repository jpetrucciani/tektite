#![forbid(unsafe_code)]

//! Tektite static linter (`tektite lint`) and ANSI terminal syntax highlighter (`tektite highlight`).

use serde::Serialize;
use std::collections::BTreeSet;
use tektite_diag::DiagBag;
use tektite_hir::HirModule;
use tektite_span::{FileId, SourceMap, Span};
use tektite_syntax::ast::{
    Attr, BinaryOp, Block, CatchHandler, ClosureBody, DeferBody, ElseBranch, Expr, ExprKind,
    FStrPart, FnDecl, ItemKind, MatchArm, MatchArmBody, ParamMode, Pattern, Stmt, StmtKind,
    UnaryOp, Visibility,
};
use tektite_syntax::lexer::lex;
use tektite_syntax::token::TokenKind;
use tektite_types::TypeCheckReport;

#[derive(Debug, Clone, Serialize)]
pub struct LintWarning {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub code: &'static str,
    pub severity: &'static str,
    pub message: String,
    pub line: u32,
    pub col: u32,
    pub hint: Option<String>,
}

/// Apply safe mechanical auto-fixes (`W001`, `W009`, `W019`, `W022`) to `src`.
/// Returns `(updated_source, fixes_applied)`.
#[must_use]
pub fn apply_lint_fixes(src: &str, warnings: &[LintWarning]) -> (String, usize) {
    let mut lines: Vec<String> = src.lines().map(ToOwned::to_owned).collect();
    let had_trailing_nl = src.ends_with('\n');
    let mut drop_lines: BTreeSet<usize> = BTreeSet::new();
    let mut fixes = 0usize;
    let mut has_w022 = false;

    for w in warnings {
        let lidx = w.line.saturating_sub(1) as usize;
        if lidx >= lines.len() {
            continue;
        }
        match w.code {
            "W001" | "W019" => {
                if lines[lidx].trim_start().starts_with("import ") && drop_lines.insert(lidx) {
                    fixes += 1;
                }
            }
            "W009" => {
                let line = &lines[lidx];
                let trimmed = line.trim_start();
                if let Some(rest) = trimmed.strip_prefix("var ") {
                    let indent = &line[..line.len() - trimmed.len()];
                    lines[lidx] = format!("{indent}let {rest}");
                    fixes += 1;
                }
            }
            "W022" => {
                has_w022 = true;
            }
            _ => {}
        }
    }

    let mut out_lines = Vec::with_capacity(lines.len());
    for (idx, line) in lines.into_iter().enumerate() {
        if !drop_lines.contains(&idx) {
            out_lines.push(line);
        }
    }
    let mut out = out_lines.join("\n");
    if had_trailing_nl && !out.is_empty() {
        out.push('\n');
    }

    if has_w022 {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("<fix>", out.clone());
        let mut diags = DiagBag::new();
        let ast = tektite_syntax::parse(fid, &out, &mut diags);
        if !diags.has_errors() {
            let formatted = tektite_syntax::fmt::format_program(&ast);
            if formatted != out {
                out = formatted;
                fixes += warnings.iter().filter(|w| w.code == "W022").count();
            }
        }
    }

    (out, fixes)
}

/// Run Tektite's built-in static linter (`W001`–`W022`) over an already-parsed & checked module.
#[must_use]
pub fn lint_module(
    sources: &SourceMap,
    ast: &tektite_syntax::Program,
    hir: &HirModule,
    report: &TypeCheckReport,
) -> Vec<LintWarning> {
    lint_module_with_opts(sources, ast, hir, report, false)
}

/// Run Tektite's static linter with optional `--strict-trusted` enforcement (`W007`).
#[must_use]
pub fn lint_module_with_opts(
    sources: &SourceMap,
    ast: &tektite_syntax::Program,
    _hir: &HirModule,
    report: &TypeCheckReport,
    strict_trusted: bool,
) -> Vec<LintWarning> {
    let mut out = Vec::new();
    let mut seen_imports: BTreeSet<String> = BTreeSet::new();
    let mut non_std_imports: Vec<tektite_syntax::ast::ImportDecl> = Vec::new();
    let mut private_fns: Vec<(String, Span)> = Vec::new();
    let mut known_consts: BTreeSet<String> = BTreeSet::new();
    let mut known_variants: BTreeSet<String> = BTreeSet::new();
    for item in &ast.items {
        match &item.kind {
            ItemKind::Const(c) => {
                known_consts.insert(c.name.clone());
            }
            ItemKind::Enum(e) => {
                for v in &e.variants {
                    known_variants.insert(v.name.clone());
                }
            }
            _ => {}
        }
    }

    let mut referenced_idents: BTreeSet<String> = BTreeSet::new();
    let mut referenced_types: BTreeSet<String> = BTreeSet::new();

    for item in &ast.items {
        if item.span.file != ast.span.file {
            continue;
        }
        match &item.kind {
            ItemKind::Import(imp) => {
                let full = imp.path.join("::");
                if !seen_imports.insert(full.clone()) {
                    let r = sources.resolve(imp.span);
                    out.push(LintWarning {
                        file: None,
                        code: "W001",
                        severity: "warning",
                        message: format!("duplicate import `{full}`"),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(format!("remove redundant `import {full}`")),
                    });
                } else if imp.path.first().map(String::as_str) != Some("std") {
                    non_std_imports.push(imp.clone());
                }
            }
            ItemKind::Fn(f) => {
                let is_exported = item.attrs.iter().any(|a| matches!(a, Attr::Export(_, _)));
                if item.visibility == Visibility::Private
                    && !is_exported
                    && f.sig.name != "main"
                    && !f.sig.name.starts_with('_')
                {
                    private_fns.push((f.sig.name.clone(), f.sig.span));
                }
                collect_fn_sig_types(&f.sig, &mut referenced_types);
                lint_function(
                    sources,
                    f,
                    report,
                    strict_trusted,
                    &known_consts,
                    &known_variants,
                    &mut referenced_idents,
                    &mut referenced_types,
                    &mut out,
                );
            }
            ItemKind::Impl(imp) => {
                referenced_types.insert(imp.target_type.clone());
                if let Some(tr) = &imp.trait_name {
                    referenced_types.insert(tr.clone());
                }
                for m in &imp.methods {
                    collect_fn_sig_types(&m.sig, &mut referenced_types);
                    lint_function(
                        sources,
                        m,
                        report,
                        strict_trusted,
                        &known_consts,
                        &known_variants,
                        &mut referenced_idents,
                        &mut referenced_types,
                        &mut out,
                    );
                }
            }
            ItemKind::Const(c) => {
                collect_type_expr_names(&c.ty, &mut referenced_types);
                collect_expr_idents(&c.value, &mut referenced_idents);
            }
            ItemKind::Struct(s) => {
                for fld in &s.fields {
                    collect_type_expr_names(&fld.ty, &mut referenced_types);
                }
                check_pascal(sources, "struct", &s.name, s.span, &mut out);
            }
            ItemKind::BitStruct(b) => {
                for fld in &b.fields {
                    collect_type_expr_names(&fld.ty, &mut referenced_types);
                }
                check_pascal(sources, "bitstruct", &b.name, b.span, &mut out);
            }
            ItemKind::Enum(e) => check_pascal(sources, "enum", &e.name, e.span, &mut out),
            ItemKind::TypeAlias(ta) => {
                collect_type_expr_names(&ta.ty, &mut referenced_types);
            }
            ItemKind::Effect(ef) => check_pascal(sources, "effect", &ef.name, ef.span, &mut out),
            ItemKind::Test(t) => {
                if t.body.stmts.is_empty() {
                    let r = sources.resolve(t.span);
                    out.push(LintWarning {
                        file: None,
                        code: "W002",
                        severity: "warning",
                        message: format!("test `{}` has an empty body", t.name),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("add `assert(...)` or `assert_eq(...)` checks".to_string()),
                    });
                } else {
                    lint_block_body(
                        sources,
                        &t.name,
                        &t.body,
                        &[],
                        &known_consts,
                        &known_variants,
                        &mut referenced_idents,
                        &mut referenced_types,
                        &mut out,
                    );
                }
            }
            ItemKind::Bench(b) => {
                lint_block_body(
                    sources,
                    &b.name,
                    &b.body,
                    &[],
                    &known_consts,
                    &known_variants,
                    &mut referenced_idents,
                    &mut referenced_types,
                    &mut out,
                );
            }
            _ => {}
        }
    }

    // W013: Unused private helper function
    for (fname, fspan) in private_fns {
        if !referenced_idents.contains(&fname) {
            let r = sources.resolve(fspan);
            out.push(LintWarning {
                file: None,
                code: "W013",
                severity: "warning",
                message: format!("private function `{fname}` is never used"),
                line: r.line_start,
                col: r.col_start,
                hint: Some(format!(
                    "remove `{fname}`, mark it `pub fn`, or prefix with `_{fname}`"
                )),
            });
        }
    }

    // W019: Unused local/package imports
    for imp in non_std_imports {
        let Some(mod_ns) = imp.path.last() else {
            continue;
        };
        let used_selective = !imp.items.is_empty()
            && imp.items.iter().any(|sym| {
                referenced_idents.contains(sym)
                    || referenced_types.contains(sym)
                    || referenced_idents.contains(&format!("{mod_ns}__{sym}"))
            });
        if !imp.items.is_empty() {
            if !used_selective {
                let r = sources.resolve(imp.span);
                let full = imp.path.join("::");
                out.push(LintWarning {
                    file: None,
                    code: "W019",
                    severity: "warning",
                    message: format!("unused import `{full}::{{{}}}`", imp.items.join(", ")),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some("remove the unused import".to_string()),
                });
            }
            continue;
        }
        let direct_ns_used = referenced_idents.contains(mod_ns)
            || imp
                .alias
                .as_ref()
                .is_some_and(|a| referenced_idents.contains(a));
        if direct_ns_used {
            continue;
        }
        // Check if any symbol injected from the imported module's file is referenced
        let mod_file_symbols = collect_imported_module_symbols(sources, ast, &imp.path);
        let any_sym_used = mod_file_symbols.iter().any(|sym| {
            referenced_idents.contains(sym)
                || referenced_types.contains(sym)
                || referenced_idents.contains(&format!("{mod_ns}__{sym}"))
        });
        // Only warn if we actually found the imported module's AST (avoid double-reporting on E0219)
        if !mod_file_symbols.is_empty() && !any_sym_used {
            let r = sources.resolve(imp.span);
            let full = imp.path.join("::");
            out.push(LintWarning {
                file: None,
                code: "W019",
                severity: "warning",
                message: format!("unused import `{full}`"),
                line: r.line_start,
                col: r.col_start,
                hint: Some(format!("remove unused `import {full}`")),
            });
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn lint_function(
    sources: &SourceMap,
    f: &FnDecl,
    report: &TypeCheckReport,
    strict_trusted: bool,
    known_consts: &BTreeSet<String>,
    known_variants: &BTreeSet<String>,
    referenced_idents: &mut BTreeSet<String>,
    referenced_types: &mut BTreeSet<String>,
    out: &mut Vec<LintWarning>,
) {
    // W004: Function naming convention (snake_case)
    if !is_snake_case(&f.sig.name) {
        let r = sources.resolve(f.sig.span);
        out.push(LintWarning {
            file: None,
            code: "W004",
            severity: "warning",
            message: format!("function `{}` should use `snake_case` naming", f.sig.name),
            line: r.line_start,
            col: r.col_start,
            hint: None,
        });
    }
    // W003: Unelided bounds checks -> suggest `where` refinement
    if let Some(summary) = report.fn_summaries.get(&f.sig.name)
        && summary.bounds_checks_total > summary.bounds_checks_elided
    {
        let unelided = summary.bounds_checks_total - summary.bounds_checks_elided;
        let r = sources.resolve(f.sig.span);
        out.push(LintWarning {
            file: None,
            code: "W003",
            severity: "warning",
            message: format!(
                "function `{}` has {unelided} runtime bounds check(s) that were not statically elided",
                f.sig.name
            ),
            line: r.line_start,
            col: r.col_start,
            hint: Some(
                "add a `where` refinement clause (e.g. `where buf.len >= Header.SIZE`) for zero-cost elision"
                    .to_string(),
            ),
        });
    }
    // W006: SysRaw audit notice
    if f.sig.needs.iter().any(|e| e == "SysRaw") {
        let r = sources.resolve(f.sig.span);
        out.push(LintWarning {
            file: None,
            code: "W006",
            severity: "note",
            message: format!(
                "function `{}` requests privileged `SysRaw` capability",
                f.sig.name
            ),
            line: r.line_start,
            col: r.col_start,
            hint: Some("keep `SysRaw` encapsulated inside a minimal `trusted` block".to_string()),
        });
    }
    // W007: Bare `trusted` block without a `requires(...)` contract (when `--strict-trusted` is set)
    if strict_trusted
        && let Some(summary) = report.fn_summaries.get(&f.sig.name)
        && summary.bare_trusted_blocks > 0
    {
        let r = sources.resolve(f.sig.span);
        out.push(LintWarning {
            file: None,
            code: "W007",
            severity: "warning",
            message: format!(
                "function `{}` has {} bare `trusted` block(s) without a `requires(...)` contract",
                f.sig.name, summary.bare_trusted_blocks
            ),
            line: r.line_start,
            col: r.col_start,
            hint: Some(
                "add `trusted requires(...) { ... }` to statically discharge safety preconditions at entry"
                    .to_string(),
            ),
        });
    }

    // Collect idents referenced in contracts (`where`, `ensures`, `decreases`)
    let mut contract_idents = BTreeSet::new();
    for w in &f.sig.where_clauses {
        collect_expr_idents(w, &mut contract_idents);
    }
    for e in &f.sig.ensures_clauses {
        collect_expr_idents(e, &mut contract_idents);
    }
    if let Some(d) = &f.sig.decreases {
        collect_expr_idents(d, &mut contract_idents);
    }
    for id in &contract_idents {
        referenced_idents.insert(id.clone());
    }

    let param_bindings: Vec<LocalLintVar> = f
        .sig
        .params
        .iter()
        .map(|p| LocalLintVar {
            name: p.name.clone(),
            is_var: p.mode == ParamMode::Inout,
            is_param: true,
            span: p.span,
            used: p.name.starts_with('_') || p.name == "self" || contract_idents.contains(&p.name),
            mutated: p.mode == ParamMode::Inout,
            handle_ctor: None,
            handle_discharged: true,
        })
        .collect();

    lint_block_body(
        sources,
        &f.sig.name,
        &f.body,
        &param_bindings,
        known_consts,
        known_variants,
        referenced_idents,
        referenced_types,
        out,
    );
}

#[derive(Debug, Clone)]
struct LocalLintVar {
    name: String,
    is_var: bool,
    is_param: bool,
    span: Span,
    used: bool,
    mutated: bool,
    handle_ctor: Option<&'static str>,
    handle_discharged: bool,
}

struct BodyLinter<'a> {
    sources: &'a SourceMap,
    scopes: Vec<Vec<LocalLintVar>>,
    known_consts: &'a BTreeSet<String>,
    known_variants: &'a BTreeSet<String>,
    referenced_idents: &'a mut BTreeSet<String>,
    referenced_types: &'a mut BTreeSet<String>,
    out: &'a mut Vec<LintWarning>,
    loop_depth: usize,
    sbuf_begin_span: Option<Span>,
    sbuf_finished: bool,
    html_begin_span: Option<Span>,
    html_finished: bool,
    tainted_dom_vars: BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn lint_block_body(
    sources: &SourceMap,
    fn_name: &str,
    block: &Block,
    initial_params: &[LocalLintVar],
    known_consts: &BTreeSet<String>,
    known_variants: &BTreeSet<String>,
    referenced_idents: &mut BTreeSet<String>,
    referenced_types: &mut BTreeSet<String>,
    out: &mut Vec<LintWarning>,
) {
    let mut linter = BodyLinter {
        sources,
        scopes: vec![initial_params.to_vec()],
        known_consts,
        known_variants,
        referenced_idents,
        referenced_types,
        out,
        loop_depth: 0,
        sbuf_begin_span: None,
        sbuf_finished: false,
        html_begin_span: None,
        html_finished: false,
        tainted_dom_vars: BTreeSet::new(),
    };
    linter.walk_block_stmts(block);
    linter.pop_scope();
    // W018: Unpaired `sbuf_begin()` or `dom::html_begin()`
    if !fn_name.ends_with("_begin") {
        if let Some(sp) = linter.sbuf_begin_span
            && !linter.sbuf_finished
        {
            let r = linter.sources.resolve(sp);
            linter.out.push(LintWarning {
                file: None,
                code: "W018",
                severity: "warning",
                message: "`sbuf_begin()` called without matching `sbuf_finish()` or `sbuf_write_stdout()`".to_string(),
                line: r.line_start,
                col: r.col_start,
                hint: Some("call `sbuf_finish()` (or `sbuf_write_stdout()`) to consume the thread-local string builder".to_string()),
            });
        }
        if let Some(sp) = linter.html_begin_span
            && !linter.html_finished
        {
            let r = linter.sources.resolve(sp);
            linter.out.push(LintWarning {
                file: None,
                code: "W018",
                severity: "warning",
                message: "`dom::html_begin()` called without matching `dom::html_commit()`"
                    .to_string(),
                line: r.line_start,
                col: r.col_start,
                hint: Some(
                    "call `dom::html_commit(selector)` to flush the HTML buffer into the DOM"
                        .to_string(),
                ),
            });
        }
    }
}

impl BodyLinter<'_> {
    fn push_scope(&mut self) {
        self.scopes.push(Vec::new());
    }

    fn pop_scope(&mut self) {
        let Some(scope) = self.scopes.pop() else {
            return;
        };
        for v in scope {
            if v.name.starts_with('_') || v.name == "self" {
                continue;
            }
            if !v.used {
                let r = self.sources.resolve(v.span);
                if v.is_param {
                    self.out.push(LintWarning {
                        file: None,
                        code: "W010",
                        severity: "warning",
                        message: format!("unused parameter `{}`", v.name),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(format!("prefix with `_{}` if intentionally unused", v.name)),
                    });
                } else {
                    self.out.push(LintWarning {
                        file: None,
                        code: "W008",
                        severity: "warning",
                        message: format!("unused variable `{}`", v.name),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(format!(
                            "prefix with `_{}` or remove the unused binding",
                            v.name
                        )),
                    });
                }
            } else if v.is_var && !v.is_param && !v.mutated {
                let r = self.sources.resolve(v.span);
                self.out.push(LintWarning {
                    file: None,
                    code: "W009",
                    severity: "warning",
                    message: format!(
                        "variable `{}` is declared `var` but never reassigned",
                        v.name
                    ),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some(format!("use `let {}` instead", v.name)),
                });
            }
            // W016: Raw handle allocated locally but never freed, returned, or passed out
            if v.used
                && !v.handle_discharged
                && let Some(ctor) = v.handle_ctor
            {
                let r = self.sources.resolve(v.span);
                let free_hint = handle_free_hint(ctor);
                self.out.push(LintWarning {
                    file: None,
                    code: "W016",
                    severity: "warning",
                    message: format!(
                        "handle `{}` created by `{ctor}` is never freed or returned (potential leak)",
                        v.name
                    ),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some(format!(
                        "free `{}` with `{free_hint}` (or `defer {free_hint}`)",
                        v.name
                    )),
                });
            }
        }
    }

    fn declare(&mut self, name: &str, is_var: bool, span: Span, used_initially: bool) {
        self.declare_with_init(name, is_var, span, used_initially, None);
    }

    fn declare_with_init(
        &mut self,
        name: &str,
        is_var: bool,
        span: Span,
        used_initially: bool,
        init_expr: Option<&Expr>,
    ) {
        if !name.starts_with('_') && name != "self" {
            // W011: Shadowing an active outer-scope variable
            let outer_len = self.scopes.len().saturating_sub(1);
            let shadows_outer = self.scopes[..outer_len]
                .iter()
                .any(|s| s.iter().any(|v| v.name == name));
            if shadows_outer {
                let r = self.sources.resolve(span);
                self.out.push(LintWarning {
                    file: None,
                    code: "W011",
                    severity: "warning",
                    message: format!("variable `{name}` shadows a binding from an outer scope"),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some(
                        "rename the inner binding to avoid accidental shadowing".to_string(),
                    ),
                });
            }
        }
        let handle_ctor = init_expr.and_then(expr_handle_ctor);
        if let Some(init) = init_expr {
            if is_tainted_dom_expr(init, &self.tainted_dom_vars) {
                self.tainted_dom_vars.insert(name.to_string());
            } else {
                self.tainted_dom_vars.remove(name);
            }
            // Assigning an existing handle variable directly to a new non-discard local transfers/aliases it
            if name != "_"
                && let ExprKind::Ident(src_id) = &init.kind
            {
                self.discharge_handle(src_id);
            }
        }
        if let Some(cur) = self.scopes.last_mut() {
            cur.push(LocalLintVar {
                name: name.to_string(),
                is_var,
                is_param: false,
                span,
                used: used_initially || name.starts_with('_'),
                mutated: false,
                handle_ctor,
                handle_discharged: handle_ctor.is_none(),
            });
        }
    }

    fn discharge_handle(&mut self, name: &str) {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(v) = scope.iter_mut().rev().find(|v| v.name == name) {
                v.handle_discharged = true;
                return;
            }
        }
    }

    fn discharge_handles_in_expr(&mut self, expr: &Expr) {
        let mut ids = BTreeSet::new();
        collect_expr_idents(expr, &mut ids);
        for id in ids {
            self.discharge_handle(&id);
        }
    }

    fn mark_used(&mut self, name: &str) {
        self.referenced_idents.insert(name.to_string());
        for scope in self.scopes.iter_mut().rev() {
            if let Some(v) = scope.iter_mut().rev().find(|v| v.name == name) {
                v.used = true;
                return;
            }
        }
    }

    fn mark_mutated(&mut self, name: &str, also_used: bool) {
        self.referenced_idents.insert(name.to_string());
        for scope in self.scopes.iter_mut().rev() {
            if let Some(v) = scope.iter_mut().rev().find(|v| v.name == name) {
                v.mutated = true;
                if also_used {
                    v.used = true;
                }
                return;
            }
        }
    }

    fn walk_block(&mut self, block: &Block) {
        self.push_scope();
        self.walk_block_stmts(block);
        self.pop_scope();
    }

    fn walk_block_stmts(&mut self, block: &Block) {
        let mut returned = false;
        let mut emitted_unreachable = false;
        for s in &block.stmts {
            if returned && !emitted_unreachable {
                let r = self.sources.resolve(s.span);
                self.out.push(LintWarning {
                    file: None,
                    code: "W005",
                    severity: "warning",
                    message: "unreachable statement after `return`".to_string(),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some("remove dead code after `return`".to_string()),
                });
                emitted_unreachable = true;
            }
            self.walk_stmt(s);
            if matches!(s.kind, StmtKind::Return(_)) {
                returned = true;
            }
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt) {
        match &stmt.kind {
            StmtKind::Let { name, ty, value } => {
                if let Some(t) = ty {
                    collect_type_expr_names(t, self.referenced_types);
                }
                self.walk_expr(value);
                self.declare_with_init(name, false, stmt.span, false, Some(value));
            }
            StmtKind::Var { name, ty, value } => {
                if let Some(t) = ty {
                    collect_type_expr_names(t, self.referenced_types);
                }
                self.walk_expr(value);
                self.declare_with_init(name, true, stmt.span, false, Some(value));
            }
            StmtKind::Return(opt) => {
                if let Some(e) = opt {
                    self.discharge_handles_in_expr(e);
                    self.walk_expr(e);
                }
            }
            StmtKind::Defer(body) => match body {
                DeferBody::Block(b) => self.walk_block(b),
                DeferBody::Expr(e) => self.walk_expr(e),
            },
            StmtKind::With { handler, body, .. } => {
                self.walk_expr(handler);
                self.walk_block(body);
            }
            StmtKind::Trusted { requires, body } => {
                for r in requires {
                    self.walk_expr(r);
                }
                self.walk_block(body);
            }
            StmtKind::For {
                binding,
                value_binding,
                iter,
                invariants,
                decreases,
                body,
                ..
            } => {
                self.walk_expr(iter);
                self.push_scope();
                self.declare(binding, false, stmt.span, false);
                if let Some(vb) = value_binding {
                    self.declare(vb, false, stmt.span, false);
                }
                for inv in invariants {
                    self.walk_expr(inv);
                }
                if let Some(dec) = decreases {
                    self.walk_expr(dec);
                }
                self.loop_depth += 1;
                self.walk_block_stmts(body);
                self.loop_depth -= 1;
                self.pop_scope();
            }
            StmtKind::While {
                cond,
                invariants,
                decreases,
                body,
            } => {
                // W021: `while false` never executes
                if matches!(cond.kind, ExprKind::Bool(false)) {
                    let r = self.sources.resolve(cond.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W021",
                        severity: "warning",
                        message: "constant `false` condition in `while` loop (body never executes)"
                            .to_string(),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("remove the dead loop or fix the condition".to_string()),
                    });
                }
                self.walk_expr(cond);
                for inv in invariants {
                    self.walk_expr(inv);
                }
                if let Some(dec) = decreases {
                    self.walk_expr(dec);
                }
                if body.stmts.is_empty() {
                    let r = self.sources.resolve(body.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W014",
                        severity: "warning",
                        message: "empty `while` loop body".to_string(),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("add loop logic or remove the empty loop".to_string()),
                    });
                }
                self.loop_depth += 1;
                self.walk_block(body);
                self.loop_depth -= 1;
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                // W021: Constant boolean condition in `if`
                if let ExprKind::Bool(b) = cond.kind {
                    let r = self.sources.resolve(cond.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W021",
                        severity: "warning",
                        message: format!("constant boolean condition `if {b}`"),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("simplify or remove the dead branch".to_string()),
                    });
                }
                self.walk_expr(cond);
                if then_block.stmts.is_empty() {
                    let r = self.sources.resolve(then_block.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W014",
                        severity: "warning",
                        message: "empty `if` block".to_string(),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("remove the empty branch or invert the condition".to_string()),
                    });
                }
                self.walk_block(then_block);
                if let Some(eb) = else_branch {
                    match eb.as_ref() {
                        ElseBranch::Block(eb_block) => {
                            if eb_block.stmts.is_empty() {
                                let r = self.sources.resolve(eb_block.span);
                                self.out.push(LintWarning {
                                    file: None,
                                    code: "W014",
                                    severity: "warning",
                                    message: "empty `else` block".to_string(),
                                    line: r.line_start,
                                    col: r.col_start,
                                    hint: Some("remove the redundant empty `else`".to_string()),
                                });
                            } else if !then_block.stmts.is_empty()
                                && blocks_structurally_equal(then_block, eb_block)
                            {
                                let r = self.sources.resolve(stmt.span);
                                self.out.push(LintWarning {
                                    file: None,
                                    code: "W012",
                                    severity: "warning",
                                    message: "`if` and `else` branches are identical".to_string(),
                                    line: r.line_start,
                                    col: r.col_start,
                                    hint: Some(
                                        "check for a copy-paste bug or simplify the branch"
                                            .to_string(),
                                    ),
                                });
                            }
                            self.walk_block(eb_block);
                        }
                        ElseBranch::If(nested_if) => self.walk_stmt(nested_if),
                    }
                }
            }
            StmtKind::Match { scrutinee, arms } => {
                self.walk_expr(scrutinee);
                self.lint_match_arms(arms);
            }
            StmtKind::Assign { target, op, value } => {
                // W017: Quadratic string concatenation inside a loop (`out = f"{out}..."` / `str_concat`)
                if self.loop_depth > 0
                    && matches!(op, tektite_syntax::ast::AssignOp::Assign)
                    && let ExprKind::Ident(lhs_name) = &target.kind
                    && is_self_string_concat(lhs_name, value)
                {
                    let r = self.sources.resolve(stmt.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W017",
                        severity: "warning",
                        message: format!(
                            "quadratic string concatenation on `{lhs_name}` inside a loop"
                        ),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(
                            "use `sbuf_begin()` / `sbuf_push_str()` / `sbuf_finish()` for O(n) string building"
                                .to_string(),
                        ),
                    });
                }
                // Track taint updates & handle escape on assignment
                if let ExprKind::Ident(lhs_name) = &target.kind {
                    if is_tainted_dom_expr(value, &self.tainted_dom_vars) {
                        self.tainted_dom_vars.insert(lhs_name.clone());
                    } else {
                        self.tainted_dom_vars.remove(lhs_name);
                    }
                }
                if let ExprKind::Ident(src_id) = &value.kind {
                    self.discharge_handle(src_id);
                }
                self.walk_expr(value);
                let is_compound = !matches!(op, tektite_syntax::ast::AssignOp::Assign);
                self.walk_assign_target(target, is_compound);
            }
            StmtKind::Expr(e) => self.walk_expr(e),
        }
    }

    fn walk_assign_target(&mut self, target: &Expr, is_compound: bool) {
        match &target.kind {
            ExprKind::Ident(n) => self.mark_mutated(n, is_compound),
            ExprKind::Field { base, .. } => self.walk_assign_target(base, true),
            ExprKind::Index { base, index } => {
                self.walk_assign_target(base, true);
                self.walk_expr(index);
            }
            _ => self.walk_expr(target),
        }
    }

    fn lint_match_arms(&mut self, arms: &[MatchArm]) {
        let mut seen_patterns: BTreeSet<String> = BTreeSet::new();
        let mut saw_unguarded_wildcard = false;
        for arm in arms {
            if saw_unguarded_wildcard {
                let r = self.sources.resolve(arm.span);
                self.out.push(LintWarning {
                    file: None,
                    code: "W015",
                    severity: "warning",
                    message: "unreachable `match` arm after wildcard `_`".to_string(),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some("remove the unreachable arm or move it before `_`".to_string()),
                });
            } else if arm.guard.is_none() {
                if let Pattern::Ident(name, sp) = &arm.pattern {
                    if self.known_consts.contains(name) {
                        self.referenced_idents.insert(name.clone());
                        if !seen_patterns.insert(name.clone()) {
                            let r = self.sources.resolve(arm.span);
                            self.out.push(LintWarning {
                                file: None,
                                code: "W015",
                                severity: "warning",
                                message: format!("duplicate `match` arm pattern `{name}`"),
                                line: r.line_start,
                                col: r.col_start,
                                hint: Some("remove or merge the duplicate `match` arm".to_string()),
                            });
                        }
                    } else if !self.known_variants.contains(name) && is_upper_snake_const(name) {
                        let r = self.sources.resolve(*sp);
                        self.out.push(LintWarning {
                            file: None,
                            code: "W023",
                            severity: "warning",
                            message: format!(
                                "`match` pattern `{name}` is not an in-scope `const` or enum variant; it acts as a catch-all variable binding"
                            ),
                            line: r.line_start,
                            col: r.col_start,
                            hint: Some(format!(
                                "import or declare `const {name}` to match its value, or use a lowercase name / `_` for a catch-all"
                            )),
                        });
                        saw_unguarded_wildcard = true;
                    }
                } else if let Some(key) = pattern_dup_key(&arm.pattern) {
                    if key == "_" {
                        saw_unguarded_wildcard = true;
                    } else if !seen_patterns.insert(key.clone()) {
                        let r = self.sources.resolve(arm.span);
                        self.out.push(LintWarning {
                            file: None,
                            code: "W015",
                            severity: "warning",
                            message: format!("duplicate `match` arm pattern `{key}`"),
                            line: r.line_start,
                            col: r.col_start,
                            hint: Some("remove or merge the duplicate `match` arm".to_string()),
                        });
                    }
                }
            }
            self.push_scope();
            self.declare_pattern_bindings(&arm.pattern);
            if let Some(g) = &arm.guard {
                self.walk_expr(g);
            }
            match &arm.body {
                MatchArmBody::Expr(e) => self.walk_expr(e),
                MatchArmBody::Block(b) => self.walk_block_stmts(b),
            }
            self.pop_scope();
        }
    }

    fn declare_pattern_bindings(&mut self, pat: &Pattern) {
        match pat {
            Pattern::Ident(n, sp) => {
                // Uppercase single ident may be a unit enum variant; don't warn unused on it.
                let is_variant_like = n.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                if !is_variant_like {
                    self.declare(n, false, *sp, false);
                }
            }
            Pattern::Variant { args, .. } => {
                for a in args {
                    self.declare_pattern_bindings(a);
                }
            }
            _ => {}
        }
    }

    fn walk_expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Ident(n) => self.mark_used(n),
            ExprKind::FStr(parts) => {
                for p in parts {
                    if let FStrPart::Expr(e) | FStrPart::Formatted(e, _) = p {
                        self.walk_expr(e);
                    }
                }
            }
            ExprKind::Call { callee, args, .. } => {
                if let ExprKind::Ident(fname) = &callee.kind {
                    // W018: Track sbuf / dom_html begin-finish pairs
                    match fname.as_str() {
                        "sbuf_begin" => {
                            self.sbuf_begin_span = Some(expr.span);
                            self.sbuf_finished = false;
                        }
                        "sbuf_finish" | "sbuf_write_stdout" | "web_resp_send_sbuf" => {
                            self.sbuf_finished = true;
                        }
                        "dom_html_begin" => {
                            self.html_begin_span = Some(expr.span);
                            self.html_finished = false;
                        }
                        "dom_html_commit" => {
                            self.html_finished = true;
                        }
                        _ => {}
                    }
                    // W020: Unescaped tainted user/DOM input into HTML sink
                    if matches!(fname.as_str(), "dom_set_html" | "dom_html_push") {
                        let html_arg = if fname == "dom_set_html" {
                            args.get(1)
                        } else {
                            args.first()
                        };
                        if let Some(arg) = html_arg {
                            self.check_unescaped_html_sink(&arg.value, arg.span);
                        }
                    }
                    // W016: Discharge handles freed, closed, or escaped via non-accessor calls
                    let is_free_fn = is_handle_free_fn(fname);
                    let is_accessor_fn = is_handle_non_escaping_fn(fname);
                    for (idx, a) in args.iter().enumerate() {
                        if is_free_fn || !is_accessor_fn || idx > 0 {
                            self.discharge_handles_in_expr(&a.value);
                        }
                    }
                } else {
                    for a in args {
                        self.discharge_handles_in_expr(&a.value);
                    }
                }
                self.walk_expr(callee);
                for a in args {
                    self.walk_expr(&a.value);
                }
            }
            ExprKind::MacroCall { args, .. } => {
                for a in args {
                    self.walk_expr(&a.value);
                }
            }
            ExprKind::Field { base, .. } => self.walk_expr(base),
            ExprKind::MethodCall {
                receiver,
                method,
                args,
                ..
            } => {
                self.referenced_idents.insert(method.clone());
                if let ExprKind::Ident(ns) = &receiver.kind
                    && ns == "dom"
                {
                    match method.as_str() {
                        "html_begin" => {
                            self.html_begin_span = Some(expr.span);
                            self.html_finished = false;
                        }
                        "html_commit" => {
                            self.html_finished = true;
                        }
                        "set_html" => {
                            if let Some(arg) = args.get(1) {
                                self.check_unescaped_html_sink(&arg.value, arg.span);
                            }
                        }
                        "html_push" => {
                            if let Some(arg) = args.first() {
                                self.check_unescaped_html_sink(&arg.value, arg.span);
                            }
                        }
                        _ => {}
                    }
                }
                if let ExprKind::Ident(rn) = &receiver.kind
                    && matches!(method.as_str(), "free" | "close" | "finish")
                {
                    self.discharge_handle(rn);
                }
                for a in args {
                    self.discharge_handles_in_expr(&a.value);
                }
                if let ExprKind::Ident(rn) = &receiver.kind
                    && matches!(
                        method.as_str(),
                        "push"
                            | "pop"
                            | "set"
                            | "set_i64"
                            | "insert"
                            | "remove"
                            | "del"
                            | "inc"
                            | "clear"
                            | "sort"
                            | "sort_numeric"
                            | "reverse"
                            | "dedup"
                            | "resize"
                            | "fill"
                            | "write"
                            | "append"
                    )
                {
                    self.mark_mutated(rn, true);
                } else {
                    self.walk_expr(receiver);
                }
                for a in args {
                    self.walk_expr(&a.value);
                }
            }
            ExprKind::Index { base, index } => {
                self.walk_expr(base);
                self.walk_expr(index);
            }
            ExprKind::Try(e) | ExprKind::Unwrap(e) => self.walk_expr(e),
            ExprKind::Catch {
                expr: inner,
                binding,
                handler,
            } => {
                self.walk_expr(inner);
                self.push_scope();
                if let Some(b) = binding {
                    self.declare(b, false, expr.span, false);
                }
                match handler {
                    CatchHandler::Block(b) => self.walk_block_stmts(b),
                    CatchHandler::Expr(e) => self.walk_expr(e),
                }
                self.pop_scope();
            }
            ExprKind::Unary { op, expr: inner } => {
                if matches!(op, UnaryOp::Inout)
                    && let ExprKind::Ident(n) = &inner.kind
                {
                    self.mark_mutated(n, true);
                } else {
                    self.walk_expr(inner);
                }
            }
            ExprKind::Binary { op, lhs, rhs } => {
                // W012: Suspicious identical operands on comparisons / logic / self-canceling ops
                // (intentionally excludes `==`/`!=` so IEEE-754 float NaN checks `x != x` stay clean)
                if matches!(
                    op,
                    BinaryOp::Lt
                        | BinaryOp::Le
                        | BinaryOp::Gt
                        | BinaryOp::Ge
                        | BinaryOp::And
                        | BinaryOp::Or
                        | BinaryOp::Sub
                        | BinaryOp::Div
                        | BinaryOp::BitXor
                ) && is_pure_side_effect_free(lhs)
                    && exprs_structurally_equal(lhs, rhs)
                {
                    let r = self.sources.resolve(expr.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W012",
                        severity: "warning",
                        message: "identical left and right operands in binary expression"
                            .to_string(),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(
                            "check for a typo or simplify the redundant expression".to_string(),
                        ),
                    });
                }
                // W022: Unparenthesized mixed bitwise/shift/arithmetic precedence traps
                self.check_precedence_trap(*op, lhs, rhs, expr.span);
                self.walk_expr(lhs);
                self.walk_expr(rhs);
            }
            ExprKind::Range { start, end, .. } => {
                self.walk_expr(start);
                self.walk_expr(end);
            }
            ExprKind::Closure { params, body } => {
                self.push_scope();
                for p in params {
                    self.declare(p, false, expr.span, true);
                }
                match body {
                    ClosureBody::Expr(e) => self.walk_expr(e),
                    ClosureBody::Block(b) => self.walk_block_stmts(b),
                }
                self.pop_scope();
            }
            ExprKind::Array(xs) | ExprKind::Tuple(xs) => {
                for x in xs {
                    self.discharge_handles_in_expr(x);
                    self.walk_expr(x);
                }
            }
            ExprKind::Record(fields) => {
                for (_, v) in fields {
                    self.discharge_handles_in_expr(v);
                    self.walk_expr(v);
                }
            }
            ExprKind::StructLit { name, fields } => {
                self.referenced_types.insert(name.clone());
                for (_, v) in fields {
                    self.discharge_handles_in_expr(v);
                    self.walk_expr(v);
                }
            }
            ExprKind::Block(b) => self.walk_block(b),
            ExprKind::If {
                cond,
                then_block,
                else_block,
            } => {
                if let ExprKind::Bool(b) = cond.kind {
                    let r = self.sources.resolve(cond.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W021",
                        severity: "warning",
                        message: format!("constant boolean condition `if {b}`"),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("simplify or remove the dead branch".to_string()),
                    });
                }
                self.walk_expr(cond);
                if !then_block.stmts.is_empty() && blocks_structurally_equal(then_block, else_block)
                {
                    let r = self.sources.resolve(expr.span);
                    self.out.push(LintWarning {
                        file: None,
                        code: "W012",
                        severity: "warning",
                        message: "`if` and `else` expression branches are identical".to_string(),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some("check for a copy-paste bug or simplify the branch".to_string()),
                    });
                }
                self.walk_block(then_block);
                self.walk_block(else_block);
            }
            ExprKind::Match { scrutinee, arms } => {
                self.walk_expr(scrutinee);
                self.lint_match_arms(arms);
            }
            ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Str(_)
            | ExprKind::Bool(_)
            | ExprKind::Null
            | ExprKind::ColumnRef(_)
            | ExprKind::Continue
            | ExprKind::Break => {}
        }
    }

    fn check_unescaped_html_sink(&mut self, expr: &Expr, span: Span) {
        if let Some(tainted_var) = find_unescaped_tainted_var(expr, &self.tainted_dom_vars) {
            let r = self.sources.resolve(span);
            self.out.push(LintWarning {
                file: None,
                code: "W020",
                severity: "warning",
                message: format!(
                    "potential XSS: unescaped user/DOM input `{tainted_var}` passed to HTML sink"
                ),
                line: r.line_start,
                col: r.col_start,
                hint: Some(format!(
                    "wrap `{tainted_var}` in `dom::escape_html({tainted_var})` or use `dom::html_push_esc(...)`"
                )),
            });
        }
    }

    fn check_precedence_trap(&mut self, op: BinaryOp, lhs: &Expr, rhs: &Expr, span: Span) {
        let mut warn = |msg: &str| {
            let r = self.sources.resolve(span);
            self.out.push(LintWarning {
                file: None,
                code: "W022",
                severity: "warning",
                message: msg.to_string(),
                line: r.line_start,
                col: r.col_start,
                hint: Some("add explicit parentheses to clarify operator precedence".to_string()),
            });
        };
        let is_unparen_bin = |e: &Expr, pred: fn(BinaryOp) -> bool| -> bool {
            matches!(&e.kind, ExprKind::Binary { op: cop, .. } if pred(*cop))
                && !is_parenthesized(self.sources, e.span)
        };
        match op {
            BinaryOp::Shl | BinaryOp::Shr => {
                let is_add_sub = |c: BinaryOp| matches!(c, BinaryOp::Add | BinaryOp::Sub);
                if is_unparen_bin(lhs, is_add_sub) || is_unparen_bin(rhs, is_add_sub) {
                    warn(
                        "unparenthesized `+`/`-` inside bit-shift (`+`/`-` binds tighter than `<<`/`>>`)",
                    );
                }
            }
            BinaryOp::BitOr => {
                let is_and_xor = |c: BinaryOp| matches!(c, BinaryOp::BitAnd | BinaryOp::BitXor);
                if is_unparen_bin(lhs, is_and_xor) || is_unparen_bin(rhs, is_and_xor) {
                    warn("unparenthesized `&`/`^` mixed with `|`");
                }
            }
            BinaryOp::BitXor => {
                let is_and = |c: BinaryOp| matches!(c, BinaryOp::BitAnd);
                if is_unparen_bin(lhs, is_and) || is_unparen_bin(rhs, is_and) {
                    warn("unparenthesized `&` mixed with `^`");
                }
            }
            _ => {}
        }
    }
}

fn expr_handle_ctor(expr: &Expr) -> Option<&'static str> {
    if let ExprKind::Call { callee, .. } = &expr.kind
        && let ExprKind::Ident(fname) = &callee.kind
    {
        return match fname.as_str() {
            "buf_new" => Some("buf_new"),
            "buf_from_str" => Some("buf_from_str"),
            "buf_read_file" => Some("buf_read_file"),
            "arr_new" => Some("arr_new"),
            "map_new" => Some("map_new"),
            "map_with_capacity" => Some("map_with_capacity"),
            "vec_new" => Some("vec_new"),
            "vec_with_capacity" => Some("vec_with_capacity"),
            "smap_new" => Some("smap_new"),
            "svec_new" => Some("svec_new"),
            "skeymap_new" => Some("skeymap_new"),
            "skeymap_with_capacity" => Some("skeymap_with_capacity"),
            "soa_new" => Some("soa_new"),
            "io_open_read" => Some("io_open_read"),
            "io_open_write" => Some("io_open_write"),
            "img_new" => Some("img_new"),
            "audio_new" => Some("audio_new"),
            "svg_new" => Some("svg_new"),
            "zip_new" => Some("zip_new"),
            "ui_app_new" => Some("ui_app_new"),
            _ => None,
        };
    }
    None
}

fn handle_free_hint(ctor: &str) -> &'static str {
    if ctor.starts_with("buf_") {
        "buf_free(h)"
    } else if ctor.starts_with("arr_") {
        "arr_free(h)"
    } else if ctor.starts_with("map_") {
        "map_free(h)"
    } else if ctor.starts_with("vec_") {
        "vec_free(h)"
    } else if ctor.starts_with("smap_") {
        "smap_free(h)"
    } else if ctor.starts_with("svec_") {
        "svec_free(h)"
    } else if ctor.starts_with("skeymap_") {
        "skeymap_free(h)"
    } else if ctor.starts_with("soa_") {
        "soa_free(h)"
    } else if ctor.starts_with("io_") {
        "io_close(h)"
    } else if ctor.starts_with("img_") {
        "img_free(h)"
    } else if ctor.starts_with("audio_") {
        "audio_free(h)"
    } else if ctor.starts_with("svg_") {
        "svg_free(h)"
    } else if ctor.starts_with("zip_") {
        "zip_finish(h)"
    } else {
        "ui_app_free(h)"
    }
}

fn is_handle_free_fn(name: &str) -> bool {
    name.ends_with("_free")
        || matches!(
            name,
            "io_close" | "zip_finish" | "net_close" | "tls_close" | "http_close" | "web_conn_close"
        )
}

fn is_handle_non_escaping_fn(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "buf_", "arr_", "map_", "vec_", "smap_", "svec_", "skeymap_", "soa_", "io_", "img_",
        "audio_", "svg_", "zip_", "ui_",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p)) && !is_handle_free_fn(name)
}

fn is_self_string_concat(lhs_name: &str, rhs: &Expr) -> bool {
    match &rhs.kind {
        ExprKind::FStr(parts) => parts.iter().any(|p| {
            matches!(p, FStrPart::Expr(e) | FStrPart::Formatted(e, _) if matches!(&e.kind, ExprKind::Ident(n) if n == lhs_name))
        }),
        ExprKind::Call { callee, args, .. } => {
            matches!(&callee.kind, ExprKind::Ident(f) if f == "str_concat")
                && args
                    .iter()
                    .any(|a| matches!(&a.value.kind, ExprKind::Ident(n) if n == lhs_name))
        }
        _ => false,
    }
}

fn is_tainted_dom_expr(expr: &Expr, tainted: &BTreeSet<String>) -> bool {
    match &expr.kind {
        ExprKind::Ident(n) => tainted.contains(n),
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Ident(fname) = &callee.kind {
                if matches!(
                    fname.as_str(),
                    "dom_escape_html" | "web_html_escape" | "str_from_i64" | "str_from_bool"
                ) {
                    return false;
                }
                if matches!(
                    fname.as_str(),
                    "dom_get_value"
                        | "dom_get_text"
                        | "dom_event_value"
                        | "dom_event_id"
                        | "dom_fetch"
                        | "dom_storage_get"
                        | "dom_store_get"
                        | "dom_store_field"
                        | "web_req_body"
                        | "web_req_header"
                        | "web_req_cookie"
                        | "web_query"
                        | "web_param"
                        | "web_form_get"
                        | "web_json_get"
                        | "http_req_body"
                        | "http_req_uri"
                ) {
                    return true;
                }
                if matches!(
                    fname.as_str(),
                    "str_concat" | "str_trim" | "str_slice" | "str_to_lower" | "str_to_upper"
                ) {
                    return args.iter().any(|a| is_tainted_dom_expr(&a.value, tainted));
                }
            }
            false
        }
        ExprKind::MethodCall {
            receiver, method, ..
        } => {
            if let ExprKind::Ident(ns) = &receiver.kind
                && ns == "dom"
            {
                if method == "escape_html" {
                    return false;
                }
                if matches!(
                    method.as_str(),
                    "get_value"
                        | "get_text"
                        | "event_value"
                        | "event_id"
                        | "fetch"
                        | "storage_get"
                        | "store_get"
                        | "store_field"
                ) {
                    return true;
                }
            }
            if matches!(
                method.as_str(),
                "trim" | "slice" | "to_lower" | "to_upper" | "replace"
            ) {
                return is_tainted_dom_expr(receiver, tainted);
            }
            false
        }
        ExprKind::FStr(parts) => parts
            .iter()
            .any(|p| matches!(p, FStrPart::Expr(e) | FStrPart::Formatted(e, _) if is_tainted_dom_expr(e, tainted))),
        _ => false,
    }
}

fn find_unescaped_tainted_var(expr: &Expr, tainted: &BTreeSet<String>) -> Option<String> {
    if tainted.is_empty() {
        return None;
    }
    match &expr.kind {
        ExprKind::Ident(n) if tainted.contains(n) => Some(n.clone()),
        ExprKind::FStr(parts) => {
            for p in parts {
                if let FStrPart::Expr(e) | FStrPart::Formatted(e, _) = p
                    && let Some(hit) = find_unescaped_tainted_var(e, tainted)
                {
                    return Some(hit);
                }
            }
            None
        }
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Ident(fname) = &callee.kind
                && matches!(
                    fname.as_str(),
                    "dom_escape_html" | "web_html_escape" | "str_from_i64" | "str_from_bool"
                )
            {
                return None;
            }
            if let ExprKind::Ident(fname) = &callee.kind
                && matches!(fname.as_str(), "str_concat" | "str_trim" | "str_slice")
            {
                for a in args {
                    if let Some(hit) = find_unescaped_tainted_var(&a.value, tainted) {
                        return Some(hit);
                    }
                }
            }
            None
        }
        ExprKind::MethodCall {
            receiver, method, ..
        } => {
            if let ExprKind::Ident(ns) = &receiver.kind
                && (ns == "dom" && method == "escape_html" || ns == "dom_ui" || ns == "dom_charts")
            {
                return None;
            }
            if matches!(method.as_str(), "trim" | "slice" | "to_lower" | "to_upper") {
                return find_unescaped_tainted_var(receiver, tainted);
            }
            None
        }
        _ => None,
    }
}

fn is_parenthesized(sources: &SourceMap, span: Span) -> bool {
    let Some(sf) = sources.get(span.file) else {
        return false;
    };
    let s = sf.source.as_bytes();
    let start = (span.start as usize).min(s.len());
    let end = (span.end as usize).min(s.len());
    // Check if the expression span itself starts with `(` and ends with `)`, OR is immediately
    // enclosed by `(` ... `)` ignoring whitespace.
    if start < end && s[start] == b'(' && s[end - 1] == b')' {
        return true;
    }
    let before = sf.source[..start].trim_end();
    let after = sf.source[end..].trim_start();
    before.ends_with('(') && after.starts_with(')')
}

fn collect_type_expr_names(ty: &tektite_syntax::ast::TypeExpr, out: &mut BTreeSet<String>) {
    match &ty.kind {
        tektite_syntax::ast::TypeKind::Named { name, args } => {
            out.insert(name.clone());
            for a in args {
                collect_type_expr_names(a, out);
            }
        }
        tektite_syntax::ast::TypeKind::Table(inner) => collect_type_expr_names(inner, out),
        tektite_syntax::ast::TypeKind::Schema(cols) => {
            for (_, t) in cols {
                collect_type_expr_names(t, out);
            }
        }
        tektite_syntax::ast::TypeKind::Tuple(ts) => {
            for t in ts {
                collect_type_expr_names(t, out);
            }
        }
        tektite_syntax::ast::TypeKind::Array { elem, .. } => collect_type_expr_names(elem, out),
    }
}

fn collect_fn_sig_types(sig: &tektite_syntax::ast::FnSig, out: &mut BTreeSet<String>) {
    for p in &sig.params {
        collect_type_expr_names(&p.ty, out);
    }
    if let Some(rt) = &sig.ret_ty {
        collect_type_expr_names(rt, out);
    }
    for et in &sig.error_types {
        collect_type_expr_names(et, out);
    }
}

fn collect_imported_module_symbols(
    sources: &SourceMap,
    ast: &tektite_syntax::Program,
    imp_path: &[String],
) -> BTreeSet<String> {
    let mut syms = BTreeSet::new();
    let Some(mod_ns) = imp_path.last() else {
        return syms;
    };
    let expected_suffix = format!("{}.tek", imp_path.join("/"));
    let expected_mod = format!("{}/mod.tek", imp_path.join("/"));
    let expected_leaf = format!("{mod_ns}.tek");
    let expected_pkg = imp_path.first().map(|p| p.replace('_', "-"));
    for item in &ast.items {
        if item.span.file == ast.span.file {
            continue;
        }
        let Some(sf) = sources.get(item.span.file) else {
            continue;
        };
        let norm = sf.name.replace('\\', "/");
        let matches_file = norm.ends_with(&expected_suffix)
            || norm.ends_with(&expected_mod)
            || norm.ends_with(&expected_leaf)
            || expected_pkg.as_ref().is_some_and(|pk| {
                norm.contains(&format!("/{pk}/")) || norm.contains(&format!("/{}/", imp_path[0]))
            });
        if !matches_file {
            continue;
        }
        let push_name = |raw: &str, out: &mut BTreeSet<String>| {
            out.insert(raw.to_string());
            if let Some(stripped) = raw.strip_prefix(&format!("{mod_ns}__")) {
                out.insert(stripped.to_string());
            }
        };
        match &item.kind {
            ItemKind::Fn(f) => push_name(&f.sig.name, &mut syms),
            ItemKind::Struct(s) => push_name(&s.name, &mut syms),
            ItemKind::BitStruct(b) => push_name(&b.name, &mut syms),
            ItemKind::Enum(e) => push_name(&e.name, &mut syms),
            ItemKind::Const(c) => push_name(&c.name, &mut syms),
            ItemKind::TypeAlias(t) => push_name(&t.name, &mut syms),
            ItemKind::Effect(ef) => push_name(&ef.name, &mut syms),
            ItemKind::Trait(tr) => push_name(&tr.name, &mut syms),
            _ => {}
        }
    }
    syms
}

fn collect_expr_idents(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Ident(n) => {
            out.insert(n.clone());
        }
        ExprKind::FStr(parts) => {
            for p in parts {
                if let FStrPart::Expr(e) | FStrPart::Formatted(e, _) = p {
                    collect_expr_idents(e, out);
                }
            }
        }
        ExprKind::Call { callee, args, .. } => {
            collect_expr_idents(callee, out);
            for a in args {
                collect_expr_idents(&a.value, out);
            }
        }
        ExprKind::MacroCall { args, .. } => {
            for a in args {
                collect_expr_idents(&a.value, out);
            }
        }
        ExprKind::Field { base, .. } => collect_expr_idents(base, out),
        ExprKind::MethodCall {
            receiver,
            method,
            args,
            ..
        } => {
            out.insert(method.clone());
            collect_expr_idents(receiver, out);
            for a in args {
                collect_expr_idents(&a.value, out);
            }
        }
        ExprKind::Index { base, index } => {
            collect_expr_idents(base, out);
            collect_expr_idents(index, out);
        }
        ExprKind::Try(e) | ExprKind::Unwrap(e) | ExprKind::Unary { expr: e, .. } => {
            collect_expr_idents(e, out);
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_idents(lhs, out);
            collect_expr_idents(rhs, out);
        }
        ExprKind::Range { start, end, .. } => {
            collect_expr_idents(start, out);
            collect_expr_idents(end, out);
        }
        ExprKind::Array(xs) | ExprKind::Tuple(xs) => {
            for x in xs {
                collect_expr_idents(x, out);
            }
        }
        ExprKind::Record(fields) | ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_expr_idents(v, out);
            }
        }
        _ => {}
    }
}

fn is_upper_snake_const(name: &str) -> bool {
    let mut upper_count = 0usize;
    for ch in name.chars() {
        if ch.is_ascii_uppercase() {
            upper_count += 1;
        } else if !ch.is_ascii_digit() && ch != '_' {
            return false;
        }
    }
    upper_count >= 2 && (name.contains('_') || name.len() >= 3)
}

fn pattern_dup_key(pat: &Pattern) -> Option<String> {
    match pat {
        Pattern::Wildcard(_) => Some("_".to_string()),
        Pattern::Int(n, _) => Some(n.to_string()),
        Pattern::Str(s, _) => Some(format!("{s:?}")),
        Pattern::Bool(b, _) => Some(b.to_string()),
        Pattern::Null(_) => Some("null".to_string()),
        Pattern::Variant { path, args, .. } if args.is_empty() => Some(path.join("::")),
        _ => None,
    }
}

fn is_pure_side_effect_free(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Bool(_)
        | ExprKind::Null
        | ExprKind::Ident(_)
        | ExprKind::ColumnRef(_) => true,
        ExprKind::Field { base, .. } => is_pure_side_effect_free(base),
        ExprKind::Index { base, index } => {
            is_pure_side_effect_free(base) && is_pure_side_effect_free(index)
        }
        ExprKind::Unary { expr: e, .. } => is_pure_side_effect_free(e),
        ExprKind::Binary { lhs, rhs, .. } => {
            is_pure_side_effect_free(lhs) && is_pure_side_effect_free(rhs)
        }
        _ => false,
    }
}

fn exprs_structurally_equal(a: &Expr, b: &Expr) -> bool {
    match (&a.kind, &b.kind) {
        (ExprKind::Int(x), ExprKind::Int(y)) => x == y,
        (ExprKind::Float(x), ExprKind::Float(y)) => x.to_bits() == y.to_bits(),
        (ExprKind::Str(x), ExprKind::Str(y)) => x == y,
        (ExprKind::Bool(x), ExprKind::Bool(y)) => x == y,
        (ExprKind::Null, ExprKind::Null)
        | (ExprKind::Continue, ExprKind::Continue)
        | (ExprKind::Break, ExprKind::Break) => true,
        (ExprKind::Ident(x), ExprKind::Ident(y)) => x == y,
        (ExprKind::ColumnRef(x), ExprKind::ColumnRef(y)) => x == y,
        (
            ExprKind::Field {
                base: ba,
                field: fa,
            },
            ExprKind::Field {
                base: bb,
                field: fb,
            },
        ) => fa == fb && exprs_structurally_equal(ba, bb),
        (
            ExprKind::Index {
                base: ba,
                index: ia,
            },
            ExprKind::Index {
                base: bb,
                index: ib,
            },
        ) => exprs_structurally_equal(ba, bb) && exprs_structurally_equal(ia, ib),
        (ExprKind::Unary { op: oa, expr: ea }, ExprKind::Unary { op: ob, expr: eb }) => {
            oa == ob && exprs_structurally_equal(ea, eb)
        }
        (
            ExprKind::Binary {
                op: oa,
                lhs: la,
                rhs: ra,
            },
            ExprKind::Binary {
                op: ob,
                lhs: lb,
                rhs: rb,
            },
        ) => oa == ob && exprs_structurally_equal(la, lb) && exprs_structurally_equal(ra, rb),
        (
            ExprKind::Call {
                callee: ca,
                args: aa,
                ..
            },
            ExprKind::Call {
                callee: cb,
                args: ab,
                ..
            },
        ) => {
            aa.len() == ab.len()
                && exprs_structurally_equal(ca, cb)
                && aa
                    .iter()
                    .zip(ab)
                    .all(|(x, y)| x.name == y.name && exprs_structurally_equal(&x.value, &y.value))
        }
        (
            ExprKind::MethodCall {
                receiver: ra,
                method: ma,
                args: aa,
                ..
            },
            ExprKind::MethodCall {
                receiver: rb,
                method: mb,
                args: ab,
                ..
            },
        ) => {
            ma == mb
                && aa.len() == ab.len()
                && exprs_structurally_equal(ra, rb)
                && aa
                    .iter()
                    .zip(ab)
                    .all(|(x, y)| x.name == y.name && exprs_structurally_equal(&x.value, &y.value))
        }
        _ => false,
    }
}

fn stmts_structurally_equal(a: &Stmt, b: &Stmt) -> bool {
    match (&a.kind, &b.kind) {
        (StmtKind::Return(Some(ea)), StmtKind::Return(Some(eb))) => {
            exprs_structurally_equal(ea, eb)
        }
        (StmtKind::Return(None), StmtKind::Return(None)) => true,
        (StmtKind::Expr(ea), StmtKind::Expr(eb)) => exprs_structurally_equal(ea, eb),
        (
            StmtKind::Assign {
                target: ta,
                op: oa,
                value: va,
            },
            StmtKind::Assign {
                target: tb,
                op: ob,
                value: vb,
            },
        ) => oa == ob && exprs_structurally_equal(ta, tb) && exprs_structurally_equal(va, vb),
        (
            StmtKind::Let {
                name: na,
                value: va,
                ..
            },
            StmtKind::Let {
                name: nb,
                value: vb,
                ..
            },
        )
        | (
            StmtKind::Var {
                name: na,
                value: va,
                ..
            },
            StmtKind::Var {
                name: nb,
                value: vb,
                ..
            },
        ) => na == nb && exprs_structurally_equal(va, vb),
        _ => false,
    }
}

fn blocks_structurally_equal(a: &Block, b: &Block) -> bool {
    a.stmts.len() == b.stmts.len()
        && a.stmts
            .iter()
            .zip(&b.stmts)
            .all(|(x, y)| stmts_structurally_equal(x, y))
}

fn check_pascal(
    sources: &SourceMap,
    kind: &str,
    name: &str,
    span: Span,
    out: &mut Vec<LintWarning>,
) {
    if !is_pascal_case(name) {
        let r = sources.resolve(span);
        out.push(LintWarning {
            file: None,
            code: "W004",
            severity: "warning",
            message: format!("{kind} `{name}` should use `PascalCase` naming"),
            line: r.line_start,
            col: r.col_start,
            hint: None,
        });
    }
}

fn is_snake_case(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_pascal_case(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase() && !s.contains('_')
}

// ---------- Compiler-Accurate ANSI Terminal Syntax Highlighter (`tektite highlight`) ----------

const RESET: &str = "\x1b[0m";
const KW: &str = "\x1b[1;35m"; // bold magenta
const TY: &str = "\x1b[36m"; // cyan
const FN: &str = "\x1b[34m"; // blue
const NUM: &str = "\x1b[33m"; // yellow/orange
const STR: &str = "\x1b[32m"; // green
const CMT: &str = "\x1b[90m"; // dim gray
const DIR: &str = "\x1b[1;33m"; // bold yellow (shebang / //! schema)

/// Highlight Tektite `.tek` source code with ANSI escape codes using `tektite-syntax`'s real lexer.
#[must_use]
pub fn highlight_ansi(src: &str) -> String {
    let mut diags = DiagBag::new();
    let lex_out = lex(FileId(0), src, &mut diags);

    let mut out = String::with_capacity(src.len() + 256);
    let mut cursor = 0usize;

    let emit_gap = |out: &mut String, gap: &str| {
        // Color shebangs, `//!` directives, and `//` / `/* */` comments inside gaps between tokens
        let mut i = 0usize;
        let bytes = gap.as_bytes();
        while i < bytes.len() {
            if gap[i..].starts_with("#!") || gap[i..].starts_with("//!") {
                let end = gap[i..].find('\n').map_or(bytes.len(), |off| i + off);
                out.push_str(DIR);
                out.push_str(&gap[i..end]);
                out.push_str(RESET);
                i = end;
            } else if gap[i..].starts_with("//") {
                let end = gap[i..].find('\n').map_or(bytes.len(), |off| i + off);
                out.push_str(CMT);
                out.push_str(&gap[i..end]);
                out.push_str(RESET);
                i = end;
            } else if gap[i..].starts_with("/*") {
                let end = gap[i..].find("*/").map_or(bytes.len(), |off| i + off + 2);
                out.push_str(CMT);
                out.push_str(&gap[i..end]);
                out.push_str(RESET);
                i = end;
            } else {
                let ch = gap[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    };

    for (idx, tok) in lex_out.tokens.iter().enumerate() {
        if tok.kind == TokenKind::Eof {
            break;
        }
        let start = (tok.span.start as usize).min(src.len());
        let end = (tok.span.end as usize).min(src.len());
        if start > cursor {
            emit_gap(&mut out, &src[cursor..start]);
        }
        let text = &src[start..end];
        let next_is_lparen = lex_out
            .tokens
            .get(idx + 1)
            .is_some_and(|t| t.kind == TokenKind::LParen);

        let color = match &tok.kind {
            TokenKind::Pub
            | TokenKind::Fn
            | TokenKind::Struct
            | TokenKind::Linear
            | TokenKind::BitStruct
            | TokenKind::Enum
            | TokenKind::Type
            | TokenKind::Effect
            | TokenKind::Import
            | TokenKind::As
            | TokenKind::Test
            | TokenKind::Bench
            | TokenKind::Needs
            | TokenKind::Where
            | TokenKind::Let
            | TokenKind::Var
            | TokenKind::Return
            | TokenKind::Defer
            | TokenKind::With
            | TokenKind::Trusted
            | TokenKind::Par
            | TokenKind::For
            | TokenKind::In
            | TokenKind::While
            | TokenKind::If
            | TokenKind::Else
            | TokenKind::Match
            | TokenKind::Inout
            | TokenKind::Sink
            | TokenKind::Catch
            | TokenKind::Continue
            | TokenKind::Break
            | TokenKind::True
            | TokenKind::False
            | TokenKind::Null => Some(KW),
            TokenKind::Int(_) | TokenKind::Float(_) => Some(NUM),
            TokenKind::Str(_) => Some(STR),
            TokenKind::Ident(name) => {
                if matches!(
                    name.as_str(),
                    "derive"
                        | "endian"
                        | "export"
                        | "repr"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "isize"
                        | "u8"
                        | "u16"
                        | "u32"
                        | "u64"
                        | "usize"
                        | "f32"
                        | "f64"
                        | "bool"
                        | "Str"
                        | "Path"
                        | "Slice"
                        | "Vec"
                        | "Map"
                ) || name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                {
                    Some(TY)
                } else if next_is_lparen {
                    Some(FN)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(c) = color {
            out.push_str(c);
            out.push_str(text);
            out.push_str(RESET);
        } else {
            out.push_str(text);
        }
        cursor = end;
    }
    if cursor < src.len() {
        emit_gap(&mut out, &src[cursor..]);
    }
    out
}
