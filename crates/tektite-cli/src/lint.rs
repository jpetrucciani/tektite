#![forbid(unsafe_code)]

//! Tektite static linter (`tektite lint`) and ANSI terminal syntax highlighter (`tektite highlight`).

use serde::Serialize;
use std::collections::BTreeSet;
use tektite_diag::DiagBag;
use tektite_hir::HirModule;
use tektite_span::{FileId, SourceMap, Span};
use tektite_syntax::ast::{ItemKind, Stmt, StmtKind};
use tektite_syntax::lexer::lex;
use tektite_syntax::token::TokenKind;
use tektite_types::TypeCheckReport;

#[derive(Debug, Clone, Serialize)]
pub struct LintWarning {
    pub code: &'static str,
    pub severity: &'static str,
    pub message: String,
    pub line: u32,
    pub col: u32,
    pub hint: Option<String>,
}

/// Run Tektite's built-in static linter (`W001`–`W007`) over an already-parsed & checked module.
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

    for item in &ast.items {
        match &item.kind {
            ItemKind::Import(imp) => {
                let full = imp.path.join("::");
                if !seen_imports.insert(full.clone()) {
                    let r = sources.resolve(imp.span);
                    out.push(LintWarning {
                        code: "W001",
                        severity: "warning",
                        message: format!("duplicate import `{full}`"),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(format!("remove redundant `import {full}`")),
                    });
                }
            }
            ItemKind::Fn(f) => {
                // W004: Function naming convention (snake_case)
                if !is_snake_case(&f.sig.name) {
                    let r = sources.resolve(f.sig.span);
                    out.push(LintWarning {
                        code: "W004",
                        severity: "warning",
                        message: format!(
                            "function `{}` should use `snake_case` naming",
                            f.sig.name
                        ),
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
                        code: "W006",
                        severity: "note",
                        message: format!(
                            "function `{}` requests privileged `SysRaw` capability",
                            f.sig.name
                        ),
                        line: r.line_start,
                        col: r.col_start,
                        hint: Some(
                            "keep `SysRaw` encapsulated inside a minimal `trusted` block"
                                .to_string(),
                        ),
                    });
                }
                // W007: Bare `trusted` block without a `requires(...)` contract (when `--strict-trusted` is set)
                if strict_trusted
                    && let Some(summary) = report.fn_summaries.get(&f.sig.name)
                    && summary.bare_trusted_blocks > 0
                {
                    let r = sources.resolve(f.sig.span);
                    out.push(LintWarning {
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
                // W005: Unreachable statement after `return`
                check_unreachable(sources, &f.body.stmts, &mut out);
            }
            ItemKind::Struct(s) => check_pascal(sources, "struct", &s.name, s.span, &mut out),
            ItemKind::BitStruct(b) => check_pascal(sources, "bitstruct", &b.name, b.span, &mut out),
            ItemKind::Enum(e) => check_pascal(sources, "enum", &e.name, e.span, &mut out),
            ItemKind::Effect(ef) => check_pascal(sources, "effect", &ef.name, ef.span, &mut out),
            ItemKind::Test(t) if t.body.stmts.is_empty() => {
                let r = sources.resolve(t.span);
                out.push(LintWarning {
                    code: "W002",
                    severity: "warning",
                    message: format!("test `{}` has an empty body", t.name),
                    line: r.line_start,
                    col: r.col_start,
                    hint: Some("add `assert(...)` or `assert_eq(...)` checks".to_string()),
                });
            }
            _ => {}
        }
    }

    out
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
            code: "W004",
            severity: "warning",
            message: format!("{kind} `{name}` should use `PascalCase` naming"),
            line: r.line_start,
            col: r.col_start,
            hint: None,
        });
    }
}

fn check_unreachable(sources: &SourceMap, stmts: &[Stmt], out: &mut Vec<LintWarning>) {
    let mut returned = false;
    for s in stmts {
        if returned {
            let r = sources.resolve(s.span);
            out.push(LintWarning {
                code: "W005",
                severity: "warning",
                message: "unreachable statement after `return`".to_string(),
                line: r.line_start,
                col: r.col_start,
                hint: Some("remove dead code after `return`".to_string()),
            });
            break;
        }
        if matches!(s.kind, StmtKind::Return(_)) {
            returned = true;
        }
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
