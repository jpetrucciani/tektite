#![forbid(unsafe_code)]

//! Full-featured, sub-millisecond Language Server Protocol (`tektite lsp`) over stdio JSON-RPC 2.0.
//!
//! Capabilities:
//! - Real-time compiler diagnostics + `tektite lint` warnings (`publishDiagnostics`)
//! - Cursor-aware rich Markdown `hover` (signatures, bitstruct byte layouts, bounds-elision counts)
//! - Go-to-definition (`textDocument/definition`)
//! - Document outline symbols (`textDocument/documentSymbol`)
//! - Context-aware auto-completion (`textDocument/completion`)
//! - Format-on-save (`textDocument/formatting`)
//! - Structured quick-fix code actions (`textDocument/codeAction`)
//! - Inlay hints (`textDocument/inlayHint`: bitstruct sizes & bounds-check elision proofs)
//! - Compiler-accurate semantic syntax highlighting (`textDocument/semanticTokens/full`)

use crate::lint::lint_module;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_span::{FileId, SourceMap};
use tektite_syntax::ast::ItemKind;
use tektite_syntax::lexer::lex;
use tektite_syntax::token::TokenKind;
use tektite_syntax::{format_program, parse};
use tektite_types::{CapabilityPolicy, check_module};

const SEMANTIC_TOKEN_TYPES: &[&str] = &[
    "keyword",   // 0
    "type",      // 1
    "struct",    // 2
    "enum",      // 3
    "function",  // 4
    "variable",  // 5
    "number",    // 6
    "string",    // 7
    "operator",  // 8
    "decorator", // 9
];

#[derive(Default)]
pub struct LspState {
    docs: BTreeMap<String, String>,
    workspace_root: Option<PathBuf>,
    shutdown: bool,
}

impl LspState {
    /// Process a single LSP JSON-RPC request/notification and return zero or more outbound frames.
    pub fn handle_message(&mut self, msg: &Value) -> Vec<Value> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(root_uri) = msg.pointer("/params/rootUri").and_then(Value::as_str)
                    && let Some(p) = uri_to_path(root_uri)
                {
                    self.workspace_root = Some(p);
                } else if let Some(root_path) =
                    msg.pointer("/params/rootPath").and_then(Value::as_str)
                {
                    self.workspace_root = Some(PathBuf::from(root_path));
                }
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1,
                            "hoverProvider": true,
                            "definitionProvider": true,
                            "referencesProvider": true,
                            "renameProvider": {
                                "prepareProvider": true
                            },
                            "documentSymbolProvider": true,
                            "workspaceSymbolProvider": true,
                            "completionProvider": {
                                "triggerCharacters": [".", ":"]
                            },
                            "codeActionProvider": true,
                            "documentFormattingProvider": true,
                            "inlayHintProvider": true,
                            "semanticTokensProvider": {
                                "legend": {
                                    "tokenTypes": SEMANTIC_TOKEN_TYPES,
                                    "tokenModifiers": []
                                },
                                "full": true
                            }
                        },
                        "serverInfo": {
                            "name": "tektite-lsp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })]
            }
            "initialized" => Vec::new(),
            "shutdown" => {
                self.shutdown = true;
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": Value::Null
                })]
            }
            "textDocument/didOpen" => {
                if let Some(td) = msg.pointer("/params/textDocument")
                    && let (Some(uri), Some(text)) = (
                        td.get("uri").and_then(Value::as_str),
                        td.get("text").and_then(Value::as_str),
                    )
                {
                    self.docs.insert(uri.to_string(), text.to_string());
                    return vec![publish_diagnostics(uri, text)];
                }
                Vec::new()
            }
            "textDocument/didChange" => {
                if let Some(uri) = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    && let Some(text) = msg
                        .pointer("/params/contentChanges/0/text")
                        .and_then(Value::as_str)
                {
                    self.docs.insert(uri.to_string(), text.to_string());
                    return vec![publish_diagnostics(uri, text)];
                }
                Vec::new()
            }
            "textDocument/didClose" => {
                if let Some(uri) = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                {
                    self.docs.remove(uri);
                    return vec![json!({
                        "jsonrpc": "2.0",
                        "method": "textDocument/publishDiagnostics",
                        "params": { "uri": uri, "diagnostics": [] }
                    })];
                }
                Vec::new()
            }
            "textDocument/hover" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = msg
                    .pointer("/params/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let ch = msg
                    .pointer("/params/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let hover_text = self
                    .docs
                    .get(uri)
                    .map(|src| compute_hover_at(uri, src, line, ch))
                    .unwrap_or_else(|| "Tektite symbol".to_string());
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "contents": {
                            "kind": "markdown",
                            "value": hover_text
                        }
                    }
                })]
            }
            "textDocument/definition" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = msg
                    .pointer("/params/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let ch = msg
                    .pointer("/params/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let loc = self
                    .docs
                    .get(uri)
                    .and_then(|src| compute_definition(uri, src, line, ch))
                    .unwrap_or(Value::Null);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": loc
                })]
            }
            "textDocument/documentSymbol" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let syms = self
                    .docs
                    .get(uri)
                    .map(|src| compute_document_symbols(uri, src))
                    .unwrap_or_default();
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": syms
                })]
            }
            "textDocument/completion" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = msg
                    .pointer("/params/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let ch = msg
                    .pointer("/params/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let items = self
                    .docs
                    .get(uri)
                    .map(|src| compute_completions(uri, src, line, ch))
                    .unwrap_or_default();
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": items
                })]
            }
            "textDocument/formatting" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let edits = self
                    .docs
                    .get(uri)
                    .map(|src| compute_formatting_edits(uri, src))
                    .unwrap_or_default();
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": edits
                })]
            }
            "textDocument/inlayHint" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let hints = self
                    .docs
                    .get(uri)
                    .map(|src| compute_inlay_hints(uri, src))
                    .unwrap_or_default();
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": hints
                })]
            }
            "textDocument/semanticTokens/full" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let data = self
                    .docs
                    .get(uri)
                    .map(|src| compute_semantic_tokens(uri, src))
                    .unwrap_or_default();
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "data": data }
                })]
            }
            "textDocument/codeAction" => {
                let actions = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .and_then(|uri| self.docs.get(uri).map(|src| compute_code_actions(uri, src)))
                    .unwrap_or_default();
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": actions
                })]
            }
            "textDocument/references" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = msg
                    .pointer("/params/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let ch = msg
                    .pointer("/params/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let refs = self.compute_references(uri, line, ch);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": refs
                })]
            }
            "textDocument/prepareRename" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = msg
                    .pointer("/params/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let ch = msg
                    .pointer("/params/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let res = self
                    .docs
                    .get(uri)
                    .and_then(|src| compute_prepare_rename(src, line, ch))
                    .unwrap_or(Value::Null);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": res
                })]
            }
            "textDocument/rename" => {
                let uri = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = msg
                    .pointer("/params/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let ch = msg
                    .pointer("/params/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let new_name = msg
                    .pointer("/params/newName")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let edit = self.compute_rename(uri, line, ch, new_name);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": edit
                })]
            }
            "workspace/symbol" => {
                let query = msg
                    .pointer("/params/query")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let syms = self.compute_workspace_symbols(query);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": syms
                })]
            }
            _ => {
                if let Some(req_id) = id {
                    vec![json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": Value::Null
                    })]
                } else {
                    Vec::new()
                }
            }
        }
    }
}

/// Convert an LSP UTF-16 code-unit column into a valid UTF-8 byte offset within `line`.
fn utf16_col_to_byte_offset(line: &str, utf16_col: usize) -> usize {
    let mut units = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if units >= utf16_col {
            return byte_idx;
        }
        units += ch.len_utf16();
    }
    line.len()
}

/// Convert a UTF-8 byte offset within `line` into an LSP UTF-16 code-unit column.
fn byte_offset_to_utf16_col(line: &str, byte_off: usize) -> usize {
    let clamped = byte_off.min(line.len());
    let mut units = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if byte_idx >= clamped {
            break;
        }
        units += ch.len_utf16();
    }
    units
}

fn word_at_position(src: &str, line: usize, ch: usize) -> Option<String> {
    let line_str = src.lines().nth(line)?;
    let bytes = line_str.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let byte_off = utf16_col_to_byte_offset(line_str, ch);
    let mut idx = byte_off.min(bytes.len().saturating_sub(1));
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !is_ident(bytes[idx]) && idx > 0 && is_ident(bytes[idx - 1]) {
        idx -= 1;
    }
    if !is_ident(bytes[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    Some(line_str[start..end].to_string())
}

fn publish_diagnostics(uri: &str, src: &str) -> Value {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let hir = lower("lsp_doc", &ast, &mut diags);
    let (_env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

    let mut lsp_diags: Vec<Value> = diags
        .items()
        .iter()
        .map(|d| {
            let resolved = sm.resolve(d.primary_span);
            let l0 = resolved.line_start.saturating_sub(1);
            let c0 = resolved.col_start.saturating_sub(1);
            let l1 = resolved.line_end.saturating_sub(1);
            let c1 = resolved.col_end.saturating_sub(1).max(c0 + 1);
            json!({
                "range": {
                    "start": { "line": l0, "character": c0 },
                    "end": { "line": l1, "character": c1 }
                },
                "severity": 1,
                "code": d.code,
                "source": "tektite",
                "message": d.message
            })
        })
        .collect();

    // Include `tektite lint` warnings in real-time editor diagnostics
    for w in lint_module(&sm, &ast, &hir, &rep) {
        let l0 = w.line.saturating_sub(1);
        let c0 = w.col.saturating_sub(1);
        lsp_diags.push(json!({
            "range": {
                "start": { "line": l0, "character": c0 },
                "end": { "line": l0, "character": c0 + 1 }
            },
            "severity": if w.severity == "note" { 3 } else { 2 },
            "code": w.code,
            "source": "tektite-lint",
            "message": w.message
        }));
    }

    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": uri,
            "diagnostics": lsp_diags
        }
    })
}

fn compute_hover_at(uri: &str, src: &str, line: usize, ch: usize) -> String {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let hir = lower("lsp_doc", &ast, &mut diags);
    let (_env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

    if let Some(word) = word_at_position(src, line, ch) {
        if let Some(bs) = rep.bitstructs.get(&word) {
            let fields: Vec<String> = bs
                .fields
                .iter()
                .map(|f| {
                    format!(
                        "- `{}`: {}B @ offset +{}",
                        f.name, f.byte_size, f.byte_offset
                    )
                })
                .collect();
            return format!(
                "```tektite\nbitstruct {word} // {} bytes ({:?})\n```\n{}",
                bs.size_bytes,
                bs.endian,
                fields.join("\n")
            );
        }
        if let Some(st) = rep.structs.get(&word) {
            let fields: Vec<String> = st
                .fields
                .iter()
                .map(|(fname, fty, _)| format!("  {fname}: {fty}"))
                .collect();
            return format!(
                "```tektite\n{}struct {word} {{\n{}\n}}\n```",
                if st.is_linear { "linear " } else { "" },
                fields.join(",\n")
            );
        }
        if let Some(fs) = rep.fn_summaries.get(&word) {
            return format!(
                "```tektite\nfn {word}(...)\n```\n- Bounds checks statically elided: **{}/{}**\n- Pure: `{}`",
                fs.bounds_checks_elided, fs.bounds_checks_total, fs.pure
            );
        }
        for item in &ast.items {
            if let ItemKind::Enum(e) = &item.kind
                && e.name == word
            {
                let vs: Vec<&str> = e.variants.iter().map(|v| v.name.as_str()).collect();
                return format!("```tektite\nenum {word} {{ {} }}\n```", vs.join(", "));
            }
        }
        if let Some(doc) = builtin_hover_doc(&word) {
            return doc.to_string();
        }
        // Cross-file hover: search imported local `.tek` modules
        for (imp_uri, imp_src) in resolve_imported_files_for_uri(uri, &ast) {
            let mut ism = SourceMap::new();
            let ifid = ism.add_file(&imp_uri, imp_src.clone());
            let mut idiags = DiagBag::new();
            let iast = parse(ifid, &imp_src, &mut idiags);
            for item in &iast.items {
                match &item.kind {
                    ItemKind::Fn(f) if f.sig.name == word => {
                        return format!(
                            "```tektite\npub fn {word}(...)\n```\nDefined in `{imp_uri}`"
                        );
                    }
                    ItemKind::Struct(s) if s.name == word => {
                        return format!(
                            "```tektite\npub struct {word}\n```\nDefined in `{imp_uri}`"
                        );
                    }
                    ItemKind::Enum(e) if e.name == word => {
                        return format!("```tektite\npub enum {word}\n```\nDefined in `{imp_uri}`");
                    }
                    _ => {}
                }
            }
        }
    }

    let total_elided: usize = rep
        .fn_summaries
        .values()
        .map(|s| s.bounds_checks_elided)
        .sum();
    format!(
        "**Tektite module**: {} functions, {} structs, {} bitstructs, {} bounds checks statically elided",
        rep.fn_summaries.len(),
        rep.structs.len(),
        rep.bitstructs.len(),
        total_elided
    )
}

fn builtin_hover_doc(name: &str) -> Option<&'static str> {
    match name {
        "blake3_i64" => Some(
            "`fn blake3_i64(val: i64) -> i64` — SIMD BLAKE3 64-bit digest prefix (`std::crypto`).",
        ),
        "sha256_i64" => Some(
            "`fn sha256_i64(val: i64) -> i64` — Hardware-accelerated SHA-256 64-bit prefix (`std::crypto`).",
        ),
        "csprng_i64" => Some(
            "`fn csprng_i64() -> i64` — OS cryptographically secure random integer (`std::crypto`).",
        ),
        "par_sum" => Some(
            "`fn par_sum(n: i64) -> i64` — Work-stealing parallel sum over `0..n` (`std::nursery`).",
        ),
        "ns_new" => Some(
            "`fn ns_new() -> i64` — Create a zero-root Plan 9 union `Namespace` handle (`std::ns`).",
        ),
        "rfork_attenuate" => Some(
            "`fn rfork_attenuate(parent: i64, child: i64) -> i64` — Monotone Plan 9 capability check (`std::rfork`).",
        ),
        "vec_new" => Some("`fn vec_new() -> i64` — Allocate a native heap `Vec<i64>` handle."),
        "map_new" => Some("`fn map_new() -> i64` — Allocate a native heap `Map<i64, i64>` handle."),
        "pipe_new" => Some(
            "`fn pipe_new(cap: i64) -> i64` — Allocate a power-of-2 zero-alloc `RingPipe` (`std::pipe`).",
        ),
        "fs_write_str" => Some(
            "`fn fs_write_str(path: Str, content: Str) -> i64` — Write UTF-8 string to disk (`std::fs`).",
        ),
        "fs_read_str" => {
            Some("`fn fs_read_str(path: Str) -> Str` — Read UTF-8 file contents (`std::fs`).")
        }
        "sqlite_open_str" => Some(
            "`fn sqlite_open_str(path: Str) -> i64` — Open SQLite WAL database (`std::sqlite`).",
        ),
        "sqlite_exec_str" => Some(
            "`fn sqlite_exec_str(db: i64, sql: Str) -> i64` — Execute SQL statement (`std::sqlite`).",
        ),
        "sqlite_query_i64_str" => Some(
            "`fn sqlite_query_i64_str(db: i64, sql: Str) -> i64` — Query scalar i64 (`std::sqlite`).",
        ),
        "ns_write_str" => Some(
            "`fn ns_write_str(ns: i64, path: Str, val: Str) -> i64` — Write to Plan 9 `Namespace` (`std::ns`).",
        ),
        "ns_read_str" => Some(
            "`fn ns_read_str(ns: i64, path: Str) -> Str` — Read from Plan 9 `Namespace` (`std::ns`).",
        ),
        "json_get_str" => Some(
            "`fn json_get_str(json: Str, key: Str) -> Str` — Zero-copy `JsonTape` string lookup (`std::json`).",
        ),
        "json_get_i64" => Some(
            "`fn json_get_i64(json: Str, key: Str) -> i64` — Zero-copy `JsonTape` integer lookup (`std::json`).",
        ),
        "http_get_status" => Some(
            "`fn http_get_status(url: Str) -> i64` — HTTP/HTTPS GET status code (`std::http`).",
        ),
        "http_get_body" => Some(
            "`fn http_get_body(url: Str) -> Str` — HTTP/HTTPS GET response body (`std::http`).",
        ),
        _ => None,
    }
}

/// Resolve local imported `.tek` files relative to a `file://` document URI for cross-file LSP.
fn resolve_imported_files_for_uri(
    uri: &str,
    ast: &tektite_syntax::Program,
) -> Vec<(String, String)> {
    let Some(path_str) = uri.strip_prefix("file://") else {
        return Vec::new();
    };
    let doc_path = std::path::Path::new(path_str);
    let base_dir = doc_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut out = Vec::new();
    for item in &ast.items {
        let ItemKind::Import(imp) = &item.kind else {
            continue;
        };
        if imp.path.is_empty() || imp.path[0] == "std" {
            continue;
        }
        let rel = imp.path.join("/");
        for cand in [
            base_dir.join(format!("{rel}.tek")),
            base_dir.join(format!("{}.tek", imp.path[0])),
        ] {
            if cand.is_file()
                && let Ok(text) = std::fs::read_to_string(&cand)
            {
                out.push((format!("file://{}", cand.display()), text));
                break;
            }
        }
    }
    out
}

fn compute_definition(uri: &str, src: &str, line: usize, ch: usize) -> Option<Value> {
    let target = word_at_position(src, line, ch)?;
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);

    for item in &ast.items {
        let (name, span) = match &item.kind {
            ItemKind::Fn(f) => (f.sig.name.as_str(), f.sig.span),
            ItemKind::Struct(s) => (s.name.as_str(), s.span),
            ItemKind::BitStruct(b) => (b.name.as_str(), b.span),
            ItemKind::Enum(e) => (e.name.as_str(), e.span),
            ItemKind::Effect(ef) => (ef.name.as_str(), ef.span),
            ItemKind::TypeAlias(ta) => (ta.name.as_str(), ta.span),
            _ => continue,
        };
        if name == target {
            let r = sm.resolve(span);
            return Some(json!({
                "uri": uri,
                "range": {
                    "start": { "line": r.line_start.saturating_sub(1), "character": r.col_start.saturating_sub(1) },
                    "end": { "line": r.line_end.saturating_sub(1), "character": r.col_end.saturating_sub(1) }
                }
            }));
        }
    }
    // Cross-file goto-definition across imported local `.tek` modules
    for (imp_uri, imp_src) in resolve_imported_files_for_uri(uri, &ast) {
        let mut ism = SourceMap::new();
        let ifid = ism.add_file(&imp_uri, imp_src.clone());
        let mut idiags = DiagBag::new();
        let iast = parse(ifid, &imp_src, &mut idiags);
        for item in &iast.items {
            let (name, span) = match &item.kind {
                ItemKind::Fn(f) => (f.sig.name.as_str(), f.sig.span),
                ItemKind::Struct(s) => (s.name.as_str(), s.span),
                ItemKind::BitStruct(b) => (b.name.as_str(), b.span),
                ItemKind::Enum(e) => (e.name.as_str(), e.span),
                ItemKind::Effect(ef) => (ef.name.as_str(), ef.span),
                ItemKind::TypeAlias(ta) => (ta.name.as_str(), ta.span),
                _ => continue,
            };
            if name == target {
                let r = ism.resolve(span);
                return Some(json!({
                    "uri": imp_uri,
                    "range": {
                        "start": { "line": r.line_start.saturating_sub(1), "character": r.col_start.saturating_sub(1) },
                        "end": { "line": r.line_end.saturating_sub(1), "character": r.col_end.saturating_sub(1) }
                    }
                }));
            }
        }
    }
    None
}

fn compute_document_symbols(uri: &str, src: &str) -> Vec<Value> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let mut syms = Vec::new();
    for item in &ast.items {
        let (name, kind, span) = match &item.kind {
            ItemKind::Fn(f) => (f.sig.name.clone(), 12, f.span), // Function
            ItemKind::Struct(s) => (s.name.clone(), 23, s.span), // Struct
            ItemKind::BitStruct(b) => (b.name.clone(), 23, b.span), // Struct
            ItemKind::Enum(e) => (e.name.clone(), 10, e.span),   // Enum
            ItemKind::Effect(ef) => (ef.name.clone(), 11, ef.span), // Interface
            ItemKind::Test(t) => (format!("test \"{}\"", t.name), 12, t.span),
            ItemKind::Bench(b) => (format!("bench \"{}\"", b.name), 12, b.span),
            _ => continue,
        };
        let r = sm.resolve(span);
        let range = json!({
            "start": { "line": r.line_start.saturating_sub(1), "character": r.col_start.saturating_sub(1) },
            "end": { "line": r.line_end.saturating_sub(1), "character": r.col_end.saturating_sub(1) }
        });
        syms.push(json!({
            "name": name,
            "kind": kind,
            "range": range,
            "selectionRange": range
        }));
    }
    syms
}

fn compute_completions(uri: &str, src: &str, line: usize, ch: usize) -> Vec<Value> {
    let line_prefix = src
        .lines()
        .nth(line)
        .map(|l| &l[..utf16_col_to_byte_offset(l, ch)])
        .unwrap_or("");

    // After `std::` offer every standard library module (all 41 `std/*.tek` modules)
    if line_prefix.ends_with("std::") {
        let mods = [
            "arrow",
            "auth",
            "bytes",
            "chan",
            "cli",
            "compress",
            "config",
            "crypto",
            "csv",
            "db",
            "decisions",
            "dom",
            "dom_charts",
            "dom_chat",
            "dom_ui",
            "fs",
            "http",
            "io",
            "json",
            "log",
            "mcp",
            "mux",
            "net",
            "net_l3",
            "ninep",
            "ninep_l",
            "ns",
            "nursery",
            "openai",
            "parquet",
            "pipe",
            "plumber",
            "regex",
            "rfork",
            "sim",
            "sqlite",
            "sys",
            "sys_raw",
            "table",
            "test",
            "toml",
            "trace",
            "tui",
            "vec",
            "web",
            "web_http",
            "web_router",
        ];
        return mods
            .iter()
            .map(|m| json!({ "label": m, "kind": 9, "detail": format!("std::{m}") }))
            .collect();
    }

    let mut items = Vec::new();
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);

    for item in &ast.items {
        match &item.kind {
            ItemKind::Fn(f) => {
                items.push(json!({ "label": f.sig.name, "kind": 3, "detail": "fn" }))
            }
            ItemKind::Struct(s) => {
                items.push(json!({ "label": s.name, "kind": 22, "detail": "struct" }))
            }
            ItemKind::BitStruct(b) => {
                items.push(json!({ "label": b.name, "kind": 22, "detail": "bitstruct" }))
            }
            ItemKind::Enum(e) => {
                items.push(json!({ "label": e.name, "kind": 13, "detail": "enum" }))
            }
            _ => {}
        }
    }

    for kw in [
        "pub",
        "fn",
        "struct",
        "linear",
        "bitstruct",
        "enum",
        "effect",
        "import",
        "needs",
        "where",
        "let",
        "var",
        "inout",
        "sink",
        "return",
        "defer",
        "trusted",
        "match",
        "for",
        "while",
        "test",
        "bench",
        "derive",
        "endian",
    ] {
        items.push(json!({ "label": kw, "kind": 14, "detail": "keyword" }));
    }
    for intr in [
        "blake3_i64",
        "sha256_i64",
        "csprng_i64",
        "par_sum",
        "ns_new",
        "ns_put_i64",
        "ns_get_i64",
        "vec_new",
        "vec_push",
        "vec_get",
        "vec_sort",
        "vec_sum",
        "map_new",
        "map_set",
        "map_get",
        "str_from_i64",
        "str_concat",
        "pipe_new",
        "rfork_attenuate",
        "sqlite_seed_count",
        "vec_search_count",
    ] {
        items.push(json!({ "label": intr, "kind": 3, "detail": "tektite stdlib intrinsic" }));
    }
    items
}

fn compute_formatting_edits(uri: &str, src: &str) -> Vec<Value> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    if diags.has_errors() {
        return Vec::new();
    }
    let formatted = format_program(&ast);
    if formatted == src {
        return Vec::new();
    }
    let end_line = src.lines().count();
    vec![json!({
        "range": {
            "start": { "line": 0, "character": 0 },
            "end": { "line": end_line, "character": 0 }
        },
        "newText": formatted
    })]
}

fn compute_inlay_hints(uri: &str, src: &str) -> Vec<Value> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let hir = lower("lsp_doc", &ast, &mut diags);
    let (_env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

    let mut hints = Vec::new();
    for item in &ast.items {
        match &item.kind {
            ItemKind::BitStruct(b) => {
                if let Some(layout) = rep.bitstructs.get(&b.name) {
                    let r = sm.resolve(b.span);
                    hints.push(json!({
                        "position": { "line": r.line_start.saturating_sub(1), "character": r.col_start + b.name.len() as u32 },
                        "label": format!(" /* {}B */", layout.size_bytes),
                        "kind": 1
                    }));
                }
            }
            ItemKind::Fn(f) => {
                if let Some(summary) = rep.fn_summaries.get(&f.sig.name)
                    && summary.bounds_checks_elided > 0
                {
                    let r = sm.resolve(f.sig.span);
                    hints.push(json!({
                        "position": { "line": r.line_start.saturating_sub(1), "character": r.col_end },
                        "label": format!(" /* bounds elided: {}/{} */", summary.bounds_checks_elided, summary.bounds_checks_total),
                        "kind": 1
                    }));
                }
            }
            _ => {}
        }
    }
    hints
}

fn compute_semantic_tokens(uri: &str, src: &str) -> Vec<u32> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let lex_out = lex(fid, src, &mut diags);

    let mut data: Vec<u32> = Vec::with_capacity(lex_out.tokens.len() * 5);
    let mut prev_line = 0u32;
    let mut prev_col = 0u32;

    for (idx, tok) in lex_out.tokens.iter().enumerate() {
        if tok.kind == TokenKind::Eof {
            break;
        }
        let next_is_lparen = lex_out
            .tokens
            .get(idx + 1)
            .is_some_and(|t| t.kind == TokenKind::LParen);
        let tok_type: Option<u32> = match &tok.kind {
            TokenKind::Pub
            | TokenKind::Fn
            | TokenKind::Struct
            | TokenKind::Linear
            | TokenKind::BitStruct
            | TokenKind::Enum
            | TokenKind::Trait
            | TokenKind::Impl
            | TokenKind::Extern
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
            | TokenKind::Null => Some(0), // keyword
            TokenKind::Int(_) | TokenKind::Float(_) => Some(6), // number
            TokenKind::Str(_) => Some(7),                       // string
            TokenKind::Ident(name) => {
                if matches!(name.as_str(), "derive" | "endian" | "export" | "repr") {
                    Some(9) // decorator
                } else if matches!(
                    name.as_str(),
                    "i8" | "i16"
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
                    Some(1) // type
                } else if next_is_lparen {
                    Some(4) // function
                } else {
                    Some(5) // variable
                }
            }
            _ => None,
        };
        let Some(tt) = tok_type else {
            continue;
        };
        let r = sm.resolve(tok.span);
        let line = r.line_start.saturating_sub(1);
        let col = r.col_start.saturating_sub(1);
        let len = (tok.span.end.saturating_sub(tok.span.start)).max(1);
        if r.line_end != r.line_start {
            continue; // LSP semantic tokens must be single-line
        }
        let delta_line = line.saturating_sub(prev_line);
        let delta_start = if delta_line == 0 {
            col.saturating_sub(prev_col)
        } else {
            col
        };
        data.extend_from_slice(&[delta_line, delta_start, len, tt, 0]);
        prev_line = line;
        prev_col = col;
    }
    let _ = FileId(0);
    data
}

fn compute_code_actions(uri: &str, src: &str) -> Vec<Value> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let hir = lower("lsp_doc", &ast, &mut diags);
    let _ = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

    let mut actions = Vec::new();
    for d in diags.items() {
        for fix in &d.suggested_edits {
            let resolved = sm.resolve(fix.span);
            let l0 = resolved.line_start.saturating_sub(1);
            let c0 = resolved.col_start.saturating_sub(1);
            let l1 = resolved.line_end.saturating_sub(1);
            let c1 = resolved.col_end.saturating_sub(1);
            actions.push(json!({
                "title": fix.message,
                "kind": "quickfix",
                "edit": {
                    "changes": {
                        uri: [{
                            "range": {
                                "start": { "line": l0, "character": c0 },
                                "end": { "line": l1, "character": c1 }
                            },
                            "newText": fix.replacement
                        }]
                    }
                }
            }));
        }
    }
    // Auto-import quick fixes when standard library intrinsics are referenced without `import std::...`
    let existing_imports: BTreeSet<String> = ast
        .items
        .iter()
        .filter_map(|it| match &it.kind {
            ItemKind::Import(imp) => Some(imp.path.join("::")),
            _ => None,
        })
        .collect();
    let mut lex_diags = DiagBag::new();
    let lexed = lex(fid, src, &mut lex_diags);
    let mut needed_mods: BTreeSet<&'static str> = BTreeSet::new();
    for tok in &lexed.tokens {
        if let TokenKind::Ident(ident) = &tok.kind {
            let std_mod = if ident.starts_with("mux_") {
                Some("std::mux")
            } else if ident.starts_with("ninep_l_") {
                Some("std::ninep_l")
            } else if ident.starts_with("l3_")
                || ident.starts_with("ws_")
                || ident.starts_with("k8s_")
            {
                Some("std::net_l3")
            } else if ident.starts_with("chan_") {
                Some("std::chan")
            } else if ident.starts_with("bytes_") || ident.starts_with("base64_") {
                Some("std::bytes")
            } else if ident.starts_with("sys_")
                || ident.starts_with("fd_")
                || ident.starts_with("pty_")
                || ident.starts_with("tty_")
                || ident.starts_with("proc_")
            {
                Some("std::sys_raw")
            } else if ident.starts_with("test_") {
                Some("std::test")
            } else {
                None
            };
            if let Some(m) = std_mod
                && !existing_imports.contains(m)
            {
                needed_mods.insert(m);
            }
        }
    }
    for m in needed_mods {
        actions.push(json!({
            "title": format!("Add `import {m}`"),
            "kind": "quickfix",
            "edit": {
                "changes": {
                    uri: [{
                        "range": {
                            "start": { "line": 0, "character": 0 },
                            "end": { "line": 0, "character": 0 }
                        },
                        "newText": format!("import {m}\n")
                    }]
                }
            }
        }));
    }

    actions
}

fn percent_decode_uri(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h1 = (b[i + 1] as char).to_digit(16);
            let h2 = (b[i + 2] as char).to_digit(16);
            if let (Some(a), Some(c)) = (h1, h2) {
                out.push(((a << 4) | c) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = rest.strip_prefix("localhost").unwrap_or(rest);
    let decoded = percent_decode_uri(path_part);
    #[cfg(windows)]
    let decoded = {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
        {
            decoded[1..].to_string()
        } else {
            decoded
        }
    };
    Some(PathBuf::from(decoded))
}

fn path_to_uri(path: &Path) -> String {
    let s = path.to_string_lossy();
    let mut enc = String::with_capacity(s.len() + 7);
    enc.push_str("file://");
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~' | b':') {
            enc.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(enc, "%{byte:02X}");
        }
    }
    enc
}

fn collect_tek_files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        const MAX_DEPTH: usize = 16;
        const MAX_FILES: usize = 1024;
        if depth > MAX_DEPTH || out.len() >= MAX_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_FILES {
                return;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            // Never follow directory symlinks (prevents symlink cycle stack overflow).
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                let skip = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    matches!(n, ".git" | "target" | "node_modules" | "tmp" | ".direnv")
                        || n.starts_with('.')
                });
                if !skip {
                    walk(&p, depth + 1, out);
                }
            } else if ft.is_file() && p.extension().is_some_and(|e| e == "tek") {
                out.push(p);
            }
        }
    }
    walk(dir, 0, out);
}

fn find_ident_ranges(uri: &str, src: &str, target: &str) -> Vec<Value> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(uri, src.to_string());
    let mut diags = DiagBag::new();
    let lexed = lex(fid, src, &mut diags);
    let mut ranges = Vec::new();
    for tok in &lexed.tokens {
        if let TokenKind::Ident(name) = &tok.kind
            && name == target
        {
            let r = sm.resolve(tok.span);
            let l0 = r.line_start.saturating_sub(1);
            let c0 = r.col_start.saturating_sub(1);
            let l1 = r.line_end.saturating_sub(1);
            let c1 = c0 + (target.len() as u32);
            ranges.push(json!({
                "start": { "line": l0, "character": c0 },
                "end": { "line": l1, "character": c1 }
            }));
        }
    }
    ranges
}

fn compute_prepare_rename(src: &str, line: usize, ch: usize) -> Option<Value> {
    let line_str = src.lines().nth(line)?;
    let bytes = line_str.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let byte_off = utf16_col_to_byte_offset(line_str, ch);
    let mut idx = byte_off.min(bytes.len().saturating_sub(1));
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !is_ident(bytes[idx]) && idx > 0 && is_ident(bytes[idx - 1]) {
        idx -= 1;
    }
    if !is_ident(bytes[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    let word = &line_str[start..end];
    let start_u16 = byte_offset_to_utf16_col(line_str, start);
    let end_u16 = byte_offset_to_utf16_col(line_str, end);
    Some(json!({
        "range": {
            "start": { "line": line, "character": start_u16 },
            "end": { "line": line, "character": end_u16 }
        },
        "placeholder": word
    }))
}

impl LspState {
    fn all_workspace_docs(&self) -> BTreeMap<String, String> {
        let mut all = self.docs.clone();
        let root = self.workspace_root.clone().or_else(|| {
            self.docs
                .keys()
                .find_map(|u| uri_to_path(u).and_then(|p| p.parent().map(Path::to_path_buf)))
        });
        if let Some(root_dir) = root {
            let mut files = Vec::new();
            collect_tek_files_under(&root_dir, &mut files);
            for f in files {
                let u = path_to_uri(&f);
                if !all.contains_key(&u)
                    && let Ok(text) = std::fs::read_to_string(&f)
                {
                    all.insert(u, text);
                }
            }
        }
        all
    }

    fn compute_references(&self, uri: &str, line: usize, ch: usize) -> Vec<Value> {
        let Some(src) = self.docs.get(uri) else {
            return Vec::new();
        };
        let Some(word) = word_at_position(src, line, ch) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (doc_uri, doc_src) in self.all_workspace_docs() {
            for range in find_ident_ranges(&doc_uri, &doc_src, &word) {
                out.push(json!({
                    "uri": doc_uri,
                    "range": range
                }));
            }
        }
        out
    }

    fn compute_rename(&self, uri: &str, line: usize, ch: usize, new_name: &str) -> Value {
        let valid_ident = !new_name.is_empty()
            && (new_name.as_bytes()[0].is_ascii_alphabetic() || new_name.as_bytes()[0] == b'_')
            && new_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_ident {
            return Value::Null;
        }
        let Some(src) = self.docs.get(uri) else {
            return Value::Null;
        };
        let Some(word) = word_at_position(src, line, ch) else {
            return Value::Null;
        };
        let mut changes = serde_json::Map::new();
        for (doc_uri, doc_src) in self.all_workspace_docs() {
            let edits: Vec<Value> = find_ident_ranges(&doc_uri, &doc_src, &word)
                .into_iter()
                .map(|range| {
                    json!({
                        "range": range,
                        "newText": new_name
                    })
                })
                .collect();
            if !edits.is_empty() {
                changes.insert(doc_uri, Value::Array(edits));
            }
        }
        json!({ "changes": changes })
    }

    fn compute_workspace_symbols(&self, query: &str) -> Vec<Value> {
        let q = query.to_ascii_lowercase();
        let mut out = Vec::new();
        for (doc_uri, doc_src) in self.all_workspace_docs() {
            let mut sm = SourceMap::new();
            let fid = sm.add_file(&doc_uri, doc_src.clone());
            let mut diags = DiagBag::new();
            let ast = parse(fid, &doc_src, &mut diags);
            for item in &ast.items {
                let (name, kind, span) = match &item.kind {
                    ItemKind::Fn(f) => (f.sig.name.as_str(), 12, f.sig.span),
                    ItemKind::Struct(s) => (s.name.as_str(), 23, s.span),
                    ItemKind::BitStruct(b) => (b.name.as_str(), 23, b.span),
                    ItemKind::Enum(e) => (e.name.as_str(), 10, e.span),
                    ItemKind::Trait(t) => (t.name.as_str(), 11, t.span),
                    ItemKind::ExternFn(ext) => (ext.sig.name.as_str(), 12, ext.sig.span),
                    _ => continue,
                };
                if !q.is_empty() && !name.to_ascii_lowercase().contains(&q) {
                    continue;
                }
                let r = sm.resolve(span);
                let l0 = r.line_start.saturating_sub(1);
                let c0 = r.col_start.saturating_sub(1);
                out.push(json!({
                    "name": name,
                    "kind": kind,
                    "location": {
                        "uri": doc_uri,
                        "range": {
                            "start": { "line": l0, "character": c0 },
                            "end": { "line": l0, "character": c0 + name.len() as u32 }
                        }
                    }
                }));
            }
        }
        out
    }
}

/// Run the stdio JSON-RPC 2.0 LSP event loop until `exit` or EOF.
pub fn run_lsp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut state = LspState::default();

    const MAX_LSP_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
    const MAX_LSP_HEADERS: usize = 64;
    const MAX_LSP_HEADER_LINE: u64 = 8192;
    loop {
        let mut content_len: Option<usize> = None;
        let mut header_buf = Vec::new();
        let mut header_count = 0usize;
        loop {
            header_buf.clear();
            let n = reader
                .by_ref()
                .take(MAX_LSP_HEADER_LINE)
                .read_until(b'\n', &mut header_buf)
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok(());
            }
            if n as u64 == MAX_LSP_HEADER_LINE && !header_buf.ends_with(b"\n") {
                return Err("LSP header line exceeded 8 KiB limit".to_string());
            }
            let header_line = String::from_utf8_lossy(&header_buf);
            let trimmed = header_line.trim();
            if trimmed.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_LSP_HEADERS {
                return Err("LSP request exceeded maximum header count".to_string());
            }
            if let Some((k, val)) = trimmed.split_once(':')
                && k.trim().eq_ignore_ascii_case("Content-Length")
            {
                content_len = val
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&len| len <= MAX_LSP_MESSAGE_BYTES);
            }
        }
        let Some(len) = content_len else {
            continue;
        };
        let mut body = vec![0u8; len];
        if let Err(e) = reader.read_exact(&mut body) {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(());
            }
            return Err(e.to_string());
        }
        let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
            continue;
        };
        if msg.get("method").and_then(Value::as_str) == Some("exit") {
            return Ok(());
        }
        for resp in state.handle_message(&msg) {
            let payload = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            write!(
                writer,
                "Content-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            )
            .map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
        }
    }
}
