//! Documentation generator (`tektite doc`) and fenced ` ```tek ` doctest extractor (`tektite test --doc`).

use serde::Serialize;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use tektite_diag::DiagBag;
use tektite_span::SourceMap;
use tektite_syntax::ast::{ItemKind, Visibility};
use tektite_syntax::parse;

#[derive(Debug, Clone, Serialize)]
pub struct DocItem {
    pub kind: String,
    pub name: String,
    pub signature: String,
    pub docs: String,
    pub line: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleDoc {
    pub file: String,
    pub module_docs: String,
    pub items: Vec<DocItem>,
    pub doctests: Vec<DocTestCase>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocTestCase {
    pub file: String,
    pub name: String,
    pub line: u32,
    pub code: String,
}

/// Extract module doc headers (`//!`), item doc comments (`///`), public API items, and ` ```tek ` doctests.
pub fn extract_module_doc(path: &Path) -> Result<ModuleDoc, String> {
    extract_module_doc_with_opts(path, false)
}

/// Extract module docs and symbols, optionally including private items (used by `tektite map --all` / `tektite show`).
pub fn extract_module_doc_with_opts(
    path: &Path,
    include_private: bool,
) -> Result<ModuleDoc, String> {
    let src = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut sources = SourceMap::new();
    let fid = sources.add_path(path, src.clone());
    let mut diags = DiagBag::new();
    let ast = parse(fid, &src, &mut diags);
    let sf = sources.get(fid);
    let lines: Vec<&str> = src.lines().collect();

    let mut module_docs_lines = Vec::new();
    for line in &lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("//!") {
            module_docs_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        } else if !trimmed.is_empty() && !trimmed.starts_with("#!") {
            break;
        }
    }
    let module_docs = module_docs_lines.join("\n");

    let mut items = Vec::new();
    for item in &ast.items {
        if !include_private && item.visibility != Visibility::Pub {
            continue;
        }
        let line_no = sf.map_or(1, |f| f.line_col(item.span.start).line);
        let docs = collect_leading_doc_comments(&lines, line_no);
        let vis_prefix = if item.visibility == Visibility::Pub {
            "pub "
        } else {
            ""
        };
        let src_header_line = lines
            .get(line_no.saturating_sub(1) as usize)
            .map(|l| l.trim().trim_end_matches('{').trim())
            .unwrap_or("");
        let (kind, name, sig) = match &item.kind {
            ItemKind::Fn(f) => {
                let sig = if !src_header_line.is_empty() {
                    src_header_line.to_string()
                } else {
                    format!("{vis_prefix}fn {}(...)", f.sig.name)
                };
                ("fn", f.sig.name.clone(), sig)
            }
            ItemKind::Const(c) => {
                let sig = if !src_header_line.is_empty() {
                    src_header_line.to_string()
                } else {
                    format!("{vis_prefix}const {}", c.name)
                };
                ("const", c.name.clone(), sig)
            }
            ItemKind::Struct(s) => (
                "struct",
                s.name.clone(),
                format!("{vis_prefix}struct {} ({} fields)", s.name, s.fields.len()),
            ),
            ItemKind::BitStruct(bs) => (
                "bitstruct",
                bs.name.clone(),
                format!(
                    "{vis_prefix}bitstruct {} ({} fields)",
                    bs.name,
                    bs.fields.len()
                ),
            ),
            ItemKind::Enum(e) => (
                "enum",
                e.name.clone(),
                format!(
                    "{vis_prefix}enum {} ({} variants)",
                    e.name,
                    e.variants.len()
                ),
            ),
            ItemKind::Effect(ef) => (
                "effect",
                ef.name.clone(),
                format!("{vis_prefix}effect {} ({} ops)", ef.name, ef.methods.len()),
            ),
            ItemKind::TypeAlias(ta) => (
                "type",
                ta.name.clone(),
                if !src_header_line.is_empty() {
                    src_header_line.to_string()
                } else {
                    format!("{vis_prefix}type {}", ta.name)
                },
            ),
            ItemKind::Trait(t) => (
                "trait",
                t.name.clone(),
                format!("{vis_prefix}trait {} ({} methods)", t.name, t.methods.len()),
            ),
            ItemKind::ExternFn(ext) => (
                "extern",
                ext.sig.name.clone(),
                format!("extern \"{}\" fn {}(...)", ext.abi, ext.sig.name),
            ),
            _ => continue,
        };
        items.push(DocItem {
            kind: kind.to_string(),
            name,
            signature: sig,
            docs,
            line: line_no,
        });
    }

    let doctests = extract_doctests(path, &lines);

    Ok(ModuleDoc {
        file: path.display().to_string(),
        module_docs,
        items,
        doctests,
    })
}

fn collect_leading_doc_comments(lines: &[&str], item_line_1based: u32) -> String {
    let mut idx = item_line_1based.saturating_sub(2) as isize;
    let mut buf = Vec::new();
    while idx >= 0 {
        let trimmed = lines[idx as usize].trim();
        if let Some(rest) = trimmed.strip_prefix("///") {
            buf.push(rest.strip_prefix(' ').unwrap_or(rest));
            idx -= 1;
        } else {
            break;
        }
    }
    buf.reverse();
    buf.join("\n")
}

/// Extract fenced ` ```tek ` / ` ```tektite ` code blocks inside `///` or `//!` doc comments.
fn extract_doctests(path: &Path, lines: &[&str]) -> Vec<DocTestCase> {
    let mut out = Vec::new();
    let mut in_fence = false;
    let mut start_line = 1u32;
    let mut code_lines: Vec<String> = Vec::new();
    let mut counter = 0usize;

    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        let doc_text = trimmed
            .strip_prefix("///")
            .or_else(|| trimmed.strip_prefix("//!"))
            .map(|s| s.strip_prefix(' ').unwrap_or(s));
        let Some(text) = doc_text else {
            if in_fence {
                in_fence = false;
                code_lines.clear();
            }
            continue;
        };
        let t = text.trim();
        if !in_fence {
            if t == "```tek" || t == "```tektite" {
                in_fence = true;
                start_line = (i + 1) as u32;
                code_lines.clear();
            }
        } else if t == "```" {
            in_fence = false;
            counter += 1;
            out.push(DocTestCase {
                file: path.display().to_string(),
                name: format!("doctest_{counter}_line_{start_line}"),
                line: start_line,
                code: code_lines.join("\n"),
            });
            code_lines.clear();
        } else {
            code_lines.push(text.to_string());
        }
    }
    out
}

/// Render extracted module documentation into clean Markdown.
#[must_use]
pub fn render_markdown(docs: &[ModuleDoc]) -> String {
    let mut out = String::new();
    out.push_str("# Tektite API Documentation\n\n");
    for m in docs {
        let _ = writeln!(out, "## `{}`\n", m.file);
        if !m.module_docs.is_empty() {
            let _ = writeln!(out, "{}\n", m.module_docs);
        }
        if m.items.is_empty() {
            out.push_str("_No public items._\n\n");
            continue;
        }
        for it in &m.items {
            let _ = writeln!(
                out,
                "### `{}` (`{}` · line {})\n",
                it.name, it.kind, it.line
            );
            let _ = writeln!(out, "```tek\n{}\n```\n", it.signature);
            if !it.docs.is_empty() {
                let _ = writeln!(out, "{}\n", it.docs);
            }
        }
    }
    out
}

/// Discover all `.tek` files under `path` for documentation generation or doctests.
pub fn discover_doc_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    walk_docs(path, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_docs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let skip = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                matches!(
                    n,
                    ".git" | ".direnv" | "target" | "node_modules" | "tmp" | "docs" | "benches"
                ) || n.starts_with('.')
            });
            if !skip {
                walk_docs(&p, out)?;
            }
        } else if p.extension().is_some_and(|e| e == "tek") {
            out.push(p);
        }
    }
    Ok(())
}
