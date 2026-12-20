#![forbid(unsafe_code)]

//! Structured AI-first diagnostics conforming to `spec/diagnostics.schema.json`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use tektite_span::{ResolvedSpan, SourceMap, Span};

pub const DIAGNOSTIC_SCHEMA_VERSION: &str = "0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Note,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Syntax,
    Name,
    Type,
    Ownership,
    Linearity,
    Effect,
    Capability,
    Refinement,
    Ffi,
    Dataframe,
    Codegen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Applicability {
    MachineApplicable,
    MaybeIncorrect,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CounterexampleValue {
    Int(i64),
    Float(f64),
    String(String),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondarySpan {
    pub span: Span,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuggestedEdit {
    pub message: String,
    pub applicability: Applicability,
    pub span: Span,
    pub replacement: String,
}

/// Compiler diagnostic with unresolved [`Span`]s.
#[derive(Debug, Clone, PartialEq)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub category: Category,
    pub message: String,
    pub primary_span: Span,
    pub secondary_spans: Vec<SecondarySpan>,
    pub counterexample: BTreeMap<String, CounterexampleValue>,
    pub suggested_edits: Vec<SuggestedEdit>,
}

impl Diagnostic {
    #[must_use]
    pub fn error(
        code: impl Into<String>,
        category: Category,
        message: impl Into<String>,
        primary_span: Span,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            category,
            message: message.into(),
            primary_span,
            secondary_spans: Vec::new(),
            counterexample: BTreeMap::new(),
            suggested_edits: Vec::new(),
        }
    }

    #[must_use]
    pub fn warning(
        code: impl Into<String>,
        category: Category,
        message: impl Into<String>,
        primary_span: Span,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Warning,
            category,
            message: message.into(),
            primary_span,
            secondary_spans: Vec::new(),
            counterexample: BTreeMap::new(),
            suggested_edits: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_secondary(mut self, span: Span, label: impl Into<String>) -> Self {
        self.secondary_spans.push(SecondarySpan {
            span,
            label: label.into(),
        });
        self
    }

    #[must_use]
    pub fn with_counterexample(
        mut self,
        var: impl Into<String>,
        value: CounterexampleValue,
    ) -> Self {
        self.counterexample.insert(var.into(), value);
        self
    }

    #[must_use]
    pub fn with_fix(
        mut self,
        message: impl Into<String>,
        applicability: Applicability,
        span: Span,
        replacement: impl Into<String>,
    ) -> Self {
        self.suggested_edits.push(SuggestedEdit {
            message: message.into(),
            applicability,
            span,
            replacement: replacement.into(),
        });
        self
    }

    /// Resolve spans against a [`SourceMap`] into the JSON schema wire structure.
    #[must_use]
    pub fn resolve(&self, sources: &SourceMap) -> JsonDiagnostic {
        JsonDiagnostic {
            version: DIAGNOSTIC_SCHEMA_VERSION.to_string(),
            code: self.code.clone(),
            severity: self.severity,
            category: Some(self.category),
            message: self.message.clone(),
            primary_span: sources.resolve(self.primary_span),
            secondary_spans: if self.secondary_spans.is_empty() {
                None
            } else {
                Some(
                    self.secondary_spans
                        .iter()
                        .map(|s| JsonSecondarySpan {
                            span: sources.resolve(s.span),
                            label: s.label.clone(),
                        })
                        .collect(),
                )
            },
            counterexample: if self.counterexample.is_empty() {
                None
            } else {
                Some(self.counterexample.clone())
            },
            suggested_edits: if self.suggested_edits.is_empty() {
                None
            } else {
                Some(
                    self.suggested_edits
                        .iter()
                        .map(|e| JsonSuggestedEdit {
                            message: e.message.clone(),
                            applicability: e.applicability,
                            span: sources.resolve(e.span),
                            replacement: e.replacement.clone(),
                        })
                        .collect(),
                )
            },
        }
    }

    /// Render a single diagnostic as compact JSON conforming to `spec/diagnostics.schema.json`.
    #[must_use]
    pub fn render_json(&self, sources: &SourceMap) -> String {
        serde_json::to_string(&self.resolve(sources)).unwrap_or_else(|_| "{}".to_string())
    }

    /// Render a human-readable diagnostic with source line context and carets.
    #[must_use]
    pub fn render_human(&self, sources: &SourceMap) -> String {
        let resolved = sources.resolve(self.primary_span);
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
            Severity::Help => "help",
        };
        let mut out = String::new();
        let _ = writeln!(out, "{sev}[{}]: {}", self.code, self.message);
        let _ = writeln!(
            out,
            "  --> {}:{}:{}",
            resolved.file, resolved.line_start, resolved.col_start
        );
        if let Some(file) = sources.get(self.primary_span.file)
            && let Some(line) = file.line_text(resolved.line_start)
        {
            let line_no = resolved.line_start.to_string();
            let pad = " ".repeat(line_no.len());
            let _ = writeln!(out, " {pad} |");
            let _ = writeln!(out, " {line_no} | {line}");
            let caret_offset = resolved.col_start.saturating_sub(1) as usize;
            let caret_len = if resolved.line_start == resolved.line_end {
                resolved.col_end.saturating_sub(resolved.col_start).max(1) as usize
            } else {
                1
            };
            let _ = writeln!(
                out,
                " {pad} | {}{}",
                " ".repeat(caret_offset),
                "^".repeat(caret_len)
            );
        }
        for sec in &self.secondary_spans {
            let sr = sources.resolve(sec.span);
            let _ = writeln!(
                out,
                "  note: {} ({}:{}:{})",
                sec.label, sr.file, sr.line_start, sr.col_start
            );
        }
        if !self.counterexample.is_empty() {
            let pairs: Vec<String> = self
                .counterexample
                .iter()
                .map(|(k, v)| match v {
                    CounterexampleValue::Int(i) => format!("{k} = {i}"),
                    CounterexampleValue::Float(fl) => format!("{k} = {fl}"),
                    CounterexampleValue::String(s) => format!("{k} = {s:?}"),
                    CounterexampleValue::Bool(b) => format!("{k} = {b}"),
                })
                .collect();
            let _ = writeln!(out, "  counterexample: {}", pairs.join(", "));
        }
        for edit in &self.suggested_edits {
            let _ = writeln!(
                out,
                "  help: {} (replace with `{}`)",
                edit.message, edit.replacement
            );
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonSecondarySpan {
    pub span: ResolvedSpan,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonSuggestedEdit {
    pub message: String,
    pub applicability: Applicability,
    pub span: ResolvedSpan,
    pub replacement: String,
}

/// Wire format matching `spec/diagnostics.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonDiagnostic {
    pub version: String,
    pub code: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    pub message: String,
    pub primary_span: ResolvedSpan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_spans: Option<Vec<JsonSecondarySpan>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<BTreeMap<String, CounterexampleValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_edits: Option<Vec<JsonSuggestedEdit>>,
}

/// Accumulator for compiler diagnostics.
#[derive(Debug, Default, Clone)]
pub struct DiagBag {
    diagnostics: Vec<Diagnostic>,
}

impl DiagBag {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, diag: Diagnostic) {
        self.diagnostics.push(diag);
    }

    pub fn extend(&mut self, other: Self) {
        self.diagnostics.extend(other.diagnostics);
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.diagnostics.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.diagnostics.len()
    }

    #[must_use]
    pub fn items(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<Diagnostic> {
        self.diagnostics
    }

    /// Render diagnostics as newline-delimited JSON objects (NDJSON), one schema-valid object per line.
    #[must_use]
    pub fn render_json_lines(&self, sources: &SourceMap) -> String {
        self.diagnostics
            .iter()
            .map(|d| d.render_json(sources))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[must_use]
    pub fn render_human(&self, sources: &SourceMap) -> String {
        self.diagnostics
            .iter()
            .map(|d| d.render_human(sources))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_diagnostic_conforms_to_spec_schema() {
        let schema_str = include_str!("../../../spec/diagnostics.schema.json");
        let schema_json: serde_json::Value = serde_json::from_str(schema_str).expect("valid json");
        let validator = jsonschema::validator_for(&schema_json).expect("valid schema");

        let mut sm = SourceMap::new();
        let fid = sm.add_file("test.tek", "fn f(p: u16) -> u16 { return p }\n");
        let diag = Diagnostic::error(
            "E0701",
            Category::Refinement,
            "refinement `self >= 1 && self <= 65535` not satisfied",
            Span::new(fid, 5, 11),
        )
        .with_secondary(Span::new(fid, 29, 30), "returned here")
        .with_counterexample("p", CounterexampleValue::Int(0))
        .with_fix(
            "add where clause",
            Applicability::MachineApplicable,
            Span::new(fid, 20, 20),
            " where p >= 1",
        );

        let rendered = diag.render_json(&sm);
        let value: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
        assert!(
            validator.is_valid(&value),
            "schema validation failed: {rendered}"
        );
    }
}
