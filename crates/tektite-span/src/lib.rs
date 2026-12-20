#![forbid(unsafe_code)]

//! Source file registry, byte spans, and line/column resolution for Tektite.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};

/// Compact handle identifying a source file in a [`SourceMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileId(pub u32);

impl FileId {
    pub const DUMMY: Self = Self(u32::MAX);

    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Half-open byte range `[start, end)` inside a specific [`FileId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub const DUMMY: Self = Self {
        file: FileId::DUMMY,
        start: 0,
        end: 0,
    };

    #[must_use]
    pub const fn new(file: FileId, start: u32, end: u32) -> Self {
        Self { file, start, end }
    }

    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        if self.file.0 != other.file.0 {
            return self;
        }
        let start = if self.start < other.start {
            self.start
        } else {
            other.start
        };
        let end = if self.end > other.end {
            self.end
        } else {
            other.end
        };
        Self {
            file: self.file,
            start,
            end,
        }
    }

    #[must_use]
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// 1-based line and column coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineCol {
    pub line: u32,
    pub col: u32,
}

/// Resolved span matching `spec/diagnostics.schema.json`'s `$defs/Span`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResolvedSpan {
    pub file: String,
    pub byte_start: u32,
    pub byte_end: u32,
    pub line_start: u32,
    pub col_start: u32,
    pub line_end: u32,
    pub col_end: u32,
}

/// An interned source file with precomputed newline byte offsets.
#[derive(Debug, Clone)]
pub struct SourceFile {
    pub id: FileId,
    pub name: String,
    pub path: Option<PathBuf>,
    pub source: String,
    line_starts: Vec<u32>,
}

impl SourceFile {
    #[must_use]
    pub fn new(id: FileId, name: impl Into<String>, path: Option<PathBuf>, source: String) -> Self {
        let mut line_starts = vec![0u32];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push((idx + 1) as u32);
            }
        }
        Self {
            id,
            name: name.into(),
            path,
            source,
            line_starts,
        }
    }

    /// Resolve a byte offset to 1-based line and column (Unicode scalar count).
    #[must_use]
    pub fn line_col(&self, byte_offset: u32) -> LineCol {
        let mut clamped = (byte_offset as usize).min(self.source.len());
        while clamped > 0 && !self.source.is_char_boundary(clamped) {
            clamped -= 1;
        }
        let line_idx = match self.line_starts.binary_search(&(clamped as u32)) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx] as usize;
        let prefix = &self.source[line_start..clamped];
        let col = prefix.chars().count() as u32 + 1;
        LineCol {
            line: (line_idx as u32) + 1,
            col,
        }
    }

    /// Return the text of a 1-based line (without trailing `\r\n` or `\n`).
    #[must_use]
    pub fn line_text(&self, line_1based: u32) -> Option<&str> {
        let idx = line_1based.checked_sub(1)? as usize;
        let start = *self.line_starts.get(idx)? as usize;
        let end = self
            .line_starts
            .get(idx + 1)
            .map_or(self.source.len(), |&v| v as usize);
        let slice = &self.source[start..end];
        Some(slice.trim_end_matches(&['\r', '\n'][..]))
    }

    #[must_use]
    pub fn slice(&self, span: Span) -> &str {
        let mut start = (span.start as usize).min(self.source.len());
        while start > 0 && !self.source.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (span.end as usize).min(self.source.len()).max(start);
        while end > start && !self.source.is_char_boundary(end) {
            end -= 1;
        }
        &self.source[start..end]
    }
}

/// Collection of all source files loaded during a compilation session.
#[derive(Debug, Default, Clone)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

impl SourceMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_file(&mut self, name: impl Into<String>, source: impl Into<String>) -> FileId {
        let id = FileId(self.files.len() as u32);
        let name_str = name.into();
        let path = Some(PathBuf::from(&name_str));
        self.files
            .push(SourceFile::new(id, name_str, path, source.into()));
        id
    }

    pub fn add_path(&mut self, path: &Path, source: String) -> FileId {
        let id = FileId(self.files.len() as u32);
        let name = path.display().to_string();
        self.files
            .push(SourceFile::new(id, name, Some(path.to_path_buf()), source));
        id
    }

    #[must_use]
    pub fn get(&self, id: FileId) -> Option<&SourceFile> {
        self.files.get(id.as_usize())
    }

    #[must_use]
    pub fn files(&self) -> &[SourceFile] {
        &self.files
    }

    /// Resolve a [`Span`] into a schema-compliant [`ResolvedSpan`].
    #[must_use]
    pub fn resolve(&self, span: Span) -> ResolvedSpan {
        if let Some(file) = self.get(span.file) {
            let start_lc = file.line_col(span.start);
            let end_lc = file.line_col(span.end);
            ResolvedSpan {
                file: file.name.clone(),
                byte_start: span.start,
                byte_end: span.end,
                line_start: start_lc.line,
                col_start: start_lc.col,
                line_end: end_lc.line,
                col_end: end_lc.col,
            }
        } else {
            ResolvedSpan {
                file: "<unknown>".to_string(),
                byte_start: span.start,
                byte_end: span.end,
                line_start: 1,
                col_start: 1,
                line_end: 1,
                col_end: 1,
            }
        }
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file#{}:{}..{}", self.file.0, self.start, self.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_and_resolve() {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("demo.tek", "fn main() {\n    let x = 42\n}\n");
        let f = sm.get(fid).expect("file exists");
        assert_eq!(f.line_col(0), LineCol { line: 1, col: 1 });
        assert_eq!(f.line_col(12), LineCol { line: 2, col: 1 });
        assert_eq!(f.line_col(16), LineCol { line: 2, col: 5 });
        assert_eq!(f.line_text(2), Some("    let x = 42"));
        let resolved = sm.resolve(Span::new(fid, 16, 19));
        assert_eq!(resolved.file, "demo.tek");
        assert_eq!(resolved.line_start, 2);
        assert_eq!(resolved.col_start, 5);
        assert_eq!(resolved.col_end, 8);
    }
}
