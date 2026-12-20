//! Zero-dependency drop-in `jq` JSON processor for standalone static `tekbox` binaries.
//!
//! Supports standard `jq` flags (`-r`, `-c`, `-C`, `-M`, `-n`, `-s`, `-R`, `-e`, `-S`, `-j`, `-a`,
//! `--tab`, `--arg`, `--argjson`, `--rawfile`, `--slurpfile`, `-f`/`--from-file`, clustered short
//! flags) and a rich filter engine: pipes, comma streams, `.a.b`, `.[i]`, `.[a:b]`, `.[]`, `?`,
//! constructors (`[...]`, `{k: v, shorthand}`), arithmetic/comparison/logic/`//`, updates
//! (`=`, `|=`, `+=`, `-=`, `*=`, `/=`), `if/elif/else/end`, `try/catch`, `as $x`, `reduce`,
//! `foreach`, string interpolation `"\(...)"`, and 55+ standard `jq` builtins & `@format`s.

use crate::coreutils_core::{io_isatty, stdout_buf};
use crate::swiss_core::{base64_decode, base64_encode};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};

// ============================================================================
// 1. Order-Preserving JSON Value Model + Fast Streaming Parser
// ============================================================================

#[derive(Debug, Clone)]
pub enum JVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn type_rank(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(false) => 1,
            Self::Bool(true) => 2,
            Self::Int(_) | Self::Float(_) => 3,
            Self::Str(_) => 4,
            Self::Arr(_) => 5,
            Self::Obj(_) => 6,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) | Self::Float(_) => "number",
            Self::Str(_) => "string",
            Self::Arr(_) => "array",
            Self::Obj(_) => "object",
        }
    }

    #[inline]
    fn is_truthy(&self) -> bool {
        !matches!(self, Self::Null | Self::Bool(false))
    }

    #[inline]
    fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Int(n) => Some(n as f64),
            Self::Float(f) => Some(f),
            _ => None,
        }
    }

    fn obj_get(&self, key: &str) -> &JVal {
        if let Self::Obj(pairs) = self {
            for (k, v) in pairs {
                if k == key {
                    return v;
                }
            }
        }
        &JVal::Null
    }

    fn obj_set(pairs: &mut Vec<(String, JVal)>, key: String, val: JVal) {
        for (k, v) in pairs.iter_mut() {
            if *k == key {
                *v = val;
                return;
            }
        }
        pairs.push((key, val));
    }

    fn obj_del(pairs: &mut Vec<(String, JVal)>, key: &str) {
        pairs.retain(|(k, _)| k != key);
    }

    fn eq_jq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Int(a), Self::Float(b)) => (*a as f64) == *b,
            (Self::Float(a), Self::Int(b)) => *a == (*b as f64),
            (Self::Float(a), Self::Float(b)) => a == b,
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::Arr(a), Self::Arr(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.eq_jq(y))
            }
            (Self::Obj(a), Self::Obj(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                for (k, v) in a {
                    if let Some((_, bv)) = b.iter().find(|(bk, _)| bk == k) {
                        if !v.eq_jq(bv) {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn cmp_jq(&self, other: &Self) -> Ordering {
        let ra = self.type_rank();
        let rb = other.type_rank();
        if ra != rb {
            return ra.cmp(&rb);
        }
        match (self, other) {
            (Self::Null, Self::Null) | (Self::Bool(_), Self::Bool(_)) => Ordering::Equal,
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::Int(a), Self::Float(b)) => (*a as f64).total_cmp(b),
            (Self::Float(a), Self::Int(b)) => a.total_cmp(&(*b as f64)),
            (Self::Float(a), Self::Float(b)) => a.total_cmp(b),
            (Self::Str(a), Self::Str(b)) => a.cmp(b),
            (Self::Arr(a), Self::Arr(b)) => {
                for (x, y) in a.iter().zip(b.iter()) {
                    let c = x.cmp_jq(y);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                a.len().cmp(&b.len())
            }
            (Self::Obj(a), Self::Obj(b)) => {
                let mut ka: Vec<&str> = a.iter().map(|(k, _)| k.as_str()).collect();
                let mut kb: Vec<&str> = b.iter().map(|(k, _)| k.as_str()).collect();
                ka.sort_unstable();
                kb.sort_unstable();
                let ck = ka.cmp(&kb);
                if ck != Ordering::Equal {
                    return ck;
                }
                for k in ka {
                    let va = self.obj_get(k);
                    let vb = other.obj_get(k);
                    let cv = va.cmp_jq(vb);
                    if cv != Ordering::Equal {
                        return cv;
                    }
                }
                Ordering::Equal
            }
            _ => Ordering::Equal,
        }
    }

    fn contains_jq(&self, needle: &Self) -> bool {
        match (self, needle) {
            (Self::Str(a), Self::Str(b)) => a.contains(b.as_str()),
            (Self::Arr(a), Self::Arr(b)) => {
                b.iter().all(|nb| a.iter().any(|na| na.contains_jq(nb)))
            }
            (Self::Obj(a), Self::Obj(b)) => b.iter().all(|(k, nv)| {
                a.iter()
                    .find(|(ak, _)| ak == k)
                    .is_some_and(|(_, av)| av.contains_jq(nv))
            }),
            _ => self.eq_jq(needle),
        }
    }
}

const MAX_JSON_DEPTH: usize = 128;

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0, depth: 0 }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn parse_next(&mut self) -> Result<Option<JVal>, String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Ok(None);
        }
        self.parse_value().map(Some)
    }

    fn parse_value(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err("unexpected end of JSON input".to_string());
        }
        match self.b[self.i] {
            b'n' => {
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    Ok(JVal::Null)
                } else {
                    Err(format!("invalid literal at byte {}", self.i))
                }
            }
            b't' => {
                if self.b[self.i..].starts_with(b"true") {
                    self.i += 4;
                    Ok(JVal::Bool(true))
                } else {
                    Err(format!("invalid literal at byte {}", self.i))
                }
            }
            b'f' => {
                if self.b[self.i..].starts_with(b"false") {
                    self.i += 5;
                    Ok(JVal::Bool(false))
                } else {
                    Err(format!("invalid literal at byte {}", self.i))
                }
            }
            b'"' => self.parse_string().map(JVal::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            c => Err(format!(
                "unexpected character '{}' at byte {}",
                c as char, self.i
            )),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.i + 4 > self.b.len() {
            return Err("truncated \\u escape".to_string());
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| "invalid utf8 in \\u".to_string())?;
        let val = u16::from_str_radix(s, 16).map_err(|_| format!("invalid hex \\u{s}"))?;
        self.i += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.i += 1; // skip opening '"'
        let start = self.i;
        // Fast path: scan until '"' or '\\'
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'"' {
                let s = std::str::from_utf8(&self.b[start..self.i])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?
                    .to_string();
                self.i += 1;
                return Ok(s);
            }
            if c == b'\\' {
                break;
            }
            self.i += 1;
        }
        let mut out = String::from_utf8_lossy(&self.b[start..self.i]).into_owned();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return Ok(out);
            }
            if c == b'\\' {
                if self.i >= self.b.len() {
                    return Err("unterminated escape".to_string());
                }
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.i + 2 <= self.b.len()
                                && self.b[self.i] == b'\\'
                                && self.b[self.i + 1] == b'u'
                            {
                                self.i += 2;
                                let lo = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&lo) {
                                    let cp = 0x10000
                                        + (((u32::from(code) - 0xD800) << 10)
                                            | (u32::from(lo) - 0xDC00));
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                    }
                                }
                            }
                        } else if let Some(ch) = char::from_u32(u32::from(code)) {
                            out.push(ch);
                        }
                    }
                    other => {
                        out.push(other as char);
                    }
                }
            } else if c < 0x80 {
                out.push(c as char);
            } else {
                // Multi-byte UTF-8
                let rest = &self.b[self.i - 1..];
                let s = std::str::from_utf8(rest)
                    .ok()
                    .and_then(|st| st.chars().next());
                if let Some(ch) = s {
                    out.push(ch);
                    self.i += ch.len_utf8() - 1;
                } else {
                    out.push(char::REPLACEMENT_CHARACTER);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JVal, String> {
        let start = self.i;
        let mut is_float = false;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i < self.b.len() && self.b[self.i] == b'.' {
            is_float = true;
            self.i += 1;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i < self.b.len() && (self.b[self.i] == b'e' || self.b[self.i] == b'E') {
            is_float = true;
            self.i += 1;
            if self.i < self.b.len() && (self.b[self.i] == b'+' || self.b[self.i] == b'-') {
                self.i += 1;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i])
            .map_err(|_| "invalid number".to_string())?;
        if !is_float && let Ok(iv) = s.parse::<i64>() {
            return Ok(JVal::Int(iv));
        }
        let fv = s
            .parse::<f64>()
            .map_err(|_| format!("invalid number `{s}`"))?;
        Ok(JVal::Float(fv))
    }

    fn parse_array(&mut self) -> Result<JVal, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum (128)".to_string());
        }
        self.depth += 1;
        let res = (|| -> Result<JVal, String> {
            self.i += 1; // skip '['
            let mut items = Vec::new();
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b']' {
                self.i += 1;
                return Ok(JVal::Arr(items));
            }
            loop {
                items.push(self.parse_value()?);
                self.skip_ws();
                if self.i >= self.b.len() {
                    return Err("unterminated JSON array".to_string());
                }
                match self.b[self.i] {
                    b',' => self.i += 1,
                    b']' => {
                        self.i += 1;
                        return Ok(JVal::Arr(items));
                    }
                    c => {
                        return Err(format!(
                            "expected ',' or ']' in array, found '{}' at byte {}",
                            c as char, self.i
                        ));
                    }
                }
            }
        })();
        self.depth -= 1;
        res
    }

    fn parse_object(&mut self) -> Result<JVal, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum (128)".to_string());
        }
        self.depth += 1;
        let res = (|| -> Result<JVal, String> {
            self.i += 1; // skip '{'
            let mut pairs: Vec<(String, JVal)> = Vec::new();
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b'}' {
                self.i += 1;
                return Ok(JVal::Obj(pairs));
            }
            loop {
                self.skip_ws();
                if self.i >= self.b.len() || self.b[self.i] != b'"' {
                    return Err(format!("expected object key string at byte {}", self.i));
                }
                let key = self.parse_string()?;
                self.skip_ws();
                if self.i >= self.b.len() || self.b[self.i] != b':' {
                    return Err(format!("expected ':' after key at byte {}", self.i));
                }
                self.i += 1;
                let val = self.parse_value()?;
                JVal::obj_set(&mut pairs, key, val);
                self.skip_ws();
                if self.i >= self.b.len() {
                    return Err("unterminated JSON object".to_string());
                }
                match self.b[self.i] {
                    b',' => self.i += 1,
                    b'}' => {
                        self.i += 1;
                        return Ok(JVal::Obj(pairs));
                    }
                    c => {
                        return Err(format!(
                            "expected ',' or '}}' in object, found '{}' at byte {}",
                            c as char, self.i
                        ));
                    }
                }
            }
        })();
        self.depth -= 1;
        res
    }
}

pub fn parse_json_str(s: &str) -> Result<JVal, String> {
    let mut p = JsonParser::new(s.as_bytes());
    let val = p
        .parse_next()?
        .ok_or_else(|| "empty JSON input".to_string())?;
    Ok(val)
}

// ============================================================================
// 2. Fast JSON Serializer (Pretty, Compact, Color, Sort-Keys, ASCII-Escape)
// ============================================================================

struct FmtOpts {
    compact: bool,
    color: bool,
    sort_keys: bool,
    ascii_only: bool,
    tab_indent: bool,
}

fn write_json_escaped(out: &mut Vec<u8>, s: &str, ascii_only: bool) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let needs = b < 0x20 || b == b'"' || b == b'\\' || (ascii_only && b >= 0x80);
        if !needs {
            continue;
        }
        if idx > start {
            out.extend_from_slice(&bytes[start..idx]);
        }
        if b < 0x80 {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0C => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                c => {
                    let _ = write!(out, "\\u{c:04x}");
                }
            }
            start = idx + 1;
        } else {
            // Fall back to char-level escape for remaining string when ascii_only
            for ch in s[idx..].chars() {
                match ch {
                    '"' => out.extend_from_slice(b"\\\""),
                    '\\' => out.extend_from_slice(b"\\\\"),
                    '\u{0008}' => out.extend_from_slice(b"\\b"),
                    '\u{000C}' => out.extend_from_slice(b"\\f"),
                    '\n' => out.extend_from_slice(b"\\n"),
                    '\r' => out.extend_from_slice(b"\\r"),
                    '\t' => out.extend_from_slice(b"\\t"),
                    c if (c as u32) < 0x20 => {
                        let _ = write!(out, "\\u{:04x}", c as u32);
                    }
                    c if (c as u32) < 0x80 => out.push(c as u8),
                    c => {
                        let mut u16buf = [0u16; 2];
                        for unit in c.encode_utf16(&mut u16buf) {
                            let _ = write!(out, "\\u{unit:04x}");
                        }
                    }
                }
            }
            out.push(b'"');
            return;
        }
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
}

fn push_indent(out: &mut Vec<u8>, depth: usize, tab: bool) {
    if tab {
        for _ in 0..depth {
            out.push(b'\t');
        }
    } else {
        for _ in 0..depth {
            out.extend_from_slice(b"  ");
        }
    }
}

fn format_json(val: &JVal, opts: &FmtOpts, depth: usize, out: &mut Vec<u8>) {
    match val {
        JVal::Null => {
            if opts.color {
                out.extend_from_slice(b"\x1b[1;30mnull\x1b[0m");
            } else {
                out.extend_from_slice(b"null");
            }
        }
        JVal::Bool(b) => {
            let txt = if *b { &b"true"[..] } else { &b"false"[..] };
            if opts.color {
                out.extend_from_slice(b"\x1b[0;39m");
                out.extend_from_slice(txt);
                out.extend_from_slice(b"\x1b[0m");
            } else {
                out.extend_from_slice(txt);
            }
        }
        JVal::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JVal::Float(f) => {
            if f.is_nan() || f.is_infinite() {
                out.extend_from_slice(b"null");
            } else if f.fract() == 0.0 && f.abs() < 1e15 {
                let _ = write!(out, "{f:.0}");
            } else {
                let _ = write!(out, "{f}");
            }
        }
        JVal::Str(s) => {
            if opts.color {
                out.extend_from_slice(b"\x1b[0;32m");
                write_json_escaped(out, s, opts.ascii_only);
                out.extend_from_slice(b"\x1b[0m");
            } else {
                write_json_escaped(out, s, opts.ascii_only);
            }
        }
        JVal::Arr(items) => {
            if items.is_empty() {
                out.extend_from_slice(b"[]");
                return;
            }
            out.push(b'[');
            if !opts.compact {
                out.push(b'\n');
            }
            for (idx, item) in items.iter().enumerate() {
                if !opts.compact {
                    push_indent(out, depth + 1, opts.tab_indent);
                }
                format_json(item, opts, depth + 1, out);
                if idx + 1 < items.len() {
                    out.push(b',');
                }
                if !opts.compact {
                    out.push(b'\n');
                }
            }
            if !opts.compact {
                push_indent(out, depth, opts.tab_indent);
            }
            out.push(b']');
        }
        JVal::Obj(pairs) => {
            if pairs.is_empty() {
                out.extend_from_slice(b"{}");
                return;
            }
            let mut order: Vec<usize> = (0..pairs.len()).collect();
            if opts.sort_keys {
                order.sort_by(|&a, &b| pairs[a].0.cmp(&pairs[b].0));
            }
            out.push(b'{');
            if !opts.compact {
                out.push(b'\n');
            }
            for (pos, idx) in order.iter().enumerate() {
                let (k, v) = &pairs[*idx];
                if !opts.compact {
                    push_indent(out, depth + 1, opts.tab_indent);
                }
                if opts.color {
                    out.extend_from_slice(b"\x1b[1;34m");
                    write_json_escaped(out, k, opts.ascii_only);
                    out.extend_from_slice(b"\x1b[0m");
                } else {
                    write_json_escaped(out, k, opts.ascii_only);
                }
                if opts.compact {
                    out.push(b':');
                } else {
                    out.extend_from_slice(b": ");
                }
                format_json(v, opts, depth + 1, out);
                if pos + 1 < order.len() {
                    out.push(b',');
                }
                if !opts.compact {
                    out.push(b'\n');
                }
            }
            if !opts.compact {
                push_indent(out, depth, opts.tab_indent);
            }
            out.push(b'}');
        }
    }
}

fn to_compact_json_string(v: &JVal) -> String {
    let mut buf = Vec::with_capacity(64);
    format_json(
        v,
        &FmtOpts {
            compact: true,
            color: false,
            sort_keys: false,
            ascii_only: false,
            tab_indent: false,
        },
        0,
        &mut buf,
    );
    String::from_utf8_lossy(&buf).into_owned()
}

// ============================================================================
// 3. `jq` Filter Lexer & AST
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Dot,
    DotDot,
    Pipe,
    Comma,
    Semi,
    Colon,
    Question,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Alt, // //
    Eq,  // ==
    Ne,  // !=
    Lt,
    Le,
    Gt,
    Ge,
    Assign,  // =
    Update,  // |=
    PlusEq,  // +=
    MinusEq, // -=
    StarEq,  // *=
    SlashEq, // /=
    AltEq,   // //=
    Ident(String),
    Var(String),
    Format(String), // @base64, @csv, etc.
    Int(i64),
    Float(f64),
    Str(String),
    InterpStr(Vec<StrPart>),
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
enum StrPart {
    Lit(String),
    Expr(String),
}

fn lex_filter(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut toks = Vec::new();
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'.' => {
                if i + 1 < b.len() && b[i + 1] == b'.' {
                    toks.push(Tok::DotDot);
                    i += 2;
                } else {
                    toks.push(Tok::Dot);
                    i += 1;
                }
            }
            b'|' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::Update);
                    i += 2;
                } else {
                    toks.push(Tok::Pipe);
                    i += 1;
                }
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            b':' => {
                toks.push(Tok::Colon);
                i += 1;
            }
            b'?' => {
                toks.push(Tok::Question);
                i += 1;
            }
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                toks.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                toks.push(Tok::RBracket);
                i += 1;
            }
            b'{' => {
                toks.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
                i += 1;
            }
            b'+' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::PlusEq);
                    i += 2;
                } else {
                    toks.push(Tok::Plus);
                    i += 1;
                }
            }
            b'-' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::MinusEq);
                    i += 2;
                } else {
                    toks.push(Tok::Minus);
                    i += 1;
                }
            }
            b'*' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::StarEq);
                    i += 2;
                } else {
                    toks.push(Tok::Star);
                    i += 1;
                }
            }
            b'/' => {
                if i + 2 < b.len() && b[i + 1] == b'/' && b[i + 2] == b'=' {
                    toks.push(Tok::AltEq);
                    i += 3;
                } else if i + 1 < b.len() && b[i + 1] == b'/' {
                    toks.push(Tok::Alt);
                    i += 2;
                } else if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::SlashEq);
                    i += 2;
                } else {
                    toks.push(Tok::Slash);
                    i += 1;
                }
            }
            b'%' => {
                toks.push(Tok::Percent);
                i += 1;
            }
            b'=' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::Eq);
                    i += 2;
                } else {
                    toks.push(Tok::Assign);
                    i += 1;
                }
            }
            b'!' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::Ne);
                    i += 2;
                } else {
                    return Err(format!("unexpected '!' at offset {i}"));
                }
            }
            b'<' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::Le);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < b.len() && b[i + 1] == b'=' {
                    toks.push(Tok::Ge);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            b'$' => {
                i += 1;
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                toks.push(Tok::Var(src[s..i].to_string()));
            }
            b'@' => {
                i += 1;
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                toks.push(Tok::Format(src[s..i].to_string()));
            }
            b'"' => {
                i += 1;
                let mut parts: Vec<StrPart> = Vec::new();
                let mut cur = String::new();
                let mut has_interp = false;
                let mut closed = false;
                while i < b.len() {
                    let c = b[i];
                    i += 1;
                    if c == b'"' {
                        closed = true;
                        break;
                    }
                    if c == b'\\' {
                        if i >= b.len() {
                            return Err("unterminated string escape in filter".to_string());
                        }
                        let esc = b[i];
                        i += 1;
                        match esc {
                            b'(' => {
                                has_interp = true;
                                if !cur.is_empty() {
                                    parts.push(StrPart::Lit(std::mem::take(&mut cur)));
                                }
                                let expr_start = i;
                                let mut depth = 1usize;
                                let mut in_q = false;
                                while i < b.len() && depth > 0 {
                                    let ch = b[i];
                                    if in_q {
                                        if ch == b'\\' && i + 1 < b.len() {
                                            i += 2;
                                            continue;
                                        }
                                        if ch == b'"' {
                                            in_q = false;
                                        }
                                    } else {
                                        match ch {
                                            b'"' => in_q = true,
                                            b'(' => depth += 1,
                                            b')' => depth -= 1,
                                            _ => {}
                                        }
                                    }
                                    i += 1;
                                }
                                if depth != 0 {
                                    return Err("unterminated \\(...) interpolation".to_string());
                                }
                                parts.push(StrPart::Expr(src[expr_start..i - 1].to_string()));
                            }
                            b'"' => cur.push('"'),
                            b'\\' => cur.push('\\'),
                            b'/' => cur.push('/'),
                            b'b' => cur.push('\u{0008}'),
                            b'f' => cur.push('\u{000C}'),
                            b'n' => cur.push('\n'),
                            b'r' => cur.push('\r'),
                            b't' => cur.push('\t'),
                            b'u' => {
                                if i + 4 <= b.len()
                                    && let Ok(code) = u32::from_str_radix(&src[i..i + 4], 16)
                                    && let Some(ch) = char::from_u32(code)
                                {
                                    cur.push(ch);
                                    i += 4;
                                }
                            }
                            other => cur.push(other as char),
                        }
                    } else if c < 0x80 {
                        cur.push(c as char);
                    } else {
                        let ch = src[i - 1..].chars().next().unwrap_or('\u{FFFD}');
                        cur.push(ch);
                        i += ch.len_utf8() - 1;
                    }
                }
                if !closed {
                    return Err("unterminated string literal in filter".to_string());
                }
                if has_interp {
                    if !cur.is_empty() {
                        parts.push(StrPart::Lit(cur));
                    }
                    toks.push(Tok::InterpStr(parts));
                } else {
                    toks.push(Tok::Str(cur));
                }
            }
            b'0'..=b'9' => {
                let s = i;
                let mut is_f = false;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                if i < b.len() && b[i] == b'.' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
                    is_f = true;
                    i += 1;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                    is_f = true;
                    i += 1;
                    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                        i += 1;
                    }
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let raw = &src[s..i];
                if !is_f && let Ok(n) = raw.parse::<i64>() {
                    toks.push(Tok::Int(n));
                } else {
                    let f = raw
                        .parse::<f64>()
                        .map_err(|_| format!("invalid number `{raw}`"))?;
                    toks.push(Tok::Float(f));
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                toks.push(Tok::Ident(src[s..i].to_string()));
            }
            c => return Err(format!("unexpected character '{}' in filter", c as char)),
        }
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

#[derive(Debug, Clone)]
enum Expr {
    Identity,
    RecurseAll, // ..
    Lit(JVal),
    Interp(Vec<InterpPart>),
    Var(String),
    Format(String),
    Pipe(Box<Expr>, Box<Expr>),
    Comma(Box<Expr>, Box<Expr>),
    Bind(Box<Expr>, String, Box<Expr>), // expr as $var | body
    Field(Box<Expr>, String, bool),     // base.key (?)
    Index(Box<Expr>, Box<Expr>, bool),  // base[idx] (?)
    Slice(Box<Expr>, Option<Box<Expr>>, Option<Box<Expr>>, bool),
    Iter(Box<Expr>, bool), // base[] (?)
    Array(Option<Box<Expr>>),
    Object(Vec<(ObjKey, Expr)>),
    UnaryNeg(Box<Expr>),
    BinOp(BinOp, Box<Expr>, Box<Expr>),
    UpdateOp(UpdateKind, Box<Expr>, Box<Expr>),
    If(Box<Expr>, Box<Expr>, Box<Expr>),
    Try(Box<Expr>, Option<Box<Expr>>),
    Call(String, Vec<Expr>),
    Reduce(Box<Expr>, String, Box<Expr>, Box<Expr>),
    Foreach(Box<Expr>, String, Box<Expr>, Box<Expr>, Option<Box<Expr>>),
}

#[derive(Debug, Clone)]
enum InterpPart {
    Lit(String),
    Expr(Expr),
}

#[derive(Debug, Clone)]
enum ObjKey {
    Lit(String),
    Expr(Expr),
}

#[derive(Debug, Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Alt,
}

#[derive(Debug, Clone, Copy)]
enum UpdateKind {
    Assign,
    PipeUpdate,
    AddEq,
    SubEq,
    MulEq,
    DivEq,
    AltEq,
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

fn is_jq_keyword(s: &str) -> bool {
    matches!(
        s,
        "then" | "else" | "elif" | "end" | "and" | "or" | "as" | "catch"
    )
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, expected: &Tok) -> bool {
        if self.peek() == expected {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), String> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(format!("expected {expected:?}, found {:?}", self.peek()))
        }
    }

    fn parse_program(&mut self) -> Result<Expr, String> {
        let e = self.parse_pipe()?;
        if *self.peek() != Tok::Eof {
            return Err(format!("unexpected trailing token {:?}", self.peek()));
        }
        Ok(e)
    }

    fn parse_pipe(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_comma()?;
        if matches!(self.peek(), Tok::Ident(s) if s == "as") {
            self.next();
            let Tok::Var(vname) = self.next() else {
                return Err("expected $var after `as`".to_string());
            };
            self.expect(&Tok::Pipe)?;
            let body = self.parse_pipe()?;
            return Ok(Expr::Bind(Box::new(lhs), vname, Box::new(body)));
        }
        if self.eat(&Tok::Pipe) {
            let rhs = self.parse_pipe()?;
            return Ok(Expr::Pipe(Box::new(lhs), Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_comma(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_update()?;
        while self.eat(&Tok::Comma) {
            let rhs = self.parse_update()?;
            lhs = Expr::Comma(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_update(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_alt()?;
        let kind = match self.peek() {
            Tok::Assign => Some(UpdateKind::Assign),
            Tok::Update => Some(UpdateKind::PipeUpdate),
            Tok::PlusEq => Some(UpdateKind::AddEq),
            Tok::MinusEq => Some(UpdateKind::SubEq),
            Tok::StarEq => Some(UpdateKind::MulEq),
            Tok::SlashEq => Some(UpdateKind::DivEq),
            Tok::AltEq => Some(UpdateKind::AltEq),
            _ => None,
        };
        if let Some(k) = kind {
            self.next();
            let rhs = self.parse_update()?;
            return Ok(Expr::UpdateOp(k, Box::new(lhs), Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_alt(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_or()?;
        while self.eat(&Tok::Alt) {
            let rhs = self.parse_or()?;
            lhs = Expr::BinOp(BinOp::Alt, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Tok::Ident(s) if s == "or") {
            self.next();
            let rhs = self.parse_and()?;
            lhs = Expr::BinOp(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_cmp()?;
        while matches!(self.peek(), Tok::Ident(s) if s == "and") {
            self.next();
            let rhs = self.parse_cmp()?;
            lhs = Expr::BinOp(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Tok::Eq => Some(BinOp::Eq),
                Tok::Ne => Some(BinOp::Ne),
                Tok::Lt => Some(BinOp::Lt),
                Tok::Le => Some(BinOp::Le),
                Tok::Gt => Some(BinOp::Gt),
                Tok::Ge => Some(BinOp::Ge),
                _ => None,
            };
            if let Some(o) = op {
                self.next();
                let rhs = self.parse_add()?;
                lhs = Expr::BinOp(o, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Tok::Plus => Some(BinOp::Add),
                Tok::Minus => Some(BinOp::Sub),
                _ => None,
            };
            if let Some(o) = op {
                self.next();
                let rhs = self.parse_mul()?;
                lhs = Expr::BinOp(o, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Tok::Star => Some(BinOp::Mul),
                Tok::Slash => Some(BinOp::Div),
                Tok::Percent => Some(BinOp::Mod),
                _ => None,
            };
            if let Some(o) = op {
                self.next();
                let rhs = self.parse_unary()?;
                lhs = Expr::BinOp(o, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.eat(&Tok::Minus) {
            let e = self.parse_unary()?;
            return Ok(Expr::UnaryNeg(Box::new(e)));
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Tok::Dot => {
                    self.next();
                    let key = match self.next() {
                        Tok::Ident(s) | Tok::Str(s) => s,
                        other => {
                            return Err(format!("expected field name after '.', got {other:?}"));
                        }
                    };
                    let opt = self.eat(&Tok::Question);
                    expr = Expr::Field(Box::new(expr), key, opt);
                }
                Tok::LBracket => {
                    self.next();
                    if self.eat(&Tok::RBracket) {
                        let opt = self.eat(&Tok::Question);
                        expr = Expr::Iter(Box::new(expr), opt);
                    } else if self.eat(&Tok::Colon) {
                        let hi = if self.eat(&Tok::RBracket) {
                            None
                        } else {
                            let e = self.parse_pipe()?;
                            self.expect(&Tok::RBracket)?;
                            Some(Box::new(e))
                        };
                        let opt = self.eat(&Tok::Question);
                        expr = Expr::Slice(Box::new(expr), None, hi, opt);
                    } else {
                        let first = self.parse_pipe()?;
                        if self.eat(&Tok::Colon) {
                            let hi = if self.eat(&Tok::RBracket) {
                                None
                            } else {
                                let e = self.parse_pipe()?;
                                self.expect(&Tok::RBracket)?;
                                Some(Box::new(e))
                            };
                            let opt = self.eat(&Tok::Question);
                            expr = Expr::Slice(Box::new(expr), Some(Box::new(first)), hi, opt);
                        } else {
                            self.expect(&Tok::RBracket)?;
                            let opt = self.eat(&Tok::Question);
                            expr = Expr::Index(Box::new(expr), Box::new(first), opt);
                        }
                    }
                }
                Tok::Question => {
                    self.next();
                    expr = Expr::Try(Box::new(expr), None);
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Tok::Dot => match self.peek() {
                Tok::Ident(s) if !is_jq_keyword(s) => {
                    let Tok::Ident(key) = self.next() else {
                        unreachable!()
                    };
                    let opt = self.eat(&Tok::Question);
                    Ok(Expr::Field(Box::new(Expr::Identity), key, opt))
                }
                Tok::Str(_) => {
                    let Tok::Str(key) = self.next() else {
                        unreachable!()
                    };
                    let opt = self.eat(&Tok::Question);
                    Ok(Expr::Field(Box::new(Expr::Identity), key, opt))
                }
                _ => Ok(Expr::Identity),
            },
            Tok::DotDot => Ok(Expr::RecurseAll),
            Tok::Int(n) => Ok(Expr::Lit(JVal::Int(n))),
            Tok::Float(f) => Ok(Expr::Lit(JVal::Float(f))),
            Tok::Str(s) => Ok(Expr::Lit(JVal::Str(s))),
            Tok::InterpStr(parts) => {
                let mut parsed = Vec::with_capacity(parts.len());
                for p in parts {
                    match p {
                        StrPart::Lit(s) => parsed.push(InterpPart::Lit(s)),
                        StrPart::Expr(src) => {
                            let sub_toks = lex_filter(&src)?;
                            let sub_expr = Parser::new(sub_toks).parse_program()?;
                            parsed.push(InterpPart::Expr(sub_expr));
                        }
                    }
                }
                Ok(Expr::Interp(parsed))
            }
            Tok::Var(v) => Ok(Expr::Var(v)),
            Tok::Format(f) => Ok(Expr::Format(f)),
            Tok::LParen => {
                let e = self.parse_pipe()?;
                self.expect(&Tok::RParen)?;
                Ok(e)
            }
            Tok::LBracket => {
                if self.eat(&Tok::RBracket) {
                    Ok(Expr::Array(None))
                } else {
                    let e = self.parse_pipe()?;
                    self.expect(&Tok::RBracket)?;
                    Ok(Expr::Array(Some(Box::new(e))))
                }
            }
            Tok::LBrace => self.parse_object_ctor(),
            Tok::Ident(name) => match name.as_str() {
                "null" => Ok(Expr::Lit(JVal::Null)),
                "true" => Ok(Expr::Lit(JVal::Bool(true))),
                "false" => Ok(Expr::Lit(JVal::Bool(false))),
                "if" => self.parse_if(),
                "try" => {
                    let body = self.parse_unary()?;
                    let handler = if matches!(self.peek(), Tok::Ident(s) if s == "catch") {
                        self.next();
                        Some(Box::new(self.parse_unary()?))
                    } else {
                        None
                    };
                    Ok(Expr::Try(Box::new(body), handler))
                }
                "reduce" => self.parse_reduce(),
                "foreach" => self.parse_foreach(),
                _ => {
                    if self.eat(&Tok::LParen) {
                        let mut args = Vec::new();
                        if !self.eat(&Tok::RParen) {
                            loop {
                                args.push(self.parse_pipe()?);
                                if self.eat(&Tok::Semi) {
                                    continue;
                                }
                                self.expect(&Tok::RParen)?;
                                break;
                            }
                        }
                        Ok(Expr::Call(name, args))
                    } else {
                        Ok(Expr::Call(name, Vec::new()))
                    }
                }
            },
            other => Err(format!("unexpected token {other:?} in filter")),
        }
    }

    fn parse_if(&mut self) -> Result<Expr, String> {
        let cond = self.parse_pipe()?;
        match self.next() {
            Tok::Ident(s) if s == "then" => {}
            other => return Err(format!("expected `then`, got {other:?}")),
        }
        let then_br = self.parse_pipe()?;
        let else_br = match self.peek() {
            Tok::Ident(s) if s == "elif" => {
                self.next();
                self.parse_if()?
            }
            Tok::Ident(s) if s == "else" => {
                self.next();
                let e = self.parse_pipe()?;
                match self.next() {
                    Tok::Ident(s) if s == "end" => e,
                    other => return Err(format!("expected `end`, got {other:?}")),
                }
            }
            Tok::Ident(s) if s == "end" => {
                self.next();
                Expr::Identity
            }
            other => return Err(format!("expected `elif`, `else`, or `end`, got {other:?}")),
        };
        Ok(Expr::If(
            Box::new(cond),
            Box::new(then_br),
            Box::new(else_br),
        ))
    }

    fn parse_reduce(&mut self) -> Result<Expr, String> {
        let iter = self.parse_update()?;
        match self.next() {
            Tok::Ident(s) if s == "as" => {}
            other => return Err(format!("expected `as` in reduce, got {other:?}")),
        }
        let Tok::Var(vname) = self.next() else {
            return Err("expected $var in reduce".to_string());
        };
        self.expect(&Tok::LParen)?;
        let init = self.parse_pipe()?;
        self.expect(&Tok::Semi)?;
        let update = self.parse_pipe()?;
        self.expect(&Tok::RParen)?;
        Ok(Expr::Reduce(
            Box::new(iter),
            vname,
            Box::new(init),
            Box::new(update),
        ))
    }

    fn parse_foreach(&mut self) -> Result<Expr, String> {
        let iter = self.parse_update()?;
        match self.next() {
            Tok::Ident(s) if s == "as" => {}
            other => return Err(format!("expected `as` in foreach, got {other:?}")),
        }
        let Tok::Var(vname) = self.next() else {
            return Err("expected $var in foreach".to_string());
        };
        self.expect(&Tok::LParen)?;
        let init = self.parse_pipe()?;
        self.expect(&Tok::Semi)?;
        let update = self.parse_pipe()?;
        let extract = if self.eat(&Tok::Semi) {
            Some(Box::new(self.parse_pipe()?))
        } else {
            None
        };
        self.expect(&Tok::RParen)?;
        Ok(Expr::Foreach(
            Box::new(iter),
            vname,
            Box::new(init),
            Box::new(update),
            extract,
        ))
    }

    fn parse_object_ctor(&mut self) -> Result<Expr, String> {
        let mut entries = Vec::new();
        if self.eat(&Tok::RBrace) {
            return Ok(Expr::Object(entries));
        }
        loop {
            let (key, val) = match self.peek().clone() {
                Tok::LParen => {
                    self.next();
                    let kexpr = self.parse_pipe()?;
                    self.expect(&Tok::RParen)?;
                    self.expect(&Tok::Colon)?;
                    let vexpr = self.parse_update()?;
                    (ObjKey::Expr(kexpr), vexpr)
                }
                Tok::Var(vname) => {
                    self.next();
                    if self.eat(&Tok::Colon) {
                        let vexpr = self.parse_update()?;
                        (ObjKey::Lit(vname), vexpr)
                    } else {
                        (ObjKey::Lit(vname.clone()), Expr::Var(vname))
                    }
                }
                Tok::Ident(name) | Tok::Str(name) => {
                    self.next();
                    if self.eat(&Tok::Colon) {
                        let vexpr = self.parse_update()?;
                        (ObjKey::Lit(name), vexpr)
                    } else {
                        // Shorthand `{foo}` == `{"foo": .foo}`
                        (
                            ObjKey::Lit(name.clone()),
                            Expr::Field(Box::new(Expr::Identity), name, false),
                        )
                    }
                }
                other => return Err(format!("unexpected token {other:?} in object literal")),
            };
            entries.push((key, val));
            if self.eat(&Tok::Comma) {
                if self.eat(&Tok::RBrace) {
                    break;
                }
                continue;
            }
            self.expect(&Tok::RBrace)?;
            break;
        }
        Ok(Expr::Object(entries))
    }
}

// ============================================================================
// 4. Filter Evaluator & 55+ Builtins
// ============================================================================

#[derive(Clone, Default)]
struct Env {
    vars: HashMap<String, JVal>,
}

fn eval_single_or_null(expr: &Expr, input: &JVal, env: &Env) -> Result<JVal, String> {
    let mut res = eval(expr, input, env)?;
    Ok(if res.is_empty() {
        JVal::Null
    } else {
        res.remove(0)
    })
}

fn resolve_index(i: i64, len: usize) -> Option<usize> {
    let l = len as i64;
    let idx = if i < 0 { l + i } else { i };
    if idx >= 0 && idx < l {
        Some(idx as usize)
    } else {
        None
    }
}

fn clamp_slice(i: i64, len: usize) -> usize {
    let l = len as i64;
    let idx = if i < 0 { l + i } else { i };
    idx.clamp(0, l) as usize
}

fn deep_merge_obj(a: &[(String, JVal)], b: &[(String, JVal)]) -> JVal {
    let mut out = a.to_vec();
    for (k, v) in b {
        if let Some((_, existing)) = out.iter_mut().find(|(ek, _)| ek == k) {
            if let (JVal::Obj(ea), JVal::Obj(eb)) = (&*existing, v) {
                *existing = deep_merge_obj(ea, eb);
            } else {
                *existing = v.clone();
            }
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    JVal::Obj(out)
}

fn eval_binop(op: BinOp, a: JVal, b: JVal) -> Result<JVal, String> {
    match op {
        BinOp::Add => match (a, b) {
            (JVal::Null, x) | (x, JVal::Null) => Ok(x),
            (JVal::Int(x), JVal::Int(y)) => Ok(JVal::Int(x.wrapping_add(y))),
            (JVal::Int(x), JVal::Float(y)) => Ok(JVal::Float(x as f64 + y)),
            (JVal::Float(x), JVal::Int(y)) => Ok(JVal::Float(x + y as f64)),
            (JVal::Float(x), JVal::Float(y)) => Ok(JVal::Float(x + y)),
            (JVal::Str(mut x), JVal::Str(y)) => {
                x.push_str(&y);
                Ok(JVal::Str(x))
            }
            (JVal::Arr(mut x), JVal::Arr(y)) => {
                x.extend(y);
                Ok(JVal::Arr(x))
            }
            (JVal::Obj(mut x), JVal::Obj(y)) => {
                for (k, v) in y {
                    JVal::obj_set(&mut x, k, v);
                }
                Ok(JVal::Obj(x))
            }
            (x, y) => Err(format!(
                "{} and {} cannot be added",
                x.type_name(),
                y.type_name()
            )),
        },
        BinOp::Sub => match (a, b) {
            (JVal::Int(x), JVal::Int(y)) => Ok(JVal::Int(x.wrapping_sub(y))),
            (JVal::Int(x), JVal::Float(y)) => Ok(JVal::Float(x as f64 - y)),
            (JVal::Float(x), JVal::Int(y)) => Ok(JVal::Float(x - y as f64)),
            (JVal::Float(x), JVal::Float(y)) => Ok(JVal::Float(x - y)),
            (JVal::Arr(x), JVal::Arr(y)) => {
                let res = x
                    .into_iter()
                    .filter(|item| !y.iter().any(|rm| item.eq_jq(rm)))
                    .collect();
                Ok(JVal::Arr(res))
            }
            (x, y) => Err(format!(
                "{} and {} cannot be subtracted",
                x.type_name(),
                y.type_name()
            )),
        },
        BinOp::Mul => match (a, b) {
            (JVal::Int(x), JVal::Int(y)) => Ok(JVal::Int(x.wrapping_mul(y))),
            (JVal::Int(x), JVal::Float(y)) => Ok(JVal::Float(x as f64 * y)),
            (JVal::Float(x), JVal::Int(y)) => Ok(JVal::Float(x * y as f64)),
            (JVal::Float(x), JVal::Float(y)) => Ok(JVal::Float(x * y)),
            (JVal::Str(s), JVal::Int(n)) | (JVal::Int(n), JVal::Str(s)) => {
                if n <= 0 {
                    Ok(JVal::Null)
                } else {
                    const MAX_REPEAT_BYTES: usize = 32 * 1024 * 1024;
                    let max_n = if s.is_empty() {
                        0
                    } else {
                        MAX_REPEAT_BYTES / s.len()
                    };
                    let count = (n as usize).min(max_n);
                    Ok(JVal::Str(s.repeat(count)))
                }
            }
            (JVal::Obj(x), JVal::Obj(y)) => Ok(deep_merge_obj(&x, &y)),
            (x, y) => Err(format!(
                "{} and {} cannot be multiplied",
                x.type_name(),
                y.type_name()
            )),
        },
        BinOp::Div => match (&a, &b) {
            (JVal::Str(s), JVal::Str(sep)) => Ok(JVal::Arr(
                s.split(sep.as_str())
                    .map(|p| JVal::Str(p.to_string()))
                    .collect(),
            )),
            _ => {
                let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) else {
                    return Err(format!(
                        "{} and {} cannot be divided",
                        a.type_name(),
                        b.type_name()
                    ));
                };
                if y == 0.0 {
                    return Err("division by zero".to_string());
                }
                let q = x / y;
                if let (JVal::Int(ix), JVal::Int(iy)) = (&a, &b)
                    && let Some(rem) = ix.checked_rem(*iy)
                    && rem == 0
                    && let Some(iq) = ix.checked_div(*iy)
                {
                    Ok(JVal::Int(iq))
                } else {
                    Ok(JVal::Float(q))
                }
            }
        },
        BinOp::Mod => match (a, b) {
            (JVal::Int(x), JVal::Int(y)) => {
                if y == 0 {
                    Err("modulo by zero".to_string())
                } else {
                    Ok(JVal::Int(x.wrapping_rem(y)))
                }
            }
            (x, y) => {
                let (Some(fx), Some(fy)) = (x.as_f64(), y.as_f64()) else {
                    return Err("cannot take remainder of non-numbers".to_string());
                };
                let iy = fy as i64;
                if fy == 0.0 || iy == 0 {
                    Err("modulo by zero".to_string())
                } else {
                    Ok(JVal::Int((fx as i64).wrapping_rem(iy)))
                }
            }
        },
        BinOp::Eq => Ok(JVal::Bool(a.eq_jq(&b))),
        BinOp::Ne => Ok(JVal::Bool(!a.eq_jq(&b))),
        BinOp::Lt => Ok(JVal::Bool(a.cmp_jq(&b) == Ordering::Less)),
        BinOp::Le => Ok(JVal::Bool(a.cmp_jq(&b) != Ordering::Greater)),
        BinOp::Gt => Ok(JVal::Bool(a.cmp_jq(&b) == Ordering::Greater)),
        BinOp::Ge => Ok(JVal::Bool(a.cmp_jq(&b) != Ordering::Less)),
        BinOp::And | BinOp::Or | BinOp::Alt => unreachable!(),
    }
}

/// Apply an update (`=`, `|=`, `+=`, etc.) to `target` along path `lhs`.
fn apply_update(
    kind: UpdateKind,
    lhs: &Expr,
    rhs: &Expr,
    root: &JVal,
    cur: &JVal,
    env: &Env,
) -> Result<JVal, String> {
    match lhs {
        Expr::Identity => {
            let new_val = match kind {
                UpdateKind::Assign => eval_single_or_null(rhs, root, env)?,
                UpdateKind::PipeUpdate => eval_single_or_null(rhs, cur, env)?,
                UpdateKind::AddEq => {
                    let r = eval_single_or_null(rhs, root, env)?;
                    eval_binop(BinOp::Add, cur.clone(), r)?
                }
                UpdateKind::SubEq => {
                    let r = eval_single_or_null(rhs, root, env)?;
                    eval_binop(BinOp::Sub, cur.clone(), r)?
                }
                UpdateKind::MulEq => {
                    let r = eval_single_or_null(rhs, root, env)?;
                    eval_binop(BinOp::Mul, cur.clone(), r)?
                }
                UpdateKind::DivEq => {
                    let r = eval_single_or_null(rhs, root, env)?;
                    eval_binop(BinOp::Div, cur.clone(), r)?
                }
                UpdateKind::AltEq => {
                    if cur.is_truthy() {
                        cur.clone()
                    } else {
                        eval_single_or_null(rhs, root, env)?
                    }
                }
            };
            Ok(new_val)
        }
        Expr::Field(base, key, _) => {
            let sub_update = |sub_cur: &JVal| -> Result<JVal, String> {
                let mut pairs = match sub_cur {
                    JVal::Obj(p) => p.clone(),
                    JVal::Null => Vec::new(),
                    other => {
                        return Err(format!(
                            "Cannot index {} with string \"{key}\"",
                            other.type_name()
                        ));
                    }
                };
                let old_val = pairs
                    .iter()
                    .find(|(k, _)| k == key)
                    .map_or(JVal::Null, |(_, v)| v.clone());
                let updated = apply_update(kind, &Expr::Identity, rhs, root, &old_val, env)?;
                JVal::obj_set(&mut pairs, key.clone(), updated);
                Ok(JVal::Obj(pairs))
            };
            apply_nested_update(base, root, cur, env, &sub_update)
        }
        Expr::Index(base, idx_expr, _) => {
            let idx_val = eval_single_or_null(idx_expr, root, env)?;
            let sub_update = |sub_cur: &JVal| -> Result<JVal, String> {
                match (&idx_val, sub_cur) {
                    (JVal::Str(k), JVal::Obj(p)) => {
                        let mut pairs = p.clone();
                        let old_val = pairs
                            .iter()
                            .find(|(ek, _)| ek == k)
                            .map_or(JVal::Null, |(_, v)| v.clone());
                        let updated =
                            apply_update(kind, &Expr::Identity, rhs, root, &old_val, env)?;
                        JVal::obj_set(&mut pairs, k.clone(), updated);
                        Ok(JVal::Obj(pairs))
                    }
                    (JVal::Int(i), JVal::Arr(arr)) => {
                        let mut out = arr.clone();
                        if let Some(pos) = resolve_index(*i, out.len()) {
                            out[pos] =
                                apply_update(kind, &Expr::Identity, rhs, root, &out[pos], env)?;
                        } else if *i >= 0 {
                            const MAX_ARRAY_RESIZE: usize = 1_000_000;
                            let pos = *i as usize;
                            if pos >= MAX_ARRAY_RESIZE {
                                return Err(format!(
                                    "array index {pos} exceeds maximum resize limit ({MAX_ARRAY_RESIZE})"
                                ));
                            }
                            if pos >= out.len() {
                                out.resize(pos + 1, JVal::Null);
                            }
                            out[pos] =
                                apply_update(kind, &Expr::Identity, rhs, root, &JVal::Null, env)?;
                        }
                        Ok(JVal::Arr(out))
                    }
                    _ => Ok(sub_cur.clone()),
                }
            };
            apply_nested_update(base, root, cur, env, &sub_update)
        }
        Expr::Iter(base, _) => {
            let sub_update = |sub_cur: &JVal| -> Result<JVal, String> {
                match sub_cur {
                    JVal::Arr(arr) => {
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            out.push(apply_update(kind, &Expr::Identity, rhs, root, item, env)?);
                        }
                        Ok(JVal::Arr(out))
                    }
                    JVal::Obj(pairs) => {
                        let mut out = Vec::with_capacity(pairs.len());
                        for (k, v) in pairs {
                            out.push((
                                k.clone(),
                                apply_update(kind, &Expr::Identity, rhs, root, v, env)?,
                            ));
                        }
                        Ok(JVal::Obj(out))
                    }
                    other => Ok(other.clone()),
                }
            };
            apply_nested_update(base, root, cur, env, &sub_update)
        }
        _ => Err("unsupported left-hand side in assignment/update".to_string()),
    }
}

fn apply_nested_update(
    base: &Expr,
    root: &JVal,
    cur: &JVal,
    env: &Env,
    leaf: &dyn Fn(&JVal) -> Result<JVal, String>,
) -> Result<JVal, String> {
    match base {
        Expr::Identity => leaf(cur),
        Expr::Field(parent, key, _) => {
            let mid = |sub: &JVal| -> Result<JVal, String> {
                let mut pairs = match sub {
                    JVal::Obj(p) => p.clone(),
                    JVal::Null => Vec::new(),
                    other => {
                        return Err(format!(
                            "Cannot index {} with string \"{key}\"",
                            other.type_name()
                        ));
                    }
                };
                let old = pairs
                    .iter()
                    .find(|(k, _)| k == key)
                    .map_or(JVal::Null, |(_, v)| v.clone());
                let updated = leaf(&old)?;
                JVal::obj_set(&mut pairs, key.clone(), updated);
                Ok(JVal::Obj(pairs))
            };
            apply_nested_update(parent, root, cur, env, &mid)
        }
        Expr::Iter(parent, _) => {
            let mid = |sub: &JVal| -> Result<JVal, String> {
                match sub {
                    JVal::Arr(arr) => {
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            out.push(leaf(item)?);
                        }
                        Ok(JVal::Arr(out))
                    }
                    JVal::Obj(pairs) => {
                        let mut out = Vec::with_capacity(pairs.len());
                        for (k, v) in pairs {
                            out.push((k.clone(), leaf(v)?));
                        }
                        Ok(JVal::Obj(out))
                    }
                    other => Ok(other.clone()),
                }
            };
            apply_nested_update(parent, root, cur, env, &mid)
        }
        Expr::Index(parent, idx_expr, _) => {
            let idx_val = eval_single_or_null(idx_expr, root, env)?;
            let mid = |sub: &JVal| -> Result<JVal, String> {
                match (&idx_val, sub) {
                    (JVal::Int(i), JVal::Arr(arr)) => {
                        let mut out = arr.clone();
                        if let Some(pos) = resolve_index(*i, out.len()) {
                            out[pos] = leaf(&out[pos])?;
                        }
                        Ok(JVal::Arr(out))
                    }
                    (JVal::Str(k), JVal::Obj(p)) => {
                        let mut pairs = p.clone();
                        let old = pairs
                            .iter()
                            .find(|(ek, _)| ek == k)
                            .map_or(JVal::Null, |(_, v)| v.clone());
                        let updated = leaf(&old)?;
                        JVal::obj_set(&mut pairs, k.clone(), updated);
                        Ok(JVal::Obj(pairs))
                    }
                    _ => Ok(sub.clone()),
                }
            };
            apply_nested_update(parent, root, cur, env, &mid)
        }
        _ => leaf(cur),
    }
}

fn delete_path(cur: &JVal, path: &Expr, root: &JVal, env: &Env) -> Result<JVal, String> {
    match path {
        Expr::Field(base, key, _) => {
            let leaf = |sub: &JVal| -> Result<JVal, String> {
                if let JVal::Obj(p) = sub {
                    let mut pairs = p.clone();
                    JVal::obj_del(&mut pairs, key);
                    Ok(JVal::Obj(pairs))
                } else {
                    Ok(sub.clone())
                }
            };
            apply_nested_update(base, root, cur, env, &leaf)
        }
        Expr::Index(base, idx_expr, _) => {
            let idx_val = eval_single_or_null(idx_expr, root, env)?;
            let leaf = |sub: &JVal| -> Result<JVal, String> {
                match (&idx_val, sub) {
                    (JVal::Str(k), JVal::Obj(p)) => {
                        let mut pairs = p.clone();
                        JVal::obj_del(&mut pairs, k);
                        Ok(JVal::Obj(pairs))
                    }
                    (JVal::Int(i), JVal::Arr(arr)) => {
                        let mut out = arr.clone();
                        if let Some(pos) = resolve_index(*i, out.len()) {
                            out.remove(pos);
                        }
                        Ok(JVal::Arr(out))
                    }
                    _ => Ok(sub.clone()),
                }
            };
            apply_nested_update(base, root, cur, env, &leaf)
        }
        Expr::Comma(a, b) => {
            let after_a = delete_path(cur, a, root, env)?;
            delete_path(&after_a, b, root, env)
        }
        _ => Ok(cur.clone()),
    }
}

fn format_at(fmt: &str, input: &JVal) -> Result<JVal, String> {
    let as_text = |v: &JVal| -> String {
        match v {
            JVal::Str(s) => s.clone(),
            other => to_compact_json_string(other),
        }
    };
    match fmt {
        "text" => Ok(JVal::Str(as_text(input))),
        "json" => Ok(JVal::Str(to_compact_json_string(input))),
        "base64" => {
            let s = as_text(input);
            let enc = base64_encode(s.as_bytes(), false);
            Ok(JVal::Str(String::from_utf8_lossy(&enc).into_owned()))
        }
        "base64d" => {
            let s = as_text(input);
            let dec = base64_decode(s.as_bytes(), true).map_err(str::to_string)?;
            Ok(JVal::Str(String::from_utf8_lossy(&dec).into_owned()))
        }
        "uri" => {
            let s = as_text(input);
            let mut out = String::with_capacity(s.len());
            for b in s.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{b:02X}"));
                }
            }
            Ok(JVal::Str(out))
        }
        "html" => {
            let s = as_text(input);
            let out = s
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&apos;");
            Ok(JVal::Str(out))
        }
        "sh" => {
            let quote = |v: &JVal| -> String {
                let s = as_text(v);
                format!("'{}'", s.replace('\'', "'\\''"))
            };
            match input {
                JVal::Arr(arr) => Ok(JVal::Str(
                    arr.iter().map(quote).collect::<Vec<_>>().join(" "),
                )),
                other => Ok(JVal::Str(quote(other))),
            }
        }
        "csv" => {
            let JVal::Arr(arr) = input else {
                return Err(format!(
                    "{} cannot be csv-formatted, only array",
                    input.type_name()
                ));
            };
            let parts: Vec<String> = arr
                .iter()
                .map(|v| match v {
                    JVal::Null => String::new(),
                    JVal::Bool(b) => b.to_string(),
                    JVal::Int(n) => n.to_string(),
                    JVal::Float(f) => f.to_string(),
                    JVal::Str(s) => format!("\"{}\"", s.replace('"', "\"\"")),
                    other => format!("\"{}\"", to_compact_json_string(other).replace('"', "\"\"")),
                })
                .collect();
            Ok(JVal::Str(parts.join(",")))
        }
        "tsv" => {
            let JVal::Arr(arr) = input else {
                return Err(format!(
                    "{} cannot be tsv-formatted, only array",
                    input.type_name()
                ));
            };
            let parts: Vec<String> = arr
                .iter()
                .map(|v| match v {
                    JVal::Null => String::new(),
                    JVal::Bool(b) => b.to_string(),
                    JVal::Int(n) => n.to_string(),
                    JVal::Float(f) => f.to_string(),
                    JVal::Str(s) => s
                        .replace('\\', "\\\\")
                        .replace('\t', "\\t")
                        .replace('\n', "\\n")
                        .replace('\r', "\\r"),
                    other => to_compact_json_string(other),
                })
                .collect();
            Ok(JVal::Str(parts.join("\t")))
        }
        other => Err(format!("unknown format @{other}")),
    }
}

fn flatten_arr(arr: &[JVal], depth: Option<usize>, out: &mut Vec<JVal>) {
    for v in arr {
        match (v, depth) {
            (JVal::Arr(sub), None) => flatten_arr(sub, None, out),
            (JVal::Arr(sub), Some(d)) if d > 0 => flatten_arr(sub, Some(d - 1), out),
            _ => out.push(v.clone()),
        }
    }
}

fn collect_recurse(v: &JVal, out: &mut Vec<JVal>) {
    out.push(v.clone());
    match v {
        JVal::Arr(a) => {
            for item in a {
                collect_recurse(item, out);
            }
        }
        JVal::Obj(p) => {
            for (_, val) in p {
                collect_recurse(val, out);
            }
        }
        _ => {}
    }
}

fn collect_paths(v: &JVal, cur: &mut Vec<JVal>, leaves_only: bool, out: &mut Vec<JVal>) {
    match v {
        JVal::Arr(a) => {
            for (idx, item) in a.iter().enumerate() {
                cur.push(JVal::Int(idx as i64));
                if !leaves_only || !matches!(item, JVal::Arr(_) | JVal::Obj(_)) {
                    out.push(JVal::Arr(cur.clone()));
                }
                collect_paths(item, cur, leaves_only, out);
                cur.pop();
            }
        }
        JVal::Obj(p) => {
            for (k, val) in p {
                cur.push(JVal::Str(k.clone()));
                if !leaves_only || !matches!(val, JVal::Arr(_) | JVal::Obj(_)) {
                    out.push(JVal::Arr(cur.clone()));
                }
                collect_paths(val, cur, leaves_only, out);
                cur.pop();
            }
        }
        _ => {}
    }
}

fn eval_builtin(name: &str, args: &[Expr], input: &JVal, env: &Env) -> Result<Vec<JVal>, String> {
    match (name, args.len()) {
        ("empty", 0) => Ok(Vec::new()),
        ("not", 0) => Ok(vec![JVal::Bool(!input.is_truthy())]),
        ("type", 0) => Ok(vec![JVal::Str(input.type_name().to_string())]),
        ("error", 0) => Err(match input {
            JVal::Str(s) => s.clone(),
            other => to_compact_json_string(other),
        }),
        ("error", 1) => {
            let msg = eval_single_or_null(&args[0], input, env)?;
            Err(match msg {
                JVal::Str(s) => s,
                other => to_compact_json_string(&other),
            })
        }
        ("select", 1) => {
            let mut out = Vec::new();
            for cond in eval(&args[0], input, env)? {
                if cond.is_truthy() {
                    out.push(input.clone());
                }
            }
            Ok(out)
        }
        ("map", 1) => match input {
            JVal::Arr(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.extend(eval(&args[0], item, env)?);
                }
                Ok(vec![JVal::Arr(out)])
            }
            JVal::Obj(pairs) => {
                let mut out = Vec::with_capacity(pairs.len());
                for (_, v) in pairs {
                    out.extend(eval(&args[0], v, env)?);
                }
                Ok(vec![JVal::Arr(out)])
            }
            other => Err(format!("Cannot iterate over {}", other.type_name())),
        },
        ("map_values", 1) => match input {
            JVal::Arr(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(v) = eval(&args[0], item, env)?.into_iter().next() {
                        out.push(v);
                    }
                }
                Ok(vec![JVal::Arr(out)])
            }
            JVal::Obj(pairs) => {
                let mut out = Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    if let Some(nv) = eval(&args[0], v, env)?.into_iter().next() {
                        out.push((k.clone(), nv));
                    }
                }
                Ok(vec![JVal::Obj(out)])
            }
            other => Err(format!("Cannot iterate over {}", other.type_name())),
        },
        ("length", 0) => match input {
            JVal::Null => Ok(vec![JVal::Int(0)]),
            JVal::Str(s) => Ok(vec![JVal::Int(s.chars().count() as i64)]),
            JVal::Arr(a) => Ok(vec![JVal::Int(a.len() as i64)]),
            JVal::Obj(o) => Ok(vec![JVal::Int(o.len() as i64)]),
            JVal::Int(n) => {
                if let Some(a) = n.checked_abs() {
                    Ok(vec![JVal::Int(a)])
                } else {
                    Ok(vec![JVal::Float((*n as f64).abs())])
                }
            }
            JVal::Float(f) => Ok(vec![JVal::Float(f.abs())]),
            JVal::Bool(_) => Err("boolean has no length".to_string()),
        },
        ("utf8bytelength", 0) => match input {
            JVal::Str(s) => Ok(vec![JVal::Int(s.len() as i64)]),
            other => Err(format!(
                "{} only strings have UTF-8 byte length",
                other.type_name()
            )),
        },
        ("keys", 0) => match input {
            JVal::Obj(pairs) => {
                let mut ks: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
                ks.sort();
                Ok(vec![JVal::Arr(ks.into_iter().map(JVal::Str).collect())])
            }
            JVal::Arr(a) => Ok(vec![JVal::Arr(
                (0..a.len()).map(|i| JVal::Int(i as i64)).collect(),
            )]),
            other => Err(format!("{} has no keys", other.type_name())),
        },
        ("keys_unsorted", 0) => match input {
            JVal::Obj(pairs) => Ok(vec![JVal::Arr(
                pairs.iter().map(|(k, _)| JVal::Str(k.clone())).collect(),
            )]),
            JVal::Arr(a) => Ok(vec![JVal::Arr(
                (0..a.len()).map(|i| JVal::Int(i as i64)).collect(),
            )]),
            other => Err(format!("{} has no keys", other.type_name())),
        },
        ("values", 0) => {
            if matches!(input, JVal::Null) {
                Ok(Vec::new())
            } else {
                Ok(vec![input.clone()])
            }
        }
        ("has", 1) => {
            let k = eval_single_or_null(&args[0], input, env)?;
            let res = match (input, &k) {
                (JVal::Obj(p), JVal::Str(s)) => p.iter().any(|(ek, _)| ek == s),
                (JVal::Arr(a), JVal::Int(i)) => *i >= 0 && (*i as usize) < a.len(),
                _ => false,
            };
            Ok(vec![JVal::Bool(res)])
        }
        ("in", 1) => {
            let container = eval_single_or_null(&args[0], input, env)?;
            let res = match (&container, input) {
                (JVal::Obj(p), JVal::Str(s)) => p.iter().any(|(ek, _)| ek == s),
                (JVal::Arr(a), JVal::Int(i)) => *i >= 0 && (*i as usize) < a.len(),
                _ => false,
            };
            Ok(vec![JVal::Bool(res)])
        }
        ("contains", 1) => {
            let b = eval_single_or_null(&args[0], input, env)?;
            Ok(vec![JVal::Bool(input.contains_jq(&b))])
        }
        ("inside", 1) => {
            let b = eval_single_or_null(&args[0], input, env)?;
            Ok(vec![JVal::Bool(b.contains_jq(input))])
        }
        ("to_entries", 0) => match input {
            JVal::Obj(pairs) => Ok(vec![JVal::Arr(
                pairs
                    .iter()
                    .map(|(k, v)| {
                        JVal::Obj(vec![
                            ("key".to_string(), JVal::Str(k.clone())),
                            ("value".to_string(), v.clone()),
                        ])
                    })
                    .collect(),
            )]),
            other => Err(format!("Cannot convert {} to entries", other.type_name())),
        },
        ("from_entries", 0) => match input {
            JVal::Arr(arr) => {
                let mut pairs = Vec::with_capacity(arr.len());
                for item in arr {
                    if let JVal::Obj(p) = item {
                        let k = p
                            .iter()
                            .find(|(ek, _)| matches!(ek.as_str(), "key" | "Key" | "name" | "Name"))
                            .map(|(_, v)| match v {
                                JVal::Str(s) => s.clone(),
                                other => to_compact_json_string(other),
                            })
                            .unwrap_or_default();
                        let v = p
                            .iter()
                            .find(|(ek, _)| matches!(ek.as_str(), "value" | "Value"))
                            .map_or(JVal::Null, |(_, v)| v.clone());
                        JVal::obj_set(&mut pairs, k, v);
                    }
                }
                Ok(vec![JVal::Obj(pairs)])
            }
            other => Err(format!("Cannot convert {} from entries", other.type_name())),
        },
        ("with_entries", 1) => {
            let entries = eval_builtin("to_entries", &[], input, env)?;
            let Some(JVal::Arr(arr)) = entries.into_iter().next() else {
                return Ok(vec![JVal::Null]);
            };
            let mut mapped = Vec::with_capacity(arr.len());
            for item in arr {
                mapped.extend(eval(&args[0], &item, env)?);
            }
            eval_builtin("from_entries", &[], &JVal::Arr(mapped), env)
        }
        ("del", 1) => Ok(vec![delete_path(input, &args[0], input, env)?]),
        ("add", 0) => {
            let JVal::Arr(arr) = input else {
                return Err(format!("Cannot iterate over {}", input.type_name()));
            };
            let mut acc: Option<JVal> = None;
            for item in arr {
                acc = Some(match acc {
                    None => item.clone(),
                    Some(prev) => eval_binop(BinOp::Add, prev, item.clone())?,
                });
            }
            Ok(vec![acc.unwrap_or(JVal::Null)])
        }
        ("flatten", 0) => {
            let JVal::Arr(arr) = input else {
                return Err("flatten requires array".to_string());
            };
            let mut out = Vec::new();
            flatten_arr(arr, None, &mut out);
            Ok(vec![JVal::Arr(out)])
        }
        ("flatten", 1) => {
            let JVal::Arr(arr) = input else {
                return Err("flatten requires array".to_string());
            };
            let d = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0)
                .max(0.0) as usize;
            let mut out = Vec::new();
            flatten_arr(arr, Some(d), &mut out);
            Ok(vec![JVal::Arr(out)])
        }
        ("reverse", 0) => match input {
            JVal::Arr(a) => {
                let mut v = a.clone();
                v.reverse();
                Ok(vec![JVal::Arr(v)])
            }
            other => Err(format!("Cannot reverse {}", other.type_name())),
        },
        ("sort", 0) => match input {
            JVal::Arr(a) => {
                let mut v = a.clone();
                v.sort_by(JVal::cmp_jq);
                Ok(vec![JVal::Arr(v)])
            }
            other => Err(format!("Cannot sort {}", other.type_name())),
        },
        ("sort_by", 1) => match input {
            JVal::Arr(a) => {
                let mut keyed: Vec<(Vec<JVal>, JVal)> = Vec::with_capacity(a.len());
                for item in a {
                    keyed.push((eval(&args[0], item, env)?, item.clone()));
                }
                keyed.sort_by(|(ka, _), (kb, _)| {
                    for (x, y) in ka.iter().zip(kb.iter()) {
                        let c = x.cmp_jq(y);
                        if c != Ordering::Equal {
                            return c;
                        }
                    }
                    ka.len().cmp(&kb.len())
                });
                Ok(vec![JVal::Arr(keyed.into_iter().map(|(_, v)| v).collect())])
            }
            other => Err(format!("Cannot sort_by {}", other.type_name())),
        },
        ("unique", 0) => match input {
            JVal::Arr(a) => {
                let mut v = a.clone();
                v.sort_by(JVal::cmp_jq);
                v.dedup_by(|x, y| x.eq_jq(y));
                Ok(vec![JVal::Arr(v)])
            }
            other => Err(format!("Cannot unique {}", other.type_name())),
        },
        ("unique_by", 1) => match input {
            JVal::Arr(a) => {
                let mut keyed: Vec<(JVal, JVal)> = Vec::with_capacity(a.len());
                for item in a {
                    let k = eval_single_or_null(&args[0], item, env)?;
                    keyed.push((k, item.clone()));
                }
                keyed.sort_by(|(ka, _), (kb, _)| ka.cmp_jq(kb));
                keyed.dedup_by(|(ka, _), (kb, _)| ka.eq_jq(kb));
                Ok(vec![JVal::Arr(keyed.into_iter().map(|(_, v)| v).collect())])
            }
            other => Err(format!("Cannot unique_by {}", other.type_name())),
        },
        ("group_by", 1) => match input {
            JVal::Arr(a) => {
                let mut keyed: Vec<(JVal, JVal)> = Vec::with_capacity(a.len());
                for item in a {
                    let k = eval_single_or_null(&args[0], item, env)?;
                    keyed.push((k, item.clone()));
                }
                keyed.sort_by(|(ka, _), (kb, _)| ka.cmp_jq(kb));
                let mut groups: Vec<JVal> = Vec::new();
                let mut cur_key: Option<JVal> = None;
                let mut cur_grp: Vec<JVal> = Vec::new();
                for (k, v) in keyed {
                    if cur_key.as_ref().is_some_and(|ck| ck.eq_jq(&k)) {
                        cur_grp.push(v);
                    } else {
                        if !cur_grp.is_empty() {
                            groups.push(JVal::Arr(std::mem::take(&mut cur_grp)));
                        }
                        cur_key = Some(k);
                        cur_grp.push(v);
                    }
                }
                if !cur_grp.is_empty() {
                    groups.push(JVal::Arr(cur_grp));
                }
                Ok(vec![JVal::Arr(groups)])
            }
            other => Err(format!("Cannot group_by {}", other.type_name())),
        },
        ("min", 0) => match input {
            JVal::Arr(a) => Ok(vec![
                a.iter()
                    .min_by(|x, y| x.cmp_jq(y))
                    .cloned()
                    .unwrap_or(JVal::Null),
            ]),
            other => Err(format!("Cannot min {}", other.type_name())),
        },
        ("max", 0) => match input {
            JVal::Arr(a) => Ok(vec![
                a.iter()
                    .max_by(|x, y| x.cmp_jq(y))
                    .cloned()
                    .unwrap_or(JVal::Null),
            ]),
            other => Err(format!("Cannot max {}", other.type_name())),
        },
        ("min_by", 1) => match input {
            JVal::Arr(a) => {
                let mut best: Option<(JVal, JVal)> = None;
                for item in a {
                    let k = eval_single_or_null(&args[0], item, env)?;
                    if best
                        .as_ref()
                        .is_none_or(|(bk, _)| k.cmp_jq(bk) == Ordering::Less)
                    {
                        best = Some((k, item.clone()));
                    }
                }
                Ok(vec![best.map_or(JVal::Null, |(_, v)| v)])
            }
            other => Err(format!("Cannot min_by {}", other.type_name())),
        },
        ("max_by", 1) => match input {
            JVal::Arr(a) => {
                let mut best: Option<(JVal, JVal)> = None;
                for item in a {
                    let k = eval_single_or_null(&args[0], item, env)?;
                    if best
                        .as_ref()
                        .is_none_or(|(bk, _)| k.cmp_jq(bk) == Ordering::Greater)
                    {
                        best = Some((k, item.clone()));
                    }
                }
                Ok(vec![best.map_or(JVal::Null, |(_, v)| v)])
            }
            other => Err(format!("Cannot max_by {}", other.type_name())),
        },
        ("first", 0) => match input {
            JVal::Arr(a) => Ok(vec![a.first().cloned().unwrap_or(JVal::Null)]),
            other => Err(format!("Cannot index {}", other.type_name())),
        },
        ("first", 1) => Ok(eval(&args[0], input, env)?.into_iter().take(1).collect()),
        ("last", 0) => match input {
            JVal::Arr(a) => Ok(vec![a.last().cloned().unwrap_or(JVal::Null)]),
            other => Err(format!("Cannot index {}", other.type_name())),
        },
        ("last", 1) => Ok(eval(&args[0], input, env)?
            .into_iter()
            .last()
            .into_iter()
            .collect()),
        ("nth", 1) => {
            let n = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0) as i64;
            match input {
                JVal::Arr(a) => Ok(vec![
                    resolve_index(n, a.len()).map_or(JVal::Null, |idx| a[idx].clone()),
                ]),
                _ => Ok(vec![JVal::Null]),
            }
        }
        ("nth", 2) => {
            let n = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0) as usize;
            Ok(eval(&args[1], input, env)?
                .into_iter()
                .nth(n)
                .into_iter()
                .collect())
        }
        ("limit", 2) => {
            let n = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0)
                .max(0.0) as usize;
            Ok(eval(&args[1], input, env)?.into_iter().take(n).collect())
        }
        ("isempty", 1) => Ok(vec![JVal::Bool(eval(&args[0], input, env)?.is_empty())]),
        ("any", 0) => match input {
            JVal::Arr(a) => Ok(vec![JVal::Bool(a.iter().any(JVal::is_truthy))]),
            _ => Ok(vec![JVal::Bool(false)]),
        },
        ("any", 1) => match input {
            JVal::Arr(a) => {
                for item in a {
                    if eval(&args[0], item, env)?.iter().any(JVal::is_truthy) {
                        return Ok(vec![JVal::Bool(true)]);
                    }
                }
                Ok(vec![JVal::Bool(false)])
            }
            _ => Ok(vec![JVal::Bool(false)]),
        },
        ("all", 0) => match input {
            JVal::Arr(a) => Ok(vec![JVal::Bool(a.iter().all(JVal::is_truthy))]),
            _ => Ok(vec![JVal::Bool(true)]),
        },
        ("all", 1) => match input {
            JVal::Arr(a) => {
                for item in a {
                    if !eval(&args[0], item, env)?.iter().any(JVal::is_truthy) {
                        return Ok(vec![JVal::Bool(false)]);
                    }
                }
                Ok(vec![JVal::Bool(true)])
            }
            _ => Ok(vec![JVal::Bool(true)]),
        },
        ("range", 1) => {
            let hi = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0) as i64;
            Ok((0..hi).map(JVal::Int).collect())
        }
        ("range", 2) => {
            let lo = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0) as i64;
            let hi = eval_single_or_null(&args[1], input, env)?
                .as_f64()
                .unwrap_or(0.0) as i64;
            Ok((lo..hi).map(JVal::Int).collect())
        }
        ("range", 3) => {
            let lo = eval_single_or_null(&args[0], input, env)?
                .as_f64()
                .unwrap_or(0.0) as i64;
            let hi = eval_single_or_null(&args[1], input, env)?
                .as_f64()
                .unwrap_or(0.0) as i64;
            let step = eval_single_or_null(&args[2], input, env)?
                .as_f64()
                .unwrap_or(1.0) as i64;
            let mut out = Vec::new();
            if step > 0 {
                let mut cur = lo;
                while cur < hi {
                    out.push(JVal::Int(cur));
                    cur += step;
                }
            } else if step < 0 {
                let mut cur = lo;
                while cur > hi {
                    out.push(JVal::Int(cur));
                    cur += step;
                }
            }
            Ok(out)
        }
        ("tostring", 0) => Ok(vec![match input {
            JVal::Str(s) => JVal::Str(s.clone()),
            other => JVal::Str(to_compact_json_string(other)),
        }]),
        ("tonumber", 0) => match input {
            JVal::Int(_) | JVal::Float(_) => Ok(vec![input.clone()]),
            JVal::Str(s) => {
                let t = s.trim();
                if let Ok(iv) = t.parse::<i64>() {
                    Ok(vec![JVal::Int(iv)])
                } else if let Ok(fv) = t.parse::<f64>() {
                    Ok(vec![JVal::Float(fv)])
                } else {
                    Err(format!("string \"{s}\" cannot be parsed as a number"))
                }
            }
            other => Err(format!(
                "{} cannot be parsed as a number",
                other.type_name()
            )),
        },
        ("tojson", 0) => Ok(vec![JVal::Str(to_compact_json_string(input))]),
        ("fromjson", 0) => match input {
            JVal::Str(s) => Ok(vec![parse_json_str(s)?]),
            other => Err(format!(
                "{} only strings can be parsed with fromjson",
                other.type_name()
            )),
        },
        ("ascii_downcase", 0) => match input {
            JVal::Str(s) => Ok(vec![JVal::Str(s.to_ascii_lowercase())]),
            other => Err(format!("{} is not a string", other.type_name())),
        },
        ("ascii_upcase", 0) => match input {
            JVal::Str(s) => Ok(vec![JVal::Str(s.to_ascii_uppercase())]),
            other => Err(format!("{} is not a string", other.type_name())),
        },
        ("startswith", 1) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            match (input, pat) {
                (JVal::Str(s), JVal::Str(p)) => Ok(vec![JVal::Bool(s.starts_with(&p))]),
                _ => Err("startswith requires strings".to_string()),
            }
        }
        ("endswith", 1) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            match (input, pat) {
                (JVal::Str(s), JVal::Str(p)) => Ok(vec![JVal::Bool(s.ends_with(&p))]),
                _ => Err("endswith requires strings".to_string()),
            }
        }
        ("ltrimstr", 1) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            match (input, pat) {
                (JVal::Str(s), JVal::Str(p)) => {
                    Ok(vec![JVal::Str(s.strip_prefix(&p).unwrap_or(s).to_string())])
                }
                _ => Ok(vec![input.clone()]),
            }
        }
        ("rtrimstr", 1) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            match (input, pat) {
                (JVal::Str(s), JVal::Str(p)) => {
                    Ok(vec![JVal::Str(s.strip_suffix(&p).unwrap_or(s).to_string())])
                }
                _ => Ok(vec![input.clone()]),
            }
        }
        ("split", 1) => {
            let sep = eval_single_or_null(&args[0], input, env)?;
            match (input, sep) {
                (JVal::Str(s), JVal::Str(d)) => Ok(vec![JVal::Arr(
                    s.split(d.as_str())
                        .map(|p| JVal::Str(p.to_string()))
                        .collect(),
                )]),
                _ => Err("split requires strings".to_string()),
            }
        }
        ("join", 1) => {
            let sep = eval_single_or_null(&args[0], input, env)?;
            match (input, sep) {
                (JVal::Arr(arr), JVal::Str(d)) => {
                    let mut out = String::new();
                    for (idx, item) in arr.iter().enumerate() {
                        if idx > 0 {
                            out.push_str(&d);
                        }
                        match item {
                            JVal::Null => {}
                            JVal::Str(s) => out.push_str(s),
                            other => out.push_str(&to_compact_json_string(other)),
                        }
                    }
                    Ok(vec![JVal::Str(out)])
                }
                _ => Err("join requires array and separator string".to_string()),
            }
        }
        ("explode", 0) => match input {
            JVal::Str(s) => Ok(vec![JVal::Arr(
                s.chars().map(|c| JVal::Int(c as i64)).collect(),
            )]),
            _ => Err("explode requires string".to_string()),
        },
        ("implode", 0) => match input {
            JVal::Arr(arr) => {
                let mut s = String::with_capacity(arr.len());
                for v in arr {
                    if let Some(n) = v.as_f64()
                        && let Some(ch) = char::from_u32(n as u32)
                    {
                        s.push(ch);
                    }
                }
                Ok(vec![JVal::Str(s)])
            }
            _ => Err("implode requires array".to_string()),
        },
        ("test", 1) | ("test", 2) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            let flags = if args.len() == 2 {
                match eval_single_or_null(&args[1], input, env)? {
                    JVal::Str(s) => s,
                    _ => String::new(),
                }
            } else {
                String::new()
            };
            let JVal::Str(hay) = input else {
                return Err("test requires string input".to_string());
            };
            let JVal::Str(p) = pat else {
                return Err("test requires string pattern".to_string());
            };
            let ci = flags.contains('i');
            Ok(vec![JVal::Bool(mini_regex_match(hay, &p, ci))])
        }
        ("sub", 2) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            let rep = eval_single_or_null(&args[1], input, env)?;
            match (input, pat, rep) {
                (JVal::Str(s), JVal::Str(p), JVal::Str(r)) => {
                    Ok(vec![JVal::Str(s.replacen(&p, &r, 1))])
                }
                _ => Err("sub requires string arguments".to_string()),
            }
        }
        ("gsub", 2) => {
            let pat = eval_single_or_null(&args[0], input, env)?;
            let rep = eval_single_or_null(&args[1], input, env)?;
            match (input, pat, rep) {
                (JVal::Str(s), JVal::Str(p), JVal::Str(r)) => {
                    Ok(vec![JVal::Str(s.replace(&p, &r))])
                }
                _ => Err("gsub requires string arguments".to_string()),
            }
        }
        ("index", 1) => {
            let needle = eval_single_or_null(&args[0], input, env)?;
            let res = match (input, &needle) {
                (JVal::Str(h), JVal::Str(n)) => h.find(n.as_str()).map_or(JVal::Null, |bpos| {
                    JVal::Int(h[..bpos].chars().count() as i64)
                }),
                (JVal::Arr(a), _) => a
                    .iter()
                    .position(|x| x.eq_jq(&needle))
                    .map_or(JVal::Null, |p| JVal::Int(p as i64)),
                _ => JVal::Null,
            };
            Ok(vec![res])
        }
        ("rindex", 1) => {
            let needle = eval_single_or_null(&args[0], input, env)?;
            let res = match (input, &needle) {
                (JVal::Str(h), JVal::Str(n)) => h.rfind(n.as_str()).map_or(JVal::Null, |bpos| {
                    JVal::Int(h[..bpos].chars().count() as i64)
                }),
                (JVal::Arr(a), _) => a
                    .iter()
                    .rposition(|x| x.eq_jq(&needle))
                    .map_or(JVal::Null, |p| JVal::Int(p as i64)),
                _ => JVal::Null,
            };
            Ok(vec![res])
        }
        ("transpose", 0) => match input {
            JVal::Arr(rows) => {
                let max_cols = rows
                    .iter()
                    .filter_map(|r| match r {
                        JVal::Arr(a) => Some(a.len()),
                        _ => None,
                    })
                    .max()
                    .unwrap_or(0);
                let mut out = Vec::with_capacity(max_cols);
                for c in 0..max_cols {
                    let mut col = Vec::with_capacity(rows.len());
                    for r in rows {
                        if let JVal::Arr(a) = r {
                            col.push(a.get(c).cloned().unwrap_or(JVal::Null));
                        }
                    }
                    out.push(JVal::Arr(col));
                }
                Ok(vec![JVal::Arr(out)])
            }
            _ => Err("transpose requires array of arrays".to_string()),
        },
        ("numbers", 0) => Ok(if matches!(input, JVal::Int(_) | JVal::Float(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("strings", 0) => Ok(if matches!(input, JVal::Str(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("booleans", 0) => Ok(if matches!(input, JVal::Bool(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("nulls", 0) => Ok(if matches!(input, JVal::Null) {
            vec![JVal::Null]
        } else {
            Vec::new()
        }),
        ("arrays", 0) => Ok(if matches!(input, JVal::Arr(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("objects", 0) => Ok(if matches!(input, JVal::Obj(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("iterables", 0) => Ok(if matches!(input, JVal::Arr(_) | JVal::Obj(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("scalars", 0) => Ok(if !matches!(input, JVal::Arr(_) | JVal::Obj(_)) {
            vec![input.clone()]
        } else {
            Vec::new()
        }),
        ("floor", 0) => Ok(vec![
            JVal::Int(input.as_f64().unwrap_or(0.0).floor() as i64),
        ]),
        ("ceil", 0) => Ok(vec![JVal::Int(input.as_f64().unwrap_or(0.0).ceil() as i64)]),
        ("round", 0) => Ok(vec![
            JVal::Int(input.as_f64().unwrap_or(0.0).round() as i64),
        ]),
        ("sqrt", 0) => Ok(vec![JVal::Float(input.as_f64().unwrap_or(0.0).sqrt())]),
        ("abs" | "fabs", 0) => match input {
            JVal::Int(n) => {
                if let Some(a) = n.checked_abs() {
                    Ok(vec![JVal::Int(a)])
                } else {
                    Ok(vec![JVal::Float((*n as f64).abs())])
                }
            }
            JVal::Float(f) => Ok(vec![JVal::Float(f.abs())]),
            _ => Err("abs requires number".to_string()),
        },
        ("env", 0) => {
            let pairs: Vec<(String, JVal)> =
                std::env::vars().map(|(k, v)| (k, JVal::Str(v))).collect();
            Ok(vec![JVal::Obj(pairs)])
        }
        ("recurse", 0) => {
            let mut out = Vec::new();
            collect_recurse(input, &mut out);
            Ok(out)
        }
        ("paths", 0) => {
            let mut out = Vec::new();
            let mut cur = Vec::new();
            collect_paths(input, &mut cur, false, &mut out);
            Ok(out)
        }
        ("leaf_paths", 0) => {
            let mut out = Vec::new();
            let mut cur = Vec::new();
            collect_paths(input, &mut cur, true, &mut out);
            Ok(out)
        }
        ("getpath", 1) => {
            let JVal::Arr(path) = eval_single_or_null(&args[0], input, env)? else {
                return Err("getpath requires array path".to_string());
            };
            let mut cur = input;
            for seg in &path {
                cur = match (cur, seg) {
                    (JVal::Obj(_), JVal::Str(k)) => cur.obj_get(k),
                    (JVal::Arr(a), JVal::Int(i)) => {
                        resolve_index(*i, a.len()).map_or(&JVal::Null, |idx| &a[idx])
                    }
                    _ => &JVal::Null,
                };
            }
            Ok(vec![cur.clone()])
        }
        _ => Err(format!("unknown jq builtin `{name}/{}`", args.len())),
    }
}

/// Lightweight zero-dep matcher for `test("pat")` supporting `^`, `$`, `|`, and substring matching.
fn mini_regex_match(hay: &str, pat: &str, ignore_case: bool) -> bool {
    let h = if ignore_case {
        hay.to_ascii_lowercase()
    } else {
        hay.to_string()
    };
    let p = if ignore_case {
        pat.to_ascii_lowercase()
    } else {
        pat.to_string()
    };
    for alt in p.split('|') {
        let anchored_start = alt.starts_with('^');
        let anchored_end = alt.ends_with('$');
        let core = alt
            .strip_prefix('^')
            .unwrap_or(alt)
            .strip_suffix('$')
            .unwrap_or_else(|| alt.strip_prefix('^').unwrap_or(alt));
        let matched = match (anchored_start, anchored_end) {
            (true, true) => h == core,
            (true, false) => h.starts_with(core),
            (false, true) => h.ends_with(core),
            (false, false) => h.contains(core),
        };
        if matched {
            return true;
        }
    }
    false
}

fn eval(expr: &Expr, input: &JVal, env: &Env) -> Result<Vec<JVal>, String> {
    match expr {
        Expr::Identity => Ok(vec![input.clone()]),
        Expr::RecurseAll => {
            let mut out = Vec::new();
            collect_recurse(input, &mut out);
            Ok(out)
        }
        Expr::Lit(v) => Ok(vec![v.clone()]),
        Expr::Interp(parts) => {
            let mut acc = vec![String::new()];
            for part in parts {
                match part {
                    InterpPart::Lit(s) => {
                        for a in &mut acc {
                            a.push_str(s);
                        }
                    }
                    InterpPart::Expr(e) => {
                        let vals = eval(e, input, env)?;
                        let mut next = Vec::with_capacity(acc.len() * vals.len().max(1));
                        for prefix in &acc {
                            for v in &vals {
                                let mut s = prefix.clone();
                                match v {
                                    JVal::Str(sv) => s.push_str(sv),
                                    other => s.push_str(&to_compact_json_string(other)),
                                }
                                next.push(s);
                            }
                        }
                        acc = next;
                    }
                }
            }
            Ok(acc.into_iter().map(JVal::Str).collect())
        }
        Expr::Var(name) => {
            if name == "ENV" {
                return eval_builtin("env", &[], input, env);
            }
            env.vars
                .get(name)
                .cloned()
                .map(|v| vec![v])
                .ok_or_else(|| format!("undefined variable ${name}"))
        }
        Expr::Format(fmt) => Ok(vec![format_at(fmt, input)?]),
        Expr::Pipe(lhs, rhs) => {
            // Fast path 1: `select(cond) | rhs` evaluates `rhs` directly on `input` without cloning `input`.
            if let Expr::Call(name, args) = lhs.as_ref()
                && name == "select"
                && args.len() == 1
            {
                let mut out = Vec::new();
                for cond in eval(&args[0], input, env)? {
                    if cond.is_truthy() {
                        out.extend(eval(rhs, input, env)?);
                    }
                }
                return Ok(out);
            }
            // Fast path 2: `.[] | rhs` iterates directly over `input` by reference without cloning elements.
            if let Expr::Iter(base, opt) = lhs.as_ref()
                && matches!(base.as_ref(), Expr::Identity)
            {
                let mut out = Vec::new();
                match input {
                    JVal::Arr(a) => {
                        out.reserve(a.len());
                        for item in a {
                            out.extend(eval(rhs, item, env)?);
                        }
                    }
                    JVal::Obj(pairs) => {
                        out.reserve(pairs.len());
                        for (_, v) in pairs {
                            out.extend(eval(rhs, v, env)?);
                        }
                    }
                    other => {
                        if !opt {
                            return Err(format!(
                                "Cannot iterate over {} ({})",
                                other.type_name(),
                                to_compact_json_string(other)
                            ));
                        }
                    }
                }
                return Ok(out);
            }
            // Fast path 3: `.field[] | rhs` iterates directly over `input.field` by reference.
            if let Expr::Iter(base, opt) = lhs.as_ref()
                && let Expr::Field(fbase, key, fopt) = base.as_ref()
                && matches!(fbase.as_ref(), Expr::Identity)
            {
                let mut out = Vec::new();
                match input {
                    JVal::Obj(_) => match input.obj_get(key) {
                        JVal::Arr(a) => {
                            out.reserve(a.len());
                            for item in a {
                                out.extend(eval(rhs, item, env)?);
                            }
                        }
                        JVal::Obj(pairs) => {
                            out.reserve(pairs.len());
                            for (_, v) in pairs {
                                out.extend(eval(rhs, v, env)?);
                            }
                        }
                        other => {
                            if !opt {
                                return Err(format!(
                                    "Cannot iterate over {} ({})",
                                    other.type_name(),
                                    to_compact_json_string(other)
                                ));
                            }
                        }
                    },
                    JVal::Null => {
                        if !opt {
                            return Err("Cannot iterate over null (null)".to_string());
                        }
                    }
                    other => {
                        if !fopt && !opt {
                            return Err(format!(
                                "Cannot index {} with string \"{key}\"",
                                other.type_name()
                            ));
                        }
                    }
                }
                return Ok(out);
            }
            let mid = eval(lhs, input, env)?;
            let mut out = Vec::with_capacity(mid.len());
            for item in mid {
                out.extend(eval(rhs, &item, env)?);
            }
            Ok(out)
        }
        Expr::Comma(a, b) => {
            let mut out = eval(a, input, env)?;
            out.extend(eval(b, input, env)?);
            Ok(out)
        }
        Expr::Bind(val_expr, var_name, body) => {
            let vals = eval(val_expr, input, env)?;
            let mut out = Vec::new();
            for v in vals {
                let mut child = env.clone();
                child.vars.insert(var_name.clone(), v);
                out.extend(eval(body, input, &child)?);
            }
            Ok(out)
        }
        Expr::Field(base, key, opt) => {
            let bases = eval(base, input, env)?;
            let mut out = Vec::with_capacity(bases.len());
            for b in bases {
                match b {
                    JVal::Obj(_) => out.push(b.obj_get(key).clone()),
                    JVal::Null => out.push(JVal::Null),
                    other => {
                        if !opt {
                            return Err(format!(
                                "Cannot index {} with string \"{key}\"",
                                other.type_name()
                            ));
                        }
                    }
                }
            }
            Ok(out)
        }
        Expr::Index(base, idx_expr, opt) => {
            let bases = eval(base, input, env)?;
            let idxs = eval(idx_expr, input, env)?;
            let mut out = Vec::new();
            for b in &bases {
                for idx in &idxs {
                    match (b, idx) {
                        (JVal::Obj(_), JVal::Str(k)) => out.push(b.obj_get(k).clone()),
                        (JVal::Arr(a), JVal::Int(i)) => {
                            out.push(
                                resolve_index(*i, a.len()).map_or(JVal::Null, |p| a[p].clone()),
                            );
                        }
                        (JVal::Arr(a), JVal::Float(f)) => {
                            out.push(
                                resolve_index(*f as i64, a.len())
                                    .map_or(JVal::Null, |p| a[p].clone()),
                            );
                        }
                        (JVal::Null, _) => out.push(JVal::Null),
                        (other, k) => {
                            if !opt {
                                return Err(format!(
                                    "Cannot index {} with {}",
                                    other.type_name(),
                                    k.type_name()
                                ));
                            }
                        }
                    }
                }
            }
            Ok(out)
        }
        Expr::Slice(base, lo_expr, hi_expr, opt) => {
            let bases = eval(base, input, env)?;
            let lo_v = match lo_expr {
                Some(e) => eval_single_or_null(e, input, env)?
                    .as_f64()
                    .map(|f| f as i64),
                None => None,
            };
            let hi_v = match hi_expr {
                Some(e) => eval_single_or_null(e, input, env)?
                    .as_f64()
                    .map(|f| f as i64),
                None => None,
            };
            let mut out = Vec::with_capacity(bases.len());
            for b in bases {
                match b {
                    JVal::Arr(a) => {
                        let s = lo_v.map_or(0, |v| clamp_slice(v, a.len()));
                        let e = hi_v.map_or(a.len(), |v| clamp_slice(v, a.len()));
                        if s >= e {
                            out.push(JVal::Arr(Vec::new()));
                        } else {
                            out.push(JVal::Arr(a[s..e].to_vec()));
                        }
                    }
                    JVal::Str(st) => {
                        let chars: Vec<char> = st.chars().collect();
                        let s = lo_v.map_or(0, |v| clamp_slice(v, chars.len()));
                        let e = hi_v.map_or(chars.len(), |v| clamp_slice(v, chars.len()));
                        if s >= e {
                            out.push(JVal::Str(String::new()));
                        } else {
                            out.push(JVal::Str(chars[s..e].iter().collect()));
                        }
                    }
                    JVal::Null => out.push(JVal::Null),
                    other => {
                        if !opt {
                            return Err(format!("Cannot slice {}", other.type_name()));
                        }
                    }
                }
            }
            Ok(out)
        }
        Expr::Iter(base, opt) => {
            let bases = eval(base, input, env)?;
            let mut out = Vec::new();
            for b in bases {
                match b {
                    JVal::Arr(a) => out.extend(a),
                    JVal::Obj(pairs) => {
                        for (_, v) in pairs {
                            out.push(v);
                        }
                    }
                    other => {
                        if !opt {
                            return Err(format!(
                                "Cannot iterate over {} ({})",
                                other.type_name(),
                                to_compact_json_string(&other)
                            ));
                        }
                    }
                }
            }
            Ok(out)
        }
        Expr::Array(inner) => match inner {
            None => Ok(vec![JVal::Arr(Vec::new())]),
            Some(e) => Ok(vec![JVal::Arr(eval(e, input, env)?)]),
        },
        Expr::Object(entries) => {
            let mut acc: Vec<Vec<(String, JVal)>> = vec![Vec::new()];
            for (k_spec, v_expr) in entries {
                let keys: Vec<String> = match k_spec {
                    ObjKey::Lit(s) => vec![s.clone()],
                    ObjKey::Expr(ke) => eval(ke, input, env)?
                        .into_iter()
                        .map(|kv| match kv {
                            JVal::Str(s) => s,
                            other => to_compact_json_string(&other),
                        })
                        .collect(),
                };
                let vals = eval(v_expr, input, env)?;
                let mut next =
                    Vec::with_capacity(acc.len() * keys.len().max(1) * vals.len().max(1));
                for base_obj in &acc {
                    for k in &keys {
                        for v in &vals {
                            let mut obj = base_obj.clone();
                            JVal::obj_set(&mut obj, k.clone(), v.clone());
                            next.push(obj);
                        }
                    }
                }
                acc = next;
            }
            Ok(acc.into_iter().map(JVal::Obj).collect())
        }
        Expr::UnaryNeg(inner) => {
            let mut out = Vec::new();
            for v in eval(inner, input, env)? {
                match v {
                    JVal::Int(n) => {
                        if let Some(neg) = n.checked_neg() {
                            out.push(JVal::Int(neg));
                        } else {
                            out.push(JVal::Float(-(n as f64)));
                        }
                    }
                    JVal::Float(f) => out.push(JVal::Float(-f)),
                    other => return Err(format!("{} cannot be negated", other.type_name())),
                }
            }
            Ok(out)
        }
        Expr::BinOp(op, lhs, rhs) => match op {
            BinOp::Alt => {
                let lvals: Vec<JVal> = eval(lhs, input, env)?
                    .into_iter()
                    .filter(JVal::is_truthy)
                    .collect();
                if lvals.is_empty() {
                    eval(rhs, input, env)
                } else {
                    Ok(lvals)
                }
            }
            BinOp::And => {
                let mut out = Vec::new();
                for l in eval(lhs, input, env)? {
                    if !l.is_truthy() {
                        out.push(JVal::Bool(false));
                    } else {
                        for r in eval(rhs, input, env)? {
                            out.push(JVal::Bool(r.is_truthy()));
                        }
                    }
                }
                Ok(out)
            }
            BinOp::Or => {
                let mut out = Vec::new();
                for l in eval(lhs, input, env)? {
                    if l.is_truthy() {
                        out.push(JVal::Bool(true));
                    } else {
                        for r in eval(rhs, input, env)? {
                            out.push(JVal::Bool(r.is_truthy()));
                        }
                    }
                }
                Ok(out)
            }
            other => {
                let lvals = eval(lhs, input, env)?;
                let rvals = eval(rhs, input, env)?;
                let mut out = Vec::with_capacity(lvals.len() * rvals.len().max(1));
                for l in &lvals {
                    for r in &rvals {
                        out.push(eval_binop(*other, l.clone(), r.clone())?);
                    }
                }
                Ok(out)
            }
        },
        Expr::UpdateOp(kind, lhs, rhs) => {
            Ok(vec![apply_update(*kind, lhs, rhs, input, input, env)?])
        }
        Expr::If(cond, then_br, else_br) => {
            let mut out = Vec::new();
            for c in eval(cond, input, env)? {
                if c.is_truthy() {
                    out.extend(eval(then_br, input, env)?);
                } else {
                    out.extend(eval(else_br, input, env)?);
                }
            }
            Ok(out)
        }
        Expr::Try(body, handler) => match eval(body, input, env) {
            Ok(v) => Ok(v),
            Err(err_msg) => match handler {
                Some(h) => eval(h, &JVal::Str(err_msg), env),
                None => Ok(Vec::new()),
            },
        },
        Expr::Call(name, args) => eval_builtin(name, args, input, env),
        Expr::Reduce(iter, var_name, init, update) => {
            let mut acc = eval_single_or_null(init, input, env)?;
            for item in eval(iter, input, env)? {
                let mut child = env.clone();
                child.vars.insert(var_name.clone(), item);
                acc = eval_single_or_null(update, &acc, &child)?;
            }
            Ok(vec![acc])
        }
        Expr::Foreach(iter, var_name, init, update, extract) => {
            let mut state = eval_single_or_null(init, input, env)?;
            let mut out = Vec::new();
            for item in eval(iter, input, env)? {
                let mut child = env.clone();
                child.vars.insert(var_name.clone(), item);
                state = eval_single_or_null(update, &state, &child)?;
                if let Some(ex) = extract {
                    out.extend(eval(ex, &state, &child)?);
                } else {
                    out.push(state.clone());
                }
            }
            Ok(out)
        }
    }
}

// ============================================================================
// 5. CLI Entrypoint (`run_jq`)
// ============================================================================

pub fn run_jq(args: &[String]) -> i64 {
    let mut raw_output = false;
    let mut join_output = false;
    let mut compact = false;
    let mut force_color: Option<bool> = None;
    let mut null_input = false;
    let mut slurp = false;
    let mut raw_input = false;
    let mut exit_status = false;
    let mut sort_keys = false;
    let mut ascii_only = false;
    let mut tab_indent = false;
    let mut filter_src: Option<String> = None;
    let mut env = Env::default();
    let mut files: Vec<String> = Vec::new();
    let mut positional_only = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if !positional_only && a == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && a.starts_with("--") {
            match a.as_str() {
                "--raw-output" => raw_output = true,
                "--join-output" => {
                    raw_output = true;
                    join_output = true;
                }
                "--compact-output" => compact = true,
                "--color-output" => force_color = Some(true),
                "--monochrome-output" => force_color = Some(false),
                "--null-input" => null_input = true,
                "--slurp" => slurp = true,
                "--raw-input" => raw_input = true,
                "--exit-status" => exit_status = true,
                "--sort-keys" => sort_keys = true,
                "--ascii-output" => ascii_only = true,
                "--tab" => tab_indent = true,
                "--from-file" if i + 1 < args.len() => {
                    i += 1;
                    match fs::read_to_string(&args[i]) {
                        Ok(s) => filter_src = Some(s),
                        Err(e) => {
                            let _ =
                                writeln!(io::stderr(), "jq: cannot read filter '{}': {e}", args[i]);
                            return 2;
                        }
                    }
                }
                "--arg" if i + 2 < args.len() => {
                    let k = args[i + 1].clone();
                    let v = args[i + 2].clone();
                    env.vars.insert(k, JVal::Str(v));
                    i += 2;
                }
                "--argjson" if i + 2 < args.len() => {
                    let k = args[i + 1].clone();
                    match parse_json_str(&args[i + 2]) {
                        Ok(v) => {
                            env.vars.insert(k, v);
                        }
                        Err(e) => {
                            let _ = writeln!(io::stderr(), "jq: invalid --argjson value: {e}");
                            return 2;
                        }
                    }
                    i += 2;
                }
                "--rawfile" if i + 2 < args.len() => {
                    let k = args[i + 1].clone();
                    match fs::read_to_string(&args[i + 2]) {
                        Ok(s) => {
                            env.vars.insert(k, JVal::Str(s));
                        }
                        Err(e) => {
                            let _ = writeln!(io::stderr(), "jq: --rawfile {}: {e}", args[i + 2]);
                            return 2;
                        }
                    }
                    i += 2;
                }
                "--slurpfile" if i + 2 < args.len() => {
                    let k = args[i + 1].clone();
                    match fs::read(&args[i + 2]) {
                        Ok(bytes) => {
                            let mut p = JsonParser::new(&bytes);
                            let mut arr = Vec::new();
                            while let Ok(Some(v)) = p.parse_next() {
                                arr.push(v);
                            }
                            env.vars.insert(k, JVal::Arr(arr));
                        }
                        Err(e) => {
                            let _ = writeln!(io::stderr(), "jq: --slurpfile {}: {e}", args[i + 2]);
                            return 2;
                        }
                    }
                    i += 2;
                }
                "--version" => {
                    let _ = writeln!(io::stdout(), "jq-1.7-tekbox");
                    return 0;
                }
                other => {
                    let _ = writeln!(io::stderr(), "jq: Unknown option {other}");
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if !positional_only && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut ci = 0usize;
            while ci < chars.len() {
                match chars[ci] {
                    'r' => raw_output = true,
                    'j' => {
                        raw_output = true;
                        join_output = true;
                    }
                    'c' => compact = true,
                    'C' => force_color = Some(true),
                    'M' => force_color = Some(false),
                    'n' => null_input = true,
                    's' => slurp = true,
                    'R' => raw_input = true,
                    'e' => exit_status = true,
                    'S' => sort_keys = true,
                    'a' => ascii_only = true,
                    'f' => {
                        let path = if ci + 1 < chars.len() {
                            chars[ci + 1..].iter().collect::<String>()
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            let _ = writeln!(io::stderr(), "jq: -f requires a filename");
                            return 2;
                        };
                        match fs::read_to_string(&path) {
                            Ok(s) => filter_src = Some(s),
                            Err(e) => {
                                let _ = writeln!(io::stderr(), "jq: cannot read '{path}': {e}");
                                return 2;
                            }
                        }
                        break;
                    }
                    other => {
                        let _ = writeln!(io::stderr(), "jq: Unknown option -{other}");
                        return 2;
                    }
                }
                ci += 1;
            }
            i += 1;
            continue;
        }
        if filter_src.is_none() {
            filter_src = Some(a.clone());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    let filter_text = filter_src.unwrap_or_else(|| ".".to_string());
    let toks = match lex_filter(&filter_text) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(io::stderr(), "jq: compile error: {e}");
            return 3;
        }
    };
    let ast = match Parser::new(toks).parse_program() {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(io::stderr(), "jq: compile error: {e}");
            return 3;
        }
    };

    let fmt_opts = FmtOpts {
        compact,
        color: force_color.unwrap_or_else(|| io_isatty(1) != 0),
        sort_keys,
        ascii_only,
        tab_indent,
    };

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut emitted_any = false;
    let mut last_truthy = false;

    let mut emit_results = |vals: Vec<JVal>| -> io::Result<()> {
        for v in vals {
            emitted_any = true;
            last_truthy = v.is_truthy();
            line_buf.clear();
            if raw_output && let JVal::Str(ref s) = v {
                line_buf.extend_from_slice(s.as_bytes());
            } else {
                format_json(&v, &fmt_opts, 0, &mut line_buf);
            }
            if !join_output {
                line_buf.push(b'\n');
            }
            out.write_all(&line_buf)?;
        }
        Ok(())
    };

    if null_input {
        match eval(&ast, &JVal::Null, &env) {
            Ok(vals) => {
                let _ = emit_results(vals);
            }
            Err(e) => {
                let _ = writeln!(io::stderr(), "jq: error: {e}");
                return 5;
            }
        }
    } else {
        if files.is_empty() {
            files.push("-".to_string());
        }
        let mut slurped: Vec<JVal> = Vec::new();
        for path in &files {
            enum RawSrc {
                Vec(Vec<u8>),
                #[cfg(unix)]
                Mmap(crate::coreutils_core::MmapBuf),
            }
            let src = if path == "-" {
                let mut v = Vec::with_capacity(64 * 1024);
                if let Err(e) = io::stdin().lock().read_to_end(&mut v) {
                    let _ = writeln!(io::stderr(), "jq: read stdin: {e}");
                    return 2;
                }
                RawSrc::Vec(v)
            } else {
                match File::open(path) {
                    Ok(_f) => {
                        #[cfg(unix)]
                        if let Some(mm) = crate::coreutils_core::MmapBuf::map_file(&_f) {
                            RawSrc::Mmap(mm)
                        } else {
                            match fs::read(path) {
                                Ok(v) => RawSrc::Vec(v),
                                Err(e) => {
                                    let _ = writeln!(io::stderr(), "jq: {path}: {e}");
                                    return 2;
                                }
                            }
                        }
                        #[cfg(not(unix))]
                        match fs::read(path) {
                            Ok(v) => RawSrc::Vec(v),
                            Err(e) => {
                                let _ = writeln!(io::stderr(), "jq: {path}: {e}");
                                return 2;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "jq: Could not open file {path}: {e}");
                        return 2;
                    }
                }
            };
            let bytes: &[u8] = match &src {
                RawSrc::Vec(v) => v.as_slice(),
                #[cfg(unix)]
                RawSrc::Mmap(m) => m.as_slice(),
            };

            if raw_input {
                let text = String::from_utf8_lossy(bytes);
                if slurp {
                    slurped.push(JVal::Str(text.into_owned()));
                } else {
                    for line in text.lines() {
                        let v = JVal::Str(line.to_string());
                        match eval(&ast, &v, &env) {
                            Ok(vals) => {
                                let _ = emit_results(vals);
                            }
                            Err(e) => {
                                let _ = writeln!(io::stderr(), "jq: error: {e}");
                                return 5;
                            }
                        }
                    }
                }
            } else {
                let mut parser = JsonParser::new(bytes);
                loop {
                    match parser.parse_next() {
                        Ok(Some(doc)) => {
                            if slurp {
                                slurped.push(doc);
                            } else {
                                match eval(&ast, &doc, &env) {
                                    Ok(vals) => {
                                        let _ = emit_results(vals);
                                    }
                                    Err(e) => {
                                        let _ = writeln!(io::stderr(), "jq: error: {e}");
                                        return 5;
                                    }
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = writeln!(io::stderr(), "jq: parse error: {e}");
                            return 4;
                        }
                    }
                }
            }
        }
        if slurp {
            let input_val = if raw_input && slurped.len() == 1 {
                slurped.remove(0)
            } else {
                JVal::Arr(slurped)
            };
            match eval(&ast, &input_val, &env) {
                Ok(vals) => {
                    let _ = emit_results(vals);
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "jq: error: {e}");
                    return 5;
                }
            }
        }
    }

    let _ = out.flush();
    if exit_status {
        if !emitted_any {
            return 4;
        }
        if !last_truthy {
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_jq(filter: &str, json: &str) -> Vec<String> {
        let doc = parse_json_str(json).expect("json");
        let toks = lex_filter(filter).expect("lex");
        let ast = Parser::new(toks).parse_program().expect("parse");
        let out = eval(&ast, &doc, &Env::default()).expect("eval");
        out.iter().map(to_compact_json_string).collect()
    }

    #[test]
    fn jq_core_navigation_pipes_builtins_and_updates() {
        let sample = r#"{"users":[{"name":"alice","score":10},{"name":"bob","score":25},{"name":"carol","score":15}]}"#;
        assert_eq!(
            eval_jq(".users[] | select(.score >= 15) | .name", sample),
            vec!["\"bob\"", "\"carol\""]
        );
        assert_eq!(eval_jq("[.users[].score] | add", sample), vec!["50"]);
        assert_eq!(
            eval_jq(".users | sort_by(.score) | last | .name", sample),
            vec!["\"bob\""]
        );
        assert_eq!(
            eval_jq(r#".users[0] | "user=\(.name):\(.score + 1)""#, sample),
            vec!["\"user=alice:11\""]
        );
        assert_eq!(
            eval_jq(".missing // \"fallback\"", sample),
            vec!["\"fallback\""]
        );
        assert_eq!(eval_jq(".a = 1 | .a += 4 | .a", "{}"), vec!["5"]);
        assert_eq!(
            eval_jq(
                "to_entries | map({(.key): (.value * 2)}) | add",
                r#"{"x":3,"y":4}"#
            ),
            vec![r#"{"x":6,"y":8}"#]
        );
        assert_eq!(
            eval_jq("reduce .[] as $x (0; . + $x)", "[1,2,3,4,5]"),
            vec!["15"]
        );
        assert_eq!(
            eval_jq("map(if . > 2 then . * 10 else . end)", "[1,2,3,4]"),
            vec!["[1,2,30,40]"]
        );
        assert_eq!(eval_jq("@base64", "\"hello\""), vec!["\"aGVsbG8=\""]);
        assert_eq!(
            eval_jq("@csv", r#"["a","b\"c",42]"#),
            vec![r#""\"a\",\"b\"\"c\",42""#]
        );
    }
}
