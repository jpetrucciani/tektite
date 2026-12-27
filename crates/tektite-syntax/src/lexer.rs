#![forbid(unsafe_code)]

use crate::token::{Token, TokenKind};
use tektite_diag::{Category, DiagBag, Diagnostic};
use tektite_span::{FileId, Span};

pub struct LexOutput {
    pub tokens: Vec<Token>,
    pub shebang: Option<String>,
    pub headers: Vec<String>,
}

pub fn lex(file: FileId, src: &str, diags: &mut DiagBag) -> LexOutput {
    let mut lexer = Lexer {
        file,
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    lexer.run(diags)
}

struct Lexer<'a> {
    file: FileId,
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn span(&self, start: usize) -> Span {
        Span::new(self.file, start as u32, self.pos as u32)
    }

    fn run(&mut self, diags: &mut DiagBag) -> LexOutput {
        let mut shebang = None;
        let mut headers = Vec::new();
        let mut tokens = Vec::with_capacity(self.bytes.len() / 5 + 8);

        // Optional shebang at byte 0
        if self.src.starts_with("#!") {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
            shebang = Some(self.src[start..self.pos].trim_end_matches('\r').to_string());
        }

        loop {
            self.skip_ws_and_comments(&mut headers, diags);
            let start = self.pos;
            let Some(b) = self.bump() else {
                tokens.push(Token::new(TokenKind::Eof, self.span(start)));
                break;
            };

            let kind = match b {
                b'(' => TokenKind::LParen,
                b')' => TokenKind::RParen,
                b'{' => TokenKind::LBrace,
                b'}' => TokenKind::RBrace,
                b'[' => TokenKind::LBracket,
                b']' => TokenKind::RBracket,
                b',' => TokenKind::Comma,
                b';' => TokenKind::Semi,
                b'?' => {
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                        TokenKind::QuestionQuestion
                    } else {
                        TokenKind::Question
                    }
                }
                b'%' => TokenKind::Percent,
                b'^' => TokenKind::Caret,
                b':' => {
                    if self.peek() == Some(b':') {
                        self.pos += 1;
                        TokenKind::ColonColon
                    } else {
                        TokenKind::Colon
                    }
                }
                b'.' => {
                    if self.peek() == Some(b'.') {
                        self.pos += 1;
                        if self.peek() == Some(b'=') {
                            self.pos += 1;
                            TokenKind::DotDotEq
                        } else {
                            TokenKind::DotDot
                        }
                    } else {
                        TokenKind::Dot
                    }
                }
                b'-' => match self.peek() {
                    Some(b'>') => {
                        self.pos += 1;
                        TokenKind::Arrow
                    }
                    Some(b'=') => {
                        self.pos += 1;
                        TokenKind::MinusEq
                    }
                    _ => TokenKind::Minus,
                },
                b'+' => {
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        TokenKind::PlusEq
                    } else {
                        TokenKind::Plus
                    }
                }
                b'*' => {
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        TokenKind::StarEq
                    } else {
                        TokenKind::Star
                    }
                }
                b'/' => {
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        TokenKind::SlashEq
                    } else {
                        TokenKind::Slash
                    }
                }
                b'=' => match self.peek() {
                    Some(b'=') => {
                        self.pos += 1;
                        TokenKind::EqEq
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        TokenKind::FatArrow
                    }
                    _ => TokenKind::Eq,
                },
                b'!' => {
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        TokenKind::BangEq
                    } else {
                        TokenKind::Bang
                    }
                }
                b'<' => match self.peek() {
                    Some(b'=') => {
                        self.pos += 1;
                        TokenKind::LtEq
                    }
                    Some(b'<') => {
                        self.pos += 1;
                        TokenKind::Shl
                    }
                    _ => TokenKind::Lt,
                },
                b'>' => match self.peek() {
                    Some(b'=') => {
                        self.pos += 1;
                        TokenKind::GtEq
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        TokenKind::Shr
                    }
                    _ => TokenKind::Gt,
                },
                b'&' => {
                    if self.peek() == Some(b'&') {
                        self.pos += 1;
                        TokenKind::AmpAmp
                    } else {
                        TokenKind::Amp
                    }
                }
                b'#' => TokenKind::Hash,
                b'|' => {
                    if self.peek() == Some(b'|') {
                        self.pos += 1;
                        TokenKind::PipePipe
                    } else {
                        TokenKind::Pipe
                    }
                }
                b'"' => self.lex_string(start, diags),
                b'f' if self.peek() == Some(b'"') => {
                    self.pos += 1;
                    self.lex_fstring(start, diags)
                }
                b'0'..=b'9' => self.lex_number(start, b, diags),
                c if is_ident_start(c) => self.lex_ident(start),
                other => {
                    // Advance across full UTF-8 scalar so spans always sit on char boundaries.
                    let ch = if other >= 0x80 {
                        self.pos -= 1;
                        let c = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                        self.pos += c.len_utf8();
                        c
                    } else {
                        other as char
                    };
                    diags.push(Diagnostic::error(
                        "E0001",
                        Category::Syntax,
                        format!("unexpected character `{ch}`"),
                        self.span(start),
                    ));
                    continue;
                }
            };
            tokens.push(Token::new(kind, self.span(start)));
        }

        LexOutput {
            tokens,
            shebang,
            headers,
        }
    }

    fn skip_ws_and_comments(&mut self, headers: &mut Vec<String>, diags: &mut DiagBag) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'/') {
                let start = self.pos;
                self.pos += 2;
                let is_header = self.peek() == Some(b'!');
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                if is_header {
                    headers.push(self.src[start..self.pos].trim_end_matches('\r').to_string());
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                let start = self.pos;
                self.pos += 2;
                let mut depth = 1usize;
                while depth > 0 && self.pos < self.bytes.len() {
                    if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                        depth += 1;
                        self.pos += 2;
                    } else if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') {
                        depth -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                if depth > 0 {
                    diags.push(Diagnostic::error(
                        "E0002",
                        Category::Syntax,
                        "unterminated block comment",
                        self.span(start),
                    ));
                }
                continue;
            }
            break;
        }
    }

    fn lex_string(&mut self, start: usize, diags: &mut DiagBag) -> TokenKind {
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    if out.is_empty() {
                        let s = self.src[chunk_start..self.pos].to_string();
                        self.pos += 1;
                        return TokenKind::Str(s);
                    }
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    return TokenKind::Str(out);
                }
                b'\\' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    match self.bump() {
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'"') => out.push('"'),
                        Some(b'0') => out.push('\0'),
                        Some(b'e') => out.push('\x1b'),
                        Some(b'x') => {
                            if let (Some(h1), Some(h2)) = (self.peek(), self.peek_at(1))
                                && let (Some(d1), Some(d2)) =
                                    ((h1 as char).to_digit(16), (h2 as char).to_digit(16))
                            {
                                self.pos += 2;
                                out.push(char::from(((d1 << 4) | d2) as u8));
                            } else {
                                out.push_str("\\x");
                            }
                        }
                        Some(other) => {
                            out.push('\\');
                            if other >= 0x80 {
                                self.pos -= 1;
                                let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                                out.push(ch);
                                self.pos += ch.len_utf8();
                            } else {
                                out.push(other as char);
                            }
                        }
                        None => {
                            chunk_start = self.pos;
                            break;
                        }
                    }
                    chunk_start = self.pos;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        out.push_str(&self.src[chunk_start..self.pos]);
        diags.push(Diagnostic::error(
            "E0003",
            Category::Syntax,
            "unterminated string literal",
            self.span(start),
        ));
        TokenKind::Str(out)
    }

    /// Brace-depth-aware f-string lexer supporting nested `"..."` strings, nested `f"..."`
    /// strings, and legacy `\"...\"` escaped quotes inside `{ ... }` interpolation expressions.
    fn lex_fstring(&mut self, start: usize, diags: &mut DiagBag) -> TokenKind {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Frame {
            Plain,
            EscapedPlain,
            NestedFStr(usize),
            EscapedNestedFStr(usize),
        }

        let mut out = String::new();
        let mut brace_depth: usize = 0;
        let mut stack: Vec<Frame> = Vec::new();

        while let Some(&b) = self.bytes.get(self.pos) {
            if brace_depth == 0 {
                match b {
                    b'"' => {
                        self.pos += 1;
                        return TokenKind::FStr(out);
                    }
                    b'\\' => {
                        self.pos += 1;
                        match self.bump() {
                            Some(b'n') => out.push('\n'),
                            Some(b'r') => out.push('\r'),
                            Some(b't') => out.push('\t'),
                            Some(b'\\') => out.push('\\'),
                            Some(b'"') => out.push('"'),
                            Some(b'0') => out.push('\0'),
                            Some(b'e') => out.push('\x1b'),
                            Some(b'x') => {
                                if let (Some(h1), Some(h2)) = (self.peek(), self.peek_at(1))
                                    && let (Some(d1), Some(d2)) =
                                        ((h1 as char).to_digit(16), (h2 as char).to_digit(16))
                                {
                                    self.pos += 2;
                                    out.push(char::from(((d1 << 4) | d2) as u8));
                                } else {
                                    out.push_str("\\x");
                                }
                            }
                            Some(other) => {
                                out.push('\\');
                                if other >= 0x80 {
                                    self.pos -= 1;
                                    let ch =
                                        self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                                    out.push(ch);
                                    self.pos += ch.len_utf8();
                                } else {
                                    out.push(other as char);
                                }
                            }
                            None => break,
                        }
                    }
                    b'{' => {
                        if self.peek_at(1) == Some(b'{') {
                            out.push_str("{{");
                            self.pos += 2;
                        } else {
                            brace_depth = 1;
                            out.push('{');
                            self.pos += 1;
                        }
                    }
                    b'}' => {
                        if self.peek_at(1) == Some(b'}') {
                            out.push_str("}}");
                            self.pos += 2;
                        } else {
                            out.push('}');
                            self.pos += 1;
                        }
                    }
                    _ => {
                        if b >= 0x80 {
                            let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push(b as char);
                            self.pos += 1;
                        }
                    }
                }
                continue;
            }

            // Inside `{ ... }` expression of the outer f-string.
            let top = stack.last().copied();
            match top {
                Some(Frame::Plain) => match b {
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                        if let Some(&nb) = self.bytes.get(self.pos) {
                            if nb >= 0x80 {
                                let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                                out.push(ch);
                                self.pos += ch.len_utf8();
                            } else {
                                out.push(nb as char);
                                self.pos += 1;
                            }
                        }
                    }
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                        stack.pop();
                    }
                    _ => {
                        if b >= 0x80 {
                            let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push(b as char);
                            self.pos += 1;
                        }
                    }
                },
                Some(Frame::EscapedPlain) => match b {
                    b'\\' => {
                        self.pos += 1;
                        match self.peek() {
                            Some(b'"') => {
                                out.push('"');
                                self.pos += 1;
                                stack.pop();
                            }
                            Some(b'\\') => {
                                out.push('\\');
                                self.pos += 1;
                            }
                            Some(nb) => {
                                out.push('\\');
                                if nb >= 0x80 {
                                    let ch =
                                        self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                                    out.push(ch);
                                    self.pos += ch.len_utf8();
                                } else {
                                    out.push(nb as char);
                                    self.pos += 1;
                                }
                            }
                            None => {
                                out.push('\\');
                            }
                        }
                    }
                    b'"' => {
                        // Unescaped quote terminates outer f-string on malformed input
                        self.pos += 1;
                        return TokenKind::FStr(out);
                    }
                    _ => {
                        if b >= 0x80 {
                            let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push(b as char);
                            self.pos += 1;
                        }
                    }
                },
                Some(Frame::NestedFStr(d)) if brace_depth == d => match b {
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                        if let Some(&nb) = self.bytes.get(self.pos) {
                            if nb >= 0x80 {
                                let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                                out.push(ch);
                                self.pos += ch.len_utf8();
                            } else {
                                out.push(nb as char);
                                self.pos += 1;
                            }
                        }
                    }
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                        stack.pop();
                    }
                    b'{' => {
                        if self.peek_at(1) == Some(b'{') {
                            out.push_str("{{");
                            self.pos += 2;
                        } else {
                            brace_depth += 1;
                            out.push('{');
                            self.pos += 1;
                        }
                    }
                    b'}' => {
                        if self.peek_at(1) == Some(b'}') {
                            out.push_str("}}");
                            self.pos += 2;
                        } else {
                            out.push('}');
                            self.pos += 1;
                        }
                    }
                    _ => {
                        if b >= 0x80 {
                            let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push(b as char);
                            self.pos += 1;
                        }
                    }
                },
                Some(Frame::EscapedNestedFStr(d)) if brace_depth == d => match b {
                    b'\\' => {
                        self.pos += 1;
                        match self.peek() {
                            Some(b'"') => {
                                out.push('"');
                                self.pos += 1;
                                stack.pop();
                            }
                            Some(b'\\') => {
                                out.push('\\');
                                self.pos += 1;
                            }
                            Some(nb) => {
                                out.push('\\');
                                if nb >= 0x80 {
                                    let ch =
                                        self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                                    out.push(ch);
                                    self.pos += ch.len_utf8();
                                } else {
                                    out.push(nb as char);
                                    self.pos += 1;
                                }
                            }
                            None => out.push('\\'),
                        }
                    }
                    b'"' => {
                        self.pos += 1;
                        return TokenKind::FStr(out);
                    }
                    b'{' => {
                        if self.peek_at(1) == Some(b'{') {
                            out.push_str("{{");
                            self.pos += 2;
                        } else {
                            brace_depth += 1;
                            out.push('{');
                            self.pos += 1;
                        }
                    }
                    b'}' => {
                        if self.peek_at(1) == Some(b'}') {
                            out.push_str("}}");
                            self.pos += 2;
                        } else {
                            out.push('}');
                            self.pos += 1;
                        }
                    }
                    _ => {
                        if b >= 0x80 {
                            let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push(b as char);
                            self.pos += 1;
                        }
                    }
                },
                // Expression code inside `{ ... }` (either outer or nested f-string).
                _ => match b {
                    b'f' if self.peek_at(1) == Some(b'"') => {
                        out.push_str("f\"");
                        self.pos += 2;
                        stack.push(Frame::NestedFStr(brace_depth));
                    }
                    b'f' if self.peek_at(1) == Some(b'\\') && self.peek_at(2) == Some(b'"') => {
                        out.push_str("f\"");
                        self.pos += 3;
                        stack.push(Frame::EscapedNestedFStr(brace_depth));
                    }
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                        stack.push(Frame::Plain);
                    }
                    b'\\' if self.peek_at(1) == Some(b'"') => {
                        out.push('"');
                        self.pos += 2;
                        stack.push(Frame::EscapedPlain);
                    }
                    b'{' => {
                        brace_depth += 1;
                        out.push('{');
                        self.pos += 1;
                    }
                    b'}' => {
                        brace_depth -= 1;
                        out.push('}');
                        self.pos += 1;
                    }
                    _ => {
                        if b >= 0x80 {
                            let ch = self.src[self.pos..].chars().next().unwrap_or('\u{FFFD}');
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push(b as char);
                            self.pos += 1;
                        }
                    }
                },
            }
        }

        diags.push(Diagnostic::error(
            "E0003",
            Category::Syntax,
            "unterminated string literal",
            self.span(start),
        ));
        TokenKind::FStr(out)
    }

    fn lex_number(&mut self, start: usize, first: u8, diags: &mut DiagBag) -> TokenKind {
        if first == b'0' && matches!(self.peek(), Some(b'x' | b'X')) {
            self.pos += 1;
            let digits_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_hexdigit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let slice = &self.src[digits_start..self.pos];
            let parsed = if slice.as_bytes().contains(&b'_') {
                let raw: String = slice.chars().filter(|&c| c != '_').collect();
                i128::from_str_radix(&raw, 16)
            } else {
                i128::from_str_radix(slice, 16)
            };
            return match parsed {
                Ok(v) => TokenKind::Int(v),
                Err(_) => {
                    diags.push(Diagnostic::error(
                        "E0004",
                        Category::Syntax,
                        "invalid hexadecimal integer literal",
                        self.span(start),
                    ));
                    TokenKind::Int(0)
                }
            };
        }
        if first == b'0' && matches!(self.peek(), Some(b'b' | b'B')) {
            self.pos += 1;
            let digits_start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'0' || b == b'1' || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let slice = &self.src[digits_start..self.pos];
            let parsed = if slice.as_bytes().contains(&b'_') {
                let raw: String = slice.chars().filter(|&c| c != '_').collect();
                i128::from_str_radix(&raw, 2)
            } else {
                i128::from_str_radix(slice, 2)
            };
            return match parsed {
                Ok(v) => TokenKind::Int(v),
                Err(_) => {
                    diags.push(Diagnostic::error(
                        "E0004",
                        Category::Syntax,
                        "invalid binary integer literal",
                        self.span(start),
                    ));
                    TokenKind::Int(0)
                }
            };
        }

        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }

        let mut is_float = false;
        // Only treat `.` as decimal point if followed by digit (NOT `..` range or `.method()`)
        if self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
            is_float = true;
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        let slice = &self.src[start..self.pos];
        let owned;
        let num_str: &str = if slice.as_bytes().contains(&b'_') {
            owned = slice.chars().filter(|&c| c != '_').collect::<String>();
            &owned
        } else {
            slice
        };

        if is_float {
            match num_str.parse::<f64>() {
                Ok(v) if v.is_finite() => TokenKind::Float(v),
                Ok(_) => {
                    diags.push(Diagnostic::error(
                        "E0005",
                        Category::Syntax,
                        "floating-point literal overflows `f64`",
                        self.span(start),
                    ));
                    TokenKind::Float(0.0)
                }
                Err(_) => {
                    diags.push(Diagnostic::error(
                        "E0005",
                        Category::Syntax,
                        "invalid floating-point literal",
                        self.span(start),
                    ));
                    TokenKind::Float(0.0)
                }
            }
        } else {
            match num_str.parse::<i128>() {
                Ok(v) => TokenKind::Int(v),
                Err(_) => {
                    diags.push(Diagnostic::error(
                        "E0004",
                        Category::Syntax,
                        "invalid integer literal",
                        self.span(start),
                    ));
                    TokenKind::Int(0)
                }
            }
        }
    }

    fn lex_ident(&mut self, start: usize) -> TokenKind {
        while let Some(b) = self.peek() {
            if is_ident_continue(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = &self.src[start..self.pos];
        match text {
            "pub" => TokenKind::Pub,
            "fn" => TokenKind::Fn,
            "const" => TokenKind::Const,
            "struct" => TokenKind::Struct,
            "linear" => TokenKind::Linear,
            "bitstruct" => TokenKind::BitStruct,
            "enum" => TokenKind::Enum,
            "type" => TokenKind::Type,
            "effect" => TokenKind::Effect,
            "trait" => TokenKind::Trait,
            "impl" => TokenKind::Impl,
            "extern" => TokenKind::Extern,
            "import" => TokenKind::Import,
            "as" => TokenKind::As,
            "test" => TokenKind::Test,
            "bench" => TokenKind::Bench,
            "needs" => TokenKind::Needs,
            "where" => TokenKind::Where,
            "let" => TokenKind::Let,
            "var" => TokenKind::Var,
            "return" => TokenKind::Return,
            "defer" => TokenKind::Defer,
            "with" => TokenKind::With,
            "trusted" => TokenKind::Trusted,
            "par" => TokenKind::Par,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "while" => TokenKind::While,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "match" => TokenKind::Match,
            "inout" => TokenKind::Inout,
            "sink" => TokenKind::Sink,
            "catch" => TokenKind::Catch,
            "continue" => TokenKind::Continue,
            "break" => TokenKind::Break,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "null" => TokenKind::Null,
            _ => TokenKind::Ident(text.to_string()),
        }
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
