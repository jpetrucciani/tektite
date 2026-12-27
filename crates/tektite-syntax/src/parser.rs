#![forbid(unsafe_code)]

use crate::ast::*;
use crate::lexer::lex;
use crate::token::{Token, TokenKind};
use tektite_diag::{Applicability, Category, DiagBag, Diagnostic};
use tektite_span::{FileId, Span};

const MAX_PARSE_DEPTH: usize = 128;

pub fn parse(file: FileId, src: &str, diags: &mut DiagBag) -> Program {
    let lexed = lex(file, src, diags);
    let mut parser = Parser {
        file,
        src,
        tokens: lexed.tokens,
        pos: 0,
        diags,
        allow_struct_lit: true,
        depth: 0,
        depth_exceeded: false,
    };
    let items = parser.parse_program_items();
    let end = parser.tokens.last().map_or(0, |t| t.span.end);
    Program {
        shebang: lexed.shebang,
        headers: lexed.headers,
        items,
        span: Span::new(file, 0, end),
    }
}

struct Parser<'a> {
    file: FileId,
    src: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    diags: &'a mut DiagBag,
    allow_struct_lit: bool,
    depth: usize,
    depth_exceeded: bool,
}

impl<'a> Parser<'a> {
    fn enter_depth(&mut self, span: Span) -> bool {
        if self.depth_exceeded || self.depth >= MAX_PARSE_DEPTH {
            if !self.depth_exceeded {
                self.depth_exceeded = true;
                self.diags.push(Diagnostic::error(
                    "E0109",
                    Category::Syntax,
                    format!("maximum syntax nesting depth ({MAX_PARSE_DEPTH}) exceeded"),
                    span,
                ));
                self.pos = self.tokens.len().saturating_sub(1);
            }
            return false;
        }
        self.depth += 1;
        true
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("eof token"))
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().expect("eof token"))
    }

    fn at(&self, kind: &TokenKind) -> bool {
        &self.peek().kind == kind
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek().kind, TokenKind::Eof)
    }

    fn bump(&mut self) -> Token {
        if self.pos < self.tokens.len() && !matches!(self.tokens[self.pos].kind, TokenKind::Eof) {
            let span = self.tokens[self.pos].span;
            let tok =
                std::mem::replace(&mut self.tokens[self.pos], Token::new(TokenKind::Eof, span));
            self.pos += 1;
            tok
        } else {
            self.peek().clone()
        }
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.at(kind) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &TokenKind, label: &str) -> Span {
        if self.at(expected) {
            self.bump().span
        } else {
            let span = self.peek().span;
            self.diags.push(Diagnostic::error(
                "E0101",
                Category::Syntax,
                format!("expected {label}, found {:?}", self.peek().kind),
                span,
            ));
            span
        }
    }

    fn expect_ident(&mut self, label: &str) -> (String, Span) {
        match &self.peek().kind {
            TokenKind::Ident(_) => {
                let tok = self.bump();
                if let TokenKind::Ident(s) = tok.kind {
                    (s, tok.span)
                } else {
                    unreachable!()
                }
            }
            _ => {
                let span = self.peek().span;
                self.diags.push(Diagnostic::error(
                    "E0102",
                    Category::Syntax,
                    format!("expected {label}, found {:?}", self.peek().kind),
                    span,
                ));
                ("_".to_string(), span)
            }
        }
    }

    fn expect_str(&mut self, label: &str) -> (String, Span) {
        match &self.peek().kind {
            TokenKind::Str(_) => {
                let tok = self.bump();
                if let TokenKind::Str(s) = tok.kind {
                    (s, tok.span)
                } else {
                    unreachable!()
                }
            }
            _ => {
                let span = self.peek().span;
                self.diags.push(Diagnostic::error(
                    "E0103",
                    Category::Syntax,
                    format!("expected {label}, found {:?}", self.peek().kind),
                    span,
                ));
                (String::new(), span)
            }
        }
    }

    fn parse_program_items(&mut self) -> Vec<TopLevelItem> {
        let mut items = Vec::new();
        while !self.at_eof() {
            let before = self.pos;
            if let Some(item) = self.parse_top_level_item() {
                items.push(item);
            } else if self.pos == before {
                // Error recovery: advance past unrecognized token
                let tok = self.bump();
                self.diags.push(Diagnostic::error(
                    "E0100",
                    Category::Syntax,
                    format!("unexpected token at top level: {:?}", tok.kind),
                    tok.span,
                ));
            }
        }
        items
    }

    fn collect_leading_docs(&self, byte_start: u32) -> Vec<String> {
        let off = (byte_start as usize).min(self.src.len());
        if !self.src.is_char_boundary(off) {
            return Vec::new();
        }
        let prefix = &self.src[..off];
        let Some(nl_pos) = prefix.rfind('\n') else {
            return Vec::new();
        };
        // Only attach `///` doc comments when nothing else precedes this item on its own line.
        if !prefix[nl_pos + 1..].trim().is_empty() {
            return Vec::new();
        }
        let mut rev_docs = Vec::new();
        let mut cursor = nl_pos;
        loop {
            let line_start = prefix[..cursor].rfind('\n').map_or(0, |p| p + 1);
            let line = prefix[line_start..cursor].trim_end_matches('\r').trim();
            if line.starts_with("///") {
                rev_docs.push(line.to_string());
            } else {
                break;
            }
            if line_start == 0 {
                break;
            }
            cursor = line_start - 1;
        }
        rev_docs.reverse();
        rev_docs
    }

    fn parse_top_level_item(&mut self) -> Option<TopLevelItem> {
        let start = self.peek().span;
        let docs = self.collect_leading_docs(start.start);
        let mut visibility = Visibility::Private;
        let mut attrs = Vec::new();

        // Accept `pub` and attributes in any order (`pub derive(...)` or `repr(C) pub struct`)
        loop {
            if self.eat(&TokenKind::Pub) {
                visibility = Visibility::Pub;
                continue;
            }
            if let Some(attr) = self.try_parse_attr() {
                attrs.push(attr);
                continue;
            }
            break;
        }

        let kind = match &self.peek().kind {
            TokenKind::Import => ItemKind::Import(self.parse_import()),
            TokenKind::Const => ItemKind::Const(self.parse_const_decl()),
            TokenKind::Fn => ItemKind::Fn(self.parse_fn_decl()),
            TokenKind::Linear | TokenKind::Struct => ItemKind::Struct(self.parse_struct_decl()),
            TokenKind::BitStruct => ItemKind::BitStruct(self.parse_bitstruct_decl()),
            TokenKind::Enum => ItemKind::Enum(self.parse_enum_decl()),
            TokenKind::Type => ItemKind::TypeAlias(self.parse_type_alias()),
            TokenKind::Effect => ItemKind::Effect(self.parse_effect_decl()),
            TokenKind::Trait => ItemKind::Trait(self.parse_trait_decl()),
            TokenKind::Impl => ItemKind::Impl(self.parse_impl_decl()),
            TokenKind::Extern => ItemKind::ExternFn(self.parse_extern_fn_decl()),
            TokenKind::Test => ItemKind::Test(self.parse_test_decl()),
            TokenKind::Bench => ItemKind::Bench(self.parse_bench_decl()),
            _ => {
                if visibility == Visibility::Pub || !attrs.is_empty() {
                    let span = self.peek().span;
                    self.diags.push(Diagnostic::error(
                        "E0104",
                        Category::Syntax,
                        format!(
                            "expected item declaration after visibility/attributes, found {:?}",
                            self.peek().kind
                        ),
                        span,
                    ));
                }
                return None;
            }
        };

        let end = match &kind {
            ItemKind::Import(d) => d.span,
            ItemKind::Const(d) => d.span,
            ItemKind::Fn(d) => d.span,
            ItemKind::Struct(d) => d.span,
            ItemKind::BitStruct(d) => d.span,
            ItemKind::Enum(d) => d.span,
            ItemKind::TypeAlias(d) => d.span,
            ItemKind::Effect(d) => d.span,
            ItemKind::Trait(d) => d.span,
            ItemKind::Impl(d) => d.span,
            ItemKind::ExternFn(d) => d.span,
            ItemKind::Test(d) => d.span,
            ItemKind::Bench(d) => d.span,
        };

        Some(TopLevelItem {
            docs,
            visibility,
            attrs,
            kind,
            span: start.merge(end),
        })
    }

    fn try_parse_attr(&mut self) -> Option<Attr> {
        let mut bracket_start: Option<Span> = None;
        if self.at(&TokenKind::Hash) && matches!(self.peek_at(1).kind, TokenKind::LBracket) {
            bracket_start = Some(self.bump().span);
            self.bump(); // `[`
        }
        let TokenKind::Ident(name) = &self.peek().kind else {
            if let Some(bs) = bracket_start {
                self.diags.push(Diagnostic::error(
                    "E0105",
                    Category::Syntax,
                    "expected attribute name inside `#[...]`",
                    bs,
                ));
                while !self.at(&TokenKind::RBracket) && !self.at_eof() {
                    self.bump();
                }
                let _ = self.eat(&TokenKind::RBracket);
            }
            return None;
        };
        let finish_bracket = |this: &mut Self, attr: Attr| -> Attr {
            if let Some(bs) = bracket_start {
                let end = this.expect(&TokenKind::RBracket, "`]`");
                match attr {
                    Attr::Export(t, _) => Attr::Export(t, bs.merge(end)),
                    Attr::ReprC(_) => Attr::ReprC(bs.merge(end)),
                    Attr::Endian(e, _) => Attr::Endian(e, bs.merge(end)),
                    Attr::Derive(d, _) => Attr::Derive(d, bs.merge(end)),
                    Attr::Cmd {
                        name,
                        version,
                        about,
                        ..
                    } => Attr::Cmd {
                        name,
                        version,
                        about,
                        span: bs.merge(end),
                    },
                    Attr::Total(_) => Attr::Total(bs.merge(end)),
                    Attr::Budget {
                        max_heap_allocs, ..
                    } => Attr::Budget {
                        max_heap_allocs,
                        span: bs.merge(end),
                    },
                    Attr::Inline(h, _) => Attr::Inline(h, bs.merge(end)),
                    Attr::Hot(_) => Attr::Hot(bs.merge(end)),
                    Attr::Cold(_) => Attr::Cold(bs.merge(end)),
                    Attr::ThreadedDispatch(_) => Attr::ThreadedDispatch(bs.merge(end)),
                }
            } else {
                attr
            }
        };
        let name_str = name.clone();
        if matches!(
            name_str.as_str(),
            "total" | "hot" | "cold" | "threaded_dispatch"
        ) {
            let start = self.bump().span;
            let end = if self.eat(&TokenKind::LParen) {
                self.expect(&TokenKind::RParen, "`)`")
            } else {
                start
            };
            let sp = start.merge(end);
            let attr = match name_str.as_str() {
                "hot" => Attr::Hot(sp),
                "cold" => Attr::Cold(sp),
                "threaded_dispatch" => Attr::ThreadedDispatch(sp),
                _ => Attr::Total(sp),
            };
            return Some(finish_bracket(self, attr));
        }
        if name_str == "inline" {
            let start = self.bump().span;
            let (hint, end) = if self.eat(&TokenKind::LParen) {
                let (mode, mspan) = self.expect_ident("inline mode (`always` or `never`)");
                let h = match mode.as_str() {
                    "always" => InlineHint::Always,
                    "never" => InlineHint::Never,
                    _ => {
                        self.diags.push(Diagnostic::error(
                            "E0105",
                            Category::Syntax,
                            format!("unknown inline mode `{mode}`; expected `always` or `never`"),
                            mspan,
                        ));
                        InlineHint::Inline
                    }
                };
                let e = self.expect(&TokenKind::RParen, "`)`");
                (h, e)
            } else {
                (InlineHint::Inline, start)
            };
            return Some(finish_bracket(self, Attr::Inline(hint, start.merge(end))));
        }
        if !matches!(
            name_str.as_str(),
            "export" | "repr" | "endian" | "derive" | "cmd" | "budget"
        ) {
            if let Some(bs) = bracket_start {
                self.diags.push(Diagnostic::error(
                    "E0105",
                    Category::Syntax,
                    format!("unknown attribute `{name_str}`"),
                    bs.merge(self.peek().span),
                ));
                while !self.at(&TokenKind::RBracket) && !self.at_eof() {
                    self.bump();
                }
                let _ = self.eat(&TokenKind::RBracket);
            }
            return None;
        }
        if !matches!(self.peek_at(1).kind, TokenKind::LParen) {
            if bracket_start.is_some() {
                while !self.at(&TokenKind::RBracket) && !self.at_eof() {
                    self.bump();
                }
                let _ = self.eat(&TokenKind::RBracket);
            }
            return None;
        }
        let name = name_str;
        let start = self.bump().span;
        self.expect(&TokenKind::LParen, "`(`");
        let parsed = match name.as_str() {
            "export" => {
                let (target_name, tspan) = self.expect_ident("export target (`c` or `python`)");
                let target = match target_name.as_str() {
                    "c" => ExportTarget::C,
                    "python" => ExportTarget::Python,
                    _ => {
                        self.diags.push(
                            Diagnostic::error(
                                "E0105",
                                Category::Syntax,
                                format!("unknown export target `{target_name}`; expected `c` or `python`"),
                                tspan,
                            )
                            .with_fix(
                                "use `c` export target",
                                Applicability::MaybeIncorrect,
                                tspan,
                                "c",
                            ),
                        );
                        ExportTarget::C
                    }
                };
                let end = self.expect(&TokenKind::RParen, "`)`");
                Some(Attr::Export(target, start.merge(end)))
            }
            "repr" => {
                let (repr_name, rspan) = self.expect_ident("`C`");
                if repr_name != "C" {
                    self.diags.push(Diagnostic::error(
                        "E0106",
                        Category::Syntax,
                        format!("unsupported repr `{repr_name}`; expected `C`"),
                        rspan,
                    ));
                }
                let end = self.expect(&TokenKind::RParen, "`)`");
                Some(Attr::ReprC(start.merge(end)))
            }
            "endian" => {
                let (ename, espan) = self.expect_ident("`little` or `big`");
                let endian = match ename.as_str() {
                    "little" => Endianness::Little,
                    "big" => Endianness::Big,
                    _ => {
                        self.diags.push(Diagnostic::error(
                            "E0107",
                            Category::Syntax,
                            format!("expected `little` or `big`, found `{ename}`"),
                            espan,
                        ));
                        Endianness::Little
                    }
                };
                let end = self.expect(&TokenKind::RParen, "`)`");
                Some(Attr::Endian(endian, start.merge(end)))
            }
            "derive" => {
                let mut derives = Vec::new();
                while !self.at(&TokenKind::RParen) && !self.at_eof() {
                    let (d, _) = self.expect_ident("derive trait name");
                    derives.push(d);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RParen, "`)`");
                Some(Attr::Derive(derives, start.merge(end)))
            }
            "cmd" => {
                let mut cname = None;
                let mut version = None;
                let mut about = None;
                while !self.at(&TokenKind::RParen) && !self.at_eof() {
                    let (k, _) =
                        self.expect_ident("cmd attribute key (`name`, `version`, `about`)");
                    self.expect(&TokenKind::Eq, "`=`");
                    let val = match &self.peek().kind {
                        TokenKind::Str(s) => {
                            let s = s.clone();
                            self.bump();
                            s
                        }
                        _ => {
                            let _ = self.bump();
                            String::new()
                        }
                    };
                    match k.as_str() {
                        "name" => cname = Some(val),
                        "version" => version = Some(val),
                        "about" => about = Some(val),
                        _ => {}
                    }
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RParen, "`)`");
                Some(Attr::Cmd {
                    name: cname,
                    version,
                    about,
                    span: start.merge(end),
                })
            }
            "budget" => {
                let mut max_heap_allocs: u64 = 0;
                while !self.at(&TokenKind::RParen) && !self.at_eof() {
                    match &self.peek().kind {
                        TokenKind::Int(v) => {
                            max_heap_allocs = (*v).max(0) as u64;
                            self.bump();
                        }
                        TokenKind::Ident(k) => {
                            let key = k.clone();
                            self.bump();
                            if self.eat(&TokenKind::Eq) || self.eat(&TokenKind::Colon) {
                                if let TokenKind::Int(v) = self.peek().kind {
                                    if key == "max_heap_allocs" || key == "allocs" {
                                        max_heap_allocs = v.max(0) as u64;
                                    }
                                    self.bump();
                                } else {
                                    let _ = self.parse_expr();
                                }
                            }
                        }
                        _ => {
                            self.bump();
                        }
                    }
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RParen, "`)`");
                Some(Attr::Budget {
                    max_heap_allocs,
                    span: start.merge(end),
                })
            }
            _ => unreachable!(),
        };
        parsed.map(|a| finish_bracket(self, a))
    }

    fn parse_import(&mut self) -> ImportDecl {
        let start = self.expect(&TokenKind::Import, "`import`");
        let mut path = Vec::new();
        let mut items = Vec::new();
        let (first, mut end) = self.expect_ident("module path");
        path.push(first);
        while self.eat(&TokenKind::ColonColon) {
            if self.eat(&TokenKind::LBrace) {
                while !self.at(&TokenKind::RBrace) && !self.at_eof() {
                    let (sym, _) = self.expect_ident("imported symbol");
                    items.push(sym);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                end = self.expect(&TokenKind::RBrace, "`}`");
                break;
            }
            let (seg, seg_span) = match self.peek().kind {
                TokenKind::Test => {
                    let t = self.bump();
                    ("test".to_string(), t.span)
                }
                TokenKind::Bench => {
                    let t = self.bump();
                    ("bench".to_string(), t.span)
                }
                _ => self.expect_ident("module segment"),
            };
            path.push(seg);
            end = seg_span;
        }
        let alias = if self.eat(&TokenKind::As) {
            let (a, aspan) = self.expect_ident("import alias");
            end = aspan;
            Some(a)
        } else {
            None
        };
        ImportDecl {
            path,
            items,
            alias,
            span: start.merge(end),
        }
    }

    fn parse_generics(&mut self) -> Vec<GenericParam> {
        let mut params = Vec::new();
        if !self.eat(&TokenKind::Lt) {
            return params;
        }
        while !self.at(&TokenKind::Gt) && !self.at_eof() {
            let (name, nspan) = self.expect_ident("generic parameter");
            let mut end = nspan;
            let bound = if self.eat(&TokenKind::Colon) {
                let ty = self.parse_type();
                end = ty.span;
                Some(ty)
            } else {
                None
            };
            params.push(GenericParam {
                name,
                bound,
                span: nspan.merge(end),
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::Gt, "`>`");
        params
    }

    fn parse_type_alias(&mut self) -> TypeAlias {
        let start = self.expect(&TokenKind::Type, "`type`");
        let (name, _) = self.expect_ident("type alias name");
        let generics = self.parse_generics();
        self.expect(&TokenKind::Eq, "`=`");
        let ty = self.parse_type();
        let mut end = ty.span;
        let where_clauses = if self.at(&TokenKind::Where) {
            let clauses = self.parse_where_clauses();
            if let Some(last) = clauses.last() {
                end = last.span;
            }
            clauses
        } else {
            Vec::new()
        };
        TypeAlias {
            name,
            generics,
            ty,
            where_clauses,
            span: start.merge(end),
        }
    }

    fn parse_struct_decl(&mut self) -> StructDecl {
        let start = self.peek().span;
        let is_linear = self.eat(&TokenKind::Linear);
        self.expect(&TokenKind::Struct, "`struct`");
        let (name, _) = self.expect_ident("struct name");
        let generics = self.parse_generics();
        self.expect(&TokenKind::LBrace, "`{`");
        let fields = self.parse_field_decls();
        let end = self.expect(&TokenKind::RBrace, "`}`");
        StructDecl {
            is_linear,
            name,
            generics,
            fields,
            span: start.merge(end),
        }
    }

    fn parse_bitstruct_decl(&mut self) -> BitStructDecl {
        let start = self.expect(&TokenKind::BitStruct, "`bitstruct`");
        let (name, _) = self.expect_ident("bitstruct name");
        self.expect(&TokenKind::LBrace, "`{`");
        let fields = self.parse_field_decls();
        let end = self.expect(&TokenKind::RBrace, "`}`");
        BitStructDecl {
            name,
            fields,
            span: start.merge(end),
        }
    }

    fn parse_field_decls(&mut self) -> Vec<FieldDecl> {
        let mut fields = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            let start = self.peek().span;
            let docs = self.collect_leading_docs(start.start);
            let cli_arg = self.try_parse_cli_arg_attr();
            let visibility = if self.eat(&TokenKind::Pub) {
                Visibility::Pub
            } else {
                Visibility::Private
            };
            let (name, _) = self.expect_ident("field name");
            self.expect(&TokenKind::Colon, "`:`");
            let ty = self.parse_type();
            let mut end = ty.span;
            let default = if self.eat(&TokenKind::Eq) {
                let expr = self.parse_expr();
                end = expr.span;
                Some(expr)
            } else {
                None
            };
            self.eat(&TokenKind::Comma);
            fields.push(FieldDecl {
                docs,
                visibility,
                cli_arg,
                name,
                ty,
                default,
                span: start.merge(end),
            });
            if self.pos == before {
                self.bump();
            }
        }
        fields
    }

    fn try_parse_cli_arg_attr(&mut self) -> Option<CliArgAttr> {
        let TokenKind::Ident(ref name) = self.peek().kind else {
            return None;
        };
        if name != "arg" || !matches!(self.peek_at(1).kind, TokenKind::LParen) {
            return None;
        }
        self.bump();
        self.expect(&TokenKind::LParen, "`(`");
        let mut out = CliArgAttr::default();
        while !self.at(&TokenKind::RParen) && !self.at_eof() {
            let (k, _) = self.expect_ident("arg attribute key");
            if self.eat(&TokenKind::Eq) {
                match &self.peek().kind {
                    TokenKind::Str(s) => {
                        let v = s.clone();
                        self.bump();
                        match k.as_str() {
                            "short" => out.short = Some(v),
                            "env" => out.env = Some(v),
                            "choices" => out.choices = Some(v),
                            "help" => out.help = Some(v),
                            _ => {}
                        }
                    }
                    TokenKind::True => {
                        self.bump();
                        match k.as_str() {
                            "required" => out.required = true,
                            "positional" => out.positional = true,
                            "count" => out.count = true,
                            _ => {}
                        }
                    }
                    TokenKind::False => {
                        self.bump();
                    }
                    _ => {
                        self.bump();
                    }
                }
            } else {
                match k.as_str() {
                    "required" => out.required = true,
                    "positional" => out.positional = true,
                    "count" => out.count = true,
                    _ => {}
                }
            }
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "`)`");
        Some(out)
    }

    fn parse_enum_decl(&mut self) -> EnumDecl {
        let start = self.expect(&TokenKind::Enum, "`enum`");
        let (name, _) = self.expect_ident("enum name");
        let generics = self.parse_generics();
        self.expect(&TokenKind::LBrace, "`{`");
        let mut variants = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            let vdoc_start = self.peek().span.start;
            let vdocs = self.collect_leading_docs(vdoc_start);
            let (vname, vstart) = self.expect_ident("variant name");
            let mut vend = vstart;
            let payload = if self.eat(&TokenKind::LParen) {
                let mut types = Vec::new();
                while !self.at(&TokenKind::RParen) && !self.at_eof() {
                    let tb = self.pos;
                    types.push(self.parse_type());
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                    if self.pos == tb {
                        self.bump();
                    }
                }
                vend = self.expect(&TokenKind::RParen, "`)`");
                VariantPayload::Tuple(types)
            } else if self.eat(&TokenKind::LBrace) {
                let fields = self.parse_field_decls();
                vend = self.expect(&TokenKind::RBrace, "`}`");
                VariantPayload::Struct(fields)
            } else {
                VariantPayload::Unit
            };
            self.eat(&TokenKind::Comma);
            variants.push(VariantDecl {
                docs: vdocs,
                name: vname,
                payload,
                span: vstart.merge(vend),
            });
            if self.pos == before {
                self.bump();
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`");
        EnumDecl {
            name,
            generics,
            variants,
            span: start.merge(end),
        }
    }

    fn parse_effect_decl(&mut self) -> EffectDecl {
        let start = self.expect(&TokenKind::Effect, "`effect`");
        let (name, _) = self.expect_ident("effect name");
        self.expect(&TokenKind::LBrace, "`{`");
        let mut methods = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            let mdocs = self.collect_leading_docs(self.peek().span.start);
            let mut sig = self.parse_fn_sig();
            sig.docs = mdocs;
            methods.push(sig);
            if self.pos == before {
                self.bump();
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`");
        EffectDecl {
            name,
            methods,
            span: start.merge(end),
        }
    }

    fn parse_trait_decl(&mut self) -> TraitDecl {
        let start = self.expect(&TokenKind::Trait, "`trait`");
        let (name, _) = self.expect_ident("trait name");
        let generics = self.parse_generics();
        self.expect(&TokenKind::LBrace, "`{`");
        let mut methods = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            let mdocs = self.collect_leading_docs(self.peek().span.start);
            let _ = self.eat(&TokenKind::Pub);
            let mut sig = self.parse_fn_sig();
            sig.docs = mdocs;
            methods.push(sig);
            let _ = self.eat(&TokenKind::Semi);
            if self.pos == before {
                self.bump();
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`");
        TraitDecl {
            name,
            generics,
            methods,
            span: start.merge(end),
        }
    }

    fn parse_impl_decl(&mut self) -> ImplDecl {
        let start = self.expect(&TokenKind::Impl, "`impl`");
        let _ = self.parse_generics();
        let (first_name, _) = self.expect_ident("trait or type name");
        let (trait_name, target_type) = if self.eat(&TokenKind::For) {
            let (tname, _) = self.expect_ident("target type name");
            (Some(first_name), tname)
        } else {
            (None, first_name)
        };
        self.expect(&TokenKind::LBrace, "`{`");
        let mut methods = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            let mdocs = self.collect_leading_docs(self.peek().span.start);
            let _ = self.eat(&TokenKind::Pub);
            let mut decl = self.parse_fn_decl();
            decl.docs = mdocs;
            methods.push(decl);
            if self.pos == before {
                self.bump();
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`");
        ImplDecl {
            trait_name,
            target_type,
            methods,
            span: start.merge(end),
        }
    }

    fn parse_extern_fn_decl(&mut self) -> ExternFnDecl {
        let start = self.expect(&TokenKind::Extern, "`extern`");
        let abi = match self.peek().kind.clone() {
            TokenKind::Str(s) => {
                self.bump();
                s
            }
            _ => "C".to_string(),
        };
        let sig = self.parse_fn_sig();
        let _ = self.eat(&TokenKind::Semi);
        let end = sig.span;
        ExternFnDecl {
            abi,
            sig,
            span: start.merge(end),
        }
    }

    fn parse_fn_decl(&mut self) -> FnDecl {
        let sig = self.parse_fn_sig();
        let body = self.parse_block();
        let span = sig.span.merge(body.span);
        FnDecl {
            docs: Vec::new(),
            sig,
            body,
            span,
        }
    }

    fn parse_fn_sig(&mut self) -> FnSig {
        let start = self.expect(&TokenKind::Fn, "`fn`");
        let (name, _) = self.expect_ident("function name");
        let generics = self.parse_generics();
        self.expect(&TokenKind::LParen, "`(`");
        let mut params = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.at_eof() {
            let pstart = self.peek().span;
            let mode = if self.eat(&TokenKind::Inout) {
                ParamMode::Inout
            } else if self.eat(&TokenKind::Sink) {
                ParamMode::Sink
            } else {
                ParamMode::Borrow
            };
            let (pname, pspan) = self.expect_ident("parameter name");
            let (pty, pend) = if pname == "self" && !self.at(&TokenKind::Colon) {
                (
                    TypeExpr {
                        kind: TypeKind::Named {
                            name: "Self".to_string(),
                            args: Vec::new(),
                        },
                        nullable: false,
                        span: pspan,
                    },
                    pspan,
                )
            } else {
                self.expect(&TokenKind::Colon, "`:`");
                let t = self.parse_type();
                let e = t.span;
                (t, e)
            };
            params.push(Param {
                mode,
                name: pname,
                ty: pty,
                span: pstart.merge(pend),
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let mut end = self.expect(&TokenKind::RParen, "`)`");

        let mut ret_ty = None;
        let mut error_types = Vec::new();
        if self.eat(&TokenKind::Arrow) {
            let rty = self.parse_type();
            end = rty.span;
            ret_ty = Some(rty);
            if self.eat(&TokenKind::Bang) {
                loop {
                    let ety = self.parse_type();
                    end = ety.span;
                    error_types.push(ety);
                    if !self.eat(&TokenKind::Pipe) {
                        break;
                    }
                }
            }
        }

        let mut needs = Vec::new();
        if self.eat(&TokenKind::Needs) {
            self.expect(&TokenKind::LBrace, "`{`");
            while !self.at(&TokenKind::RBrace) && !self.at_eof() {
                let (eff, _) = self.expect_ident("effect name");
                needs.push(eff);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            end = self.expect(&TokenKind::RBrace, "`}`");
        }

        let mut where_clauses = Vec::new();
        let mut ensures_clauses = Vec::new();
        let mut decreases = None;
        loop {
            if self.at(&TokenKind::Where) {
                let clauses = self.parse_where_clauses();
                if let Some(last) = clauses.last() {
                    end = last.span;
                }
                where_clauses.extend(clauses);
            } else if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "ensures") {
                self.bump();
                loop {
                    let e = self.parse_expr_no_struct();
                    end = e.span;
                    ensures_clauses.push(e);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
            } else if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "decreases") {
                self.bump();
                let e = self.parse_expr_no_struct();
                end = e.span;
                decreases = Some(e);
            } else {
                break;
            }
        }

        FnSig {
            docs: Vec::new(),
            name,
            generics,
            params,
            ret_ty,
            error_types,
            needs,
            where_clauses,
            ensures_clauses,
            decreases,
            span: start.merge(end),
        }
    }

    fn parse_where_clauses(&mut self) -> Vec<Expr> {
        self.expect(&TokenKind::Where, "`where`");
        let mut clauses = Vec::new();
        loop {
            clauses.push(self.parse_expr_no_struct());
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        clauses
    }

    fn parse_loop_contracts(&mut self) -> (Vec<Expr>, Option<Expr>) {
        let mut invariants = Vec::new();
        let mut decreases = None;
        loop {
            if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "invariant") {
                self.bump();
                loop {
                    invariants.push(self.parse_expr_no_struct());
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
            } else if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "decreases") {
                self.bump();
                decreases = Some(self.parse_expr_no_struct());
            } else {
                break;
            }
        }
        (invariants, decreases)
    }

    fn parse_test_decl(&mut self) -> TestDecl {
        let start = self.expect(&TokenKind::Test, "`test`");
        let (name, _) = self.expect_str("test name string");
        let body = self.parse_block();
        let span = start.merge(body.span);
        TestDecl { name, body, span }
    }

    fn parse_bench_decl(&mut self) -> BenchDecl {
        let start = self.expect(&TokenKind::Bench, "`bench`");
        let (name, _) = self.expect_str("benchmark name string");
        let body = self.parse_block();
        let span = start.merge(body.span);
        BenchDecl { name, body, span }
    }

    fn parse_type(&mut self) -> TypeExpr {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return TypeExpr {
                kind: TypeKind::Named {
                    name: "_".to_string(),
                    args: Vec::new(),
                },
                nullable: false,
                span: start,
            };
        }
        let res = self.parse_type_inner();
        self.leave_depth();
        res
    }

    fn parse_type_inner(&mut self) -> TypeExpr {
        let start = self.peek().span;
        let (kind, mut end) = match &self.peek().kind {
            TokenKind::LBrace => {
                self.bump();
                let mut cols = Vec::new();
                while !self.at(&TokenKind::RBrace) && !self.at_eof() {
                    let before = self.pos;
                    let (cname, _) = self.expect_ident("schema field name");
                    self.expect(&TokenKind::Colon, "`:`");
                    let cty = self.parse_type();
                    cols.push((cname, cty));
                    self.eat(&TokenKind::Comma);
                    if self.pos == before {
                        self.bump();
                    }
                }
                let end = self.expect(&TokenKind::RBrace, "`}`");
                (TypeKind::Schema(cols), end)
            }
            TokenKind::LBracket => {
                self.bump();
                let elem = self.parse_type();
                self.expect(&TokenKind::Semi, "`;`");
                let len = match self.peek().kind {
                    TokenKind::Int(n) if n >= 0 => {
                        self.bump();
                        usize::try_from(n).unwrap_or(0)
                    }
                    _ => {
                        let sp = self.peek().span;
                        self.diags.push(Diagnostic::error(
                            "E0103",
                            Category::Syntax,
                            format!(
                                "expected non-negative array length integer, found {:?}",
                                self.peek().kind
                            ),
                            sp,
                        ));
                        0
                    }
                };
                let end = self.expect(&TokenKind::RBracket, "`]`");
                (
                    TypeKind::Array {
                        elem: Box::new(elem),
                        len,
                    },
                    end,
                )
            }
            TokenKind::LParen => {
                self.bump();
                let mut elems = Vec::new();
                while !self.at(&TokenKind::RParen) && !self.at_eof() {
                    elems.push(self.parse_type());
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RParen, "`)`");
                (TypeKind::Tuple(elems), end)
            }
            TokenKind::Ident(s)
                if s == "Table" && matches!(self.peek_at(1).kind, TokenKind::Lt) =>
            {
                self.bump();
                self.expect(&TokenKind::Lt, "`<`");
                let inner = self.parse_type();
                let end = self.expect(&TokenKind::Gt, "`>`");
                (TypeKind::Table(Box::new(inner)), end)
            }
            _ => {
                let (name, nspan) = self.expect_ident("type name");
                let mut end = nspan;
                let mut args = Vec::new();
                if self.eat(&TokenKind::Lt) {
                    while !self.at(&TokenKind::Gt) && !self.at_eof() {
                        args.push(self.parse_type());
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    end = self.expect(&TokenKind::Gt, "`>`");
                }
                (TypeKind::Named { name, args }, end)
            }
        };

        let nullable = if self.at(&TokenKind::Question) {
            end = self.bump().span;
            true
        } else {
            false
        };

        TypeExpr {
            kind,
            nullable,
            span: start.merge(end),
        }
    }

    fn parse_block(&mut self) -> Block {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return Block {
                stmts: Vec::new(),
                span: start,
            };
        }
        let start = self.expect(&TokenKind::LBrace, "`{`");
        let mut stmts = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            stmts.push(self.parse_stmt());
            self.eat(&TokenKind::Semi);
            if self.pos == before {
                self.bump();
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`");
        self.leave_depth();
        Block {
            stmts,
            span: start.merge(end),
        }
    }

    fn parse_stmt(&mut self) -> Stmt {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return Stmt {
                kind: StmtKind::Return(None),
                span: start,
            };
        }
        let res = self.parse_stmt_inner();
        self.leave_depth();
        res
    }

    fn parse_stmt_inner(&mut self) -> Stmt {
        let start = self.peek().span;
        match &self.peek().kind {
            TokenKind::Let => {
                self.bump();
                if self.looks_like_let_pattern() {
                    let pat = self.parse_pattern();
                    self.expect(&TokenKind::Eq, "`=`");
                    let scrutinee = self.parse_expr();
                    self.expect(&TokenKind::Else, "`else`");
                    let else_block = self.parse_block();
                    let end = else_block.span;
                    let span = start.merge(end);
                    let mut bindings = Vec::new();
                    collect_pattern_idents(&pat, &mut bindings);
                    if bindings.len() == 1 {
                        let (bname, bspan) = bindings.remove(0);
                        let match_expr = Expr {
                            kind: ExprKind::Match {
                                scrutinee: Box::new(scrutinee),
                                arms: vec![
                                    MatchArm {
                                        pattern: pat,
                                        guard: None,
                                        body: MatchArmBody::Expr(Expr {
                                            kind: ExprKind::Ident(bname.clone()),
                                            span: bspan,
                                        }),
                                        span: bspan,
                                    },
                                    MatchArm {
                                        pattern: Pattern::Wildcard(end),
                                        guard: None,
                                        body: MatchArmBody::Block(else_block),
                                        span: end,
                                    },
                                ],
                            },
                            span,
                        };
                        Stmt {
                            kind: StmtKind::Let {
                                name: bname,
                                ty: None,
                                value: match_expr,
                            },
                            span,
                        }
                    } else {
                        Stmt {
                            kind: StmtKind::Match {
                                scrutinee,
                                arms: vec![
                                    MatchArm {
                                        pattern: pat,
                                        guard: None,
                                        body: MatchArmBody::Block(Block {
                                            stmts: Vec::new(),
                                            span: start,
                                        }),
                                        span: start,
                                    },
                                    MatchArm {
                                        pattern: Pattern::Wildcard(end),
                                        guard: None,
                                        body: MatchArmBody::Block(else_block),
                                        span: end,
                                    },
                                ],
                            },
                            span,
                        }
                    }
                } else {
                    let (name, _) = self.expect_ident("variable name");
                    let ty = if self.eat(&TokenKind::Colon) {
                        Some(self.parse_type())
                    } else {
                        None
                    };
                    self.expect(&TokenKind::Eq, "`=`");
                    let value = self.parse_expr();
                    let end = value.span;
                    Stmt {
                        kind: StmtKind::Let { name, ty, value },
                        span: start.merge(end),
                    }
                }
            }
            TokenKind::Var => {
                self.bump();
                let (name, _) = self.expect_ident("mutable variable name");
                let ty = if self.eat(&TokenKind::Colon) {
                    Some(self.parse_type())
                } else {
                    None
                };
                self.expect(&TokenKind::Eq, "`=`");
                let value = self.parse_expr();
                let end = value.span;
                Stmt {
                    kind: StmtKind::Var { name, ty, value },
                    span: start.merge(end),
                }
            }
            TokenKind::Return => {
                let rspan = self.bump().span;
                let has_expr = !matches!(
                    self.peek().kind,
                    TokenKind::RBrace | TokenKind::Semi | TokenKind::Eof
                ) && !self.starts_statement_on_new_line(rspan);
                let value = if has_expr {
                    Some(self.parse_expr())
                } else {
                    None
                };
                let end = value.as_ref().map_or(rspan, |e| e.span);
                Stmt {
                    kind: StmtKind::Return(value),
                    span: start.merge(end),
                }
            }
            TokenKind::Defer => {
                self.bump();
                let (body, end) = if self.at(&TokenKind::LBrace) {
                    let b = self.parse_block();
                    let s = b.span;
                    (DeferBody::Block(b), s)
                } else {
                    let e = self.parse_expr();
                    let s = e.span;
                    (DeferBody::Expr(e), s)
                };
                Stmt {
                    kind: StmtKind::Defer(body),
                    span: start.merge(end),
                }
            }
            TokenKind::With => {
                self.bump();
                let (first_ident, first_span) = self.expect_ident("effect or provider name");
                let (effect, handler) = if self.eat(&TokenKind::Eq) {
                    (first_ident, self.parse_expr_no_struct())
                } else {
                    // Shorthand `with MemFs { ... }`, `with Loopback { ... }`, `with Deterministic { ... }`
                    let eff = match first_ident.as_str() {
                        "MemFs" => "Fs".to_string(),
                        "Loopback" => "Net".to_string(),
                        "Deterministic" => "Tasks".to_string(),
                        other => other.to_string(),
                    };
                    (
                        eff,
                        Expr {
                            kind: ExprKind::Ident(first_ident),
                            span: first_span,
                        },
                    )
                };
                let body = self.parse_block();
                let end = body.span;
                Stmt {
                    kind: StmtKind::With {
                        effect,
                        handler,
                        body,
                    },
                    span: start.merge(end),
                }
            }
            TokenKind::Trusted => {
                self.bump();
                let mut requires = Vec::new();
                if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "requires") {
                    self.bump();
                    if self.eat(&TokenKind::LParen) {
                        while !self.at(&TokenKind::RParen) && !self.at_eof() {
                            requires.push(self.parse_expr());
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                        self.expect(&TokenKind::RParen, "`)`");
                    } else {
                        loop {
                            requires.push(self.parse_expr_no_struct());
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                }
                let body = self.parse_block();
                let end = body.span;
                Stmt {
                    kind: StmtKind::Trusted { requires, body },
                    span: start.merge(end),
                }
            }
            TokenKind::Par | TokenKind::For => {
                let parallel = self.eat(&TokenKind::Par);
                self.expect(&TokenKind::For, "`for`");
                let (binding, value_binding) = if self.eat(&TokenKind::LParen) {
                    let (k, _) = self.expect_ident("loop key variable");
                    self.expect(&TokenKind::Comma, "`,`");
                    let (v, _) = self.expect_ident("loop value variable");
                    self.expect(&TokenKind::RParen, "`)`");
                    (k, Some(v))
                } else {
                    let (b, _) = self.expect_ident("loop variable");
                    (b, None)
                };
                self.expect(&TokenKind::In, "`in`");
                let iter = self.parse_expr_no_struct();
                let (invariants, decreases) = self.parse_loop_contracts();
                let body = self.parse_block();
                let end = body.span;
                Stmt {
                    kind: StmtKind::For {
                        parallel,
                        binding,
                        value_binding,
                        iter,
                        invariants,
                        decreases,
                        body,
                    },
                    span: start.merge(end),
                }
            }
            TokenKind::While => {
                self.bump();
                let cond = self.parse_expr_no_struct();
                let (invariants, decreases) = self.parse_loop_contracts();
                let body = self.parse_block();
                let end = body.span;
                Stmt {
                    kind: StmtKind::While {
                        cond,
                        invariants,
                        decreases,
                        body,
                    },
                    span: start.merge(end),
                }
            }
            TokenKind::If => self.parse_if_stmt(),
            TokenKind::Match => {
                self.bump();
                let scrutinee = self.parse_expr_no_struct();
                let (arms, end) = self.parse_match_arms();
                Stmt {
                    kind: StmtKind::Match { scrutinee, arms },
                    span: start.merge(end),
                }
            }
            _ => {
                let expr = self.parse_expr();
                let assign_op = match self.peek().kind {
                    TokenKind::Eq => Some(AssignOp::Assign),
                    TokenKind::PlusEq => Some(AssignOp::AddAssign),
                    TokenKind::MinusEq => Some(AssignOp::SubAssign),
                    TokenKind::StarEq => Some(AssignOp::MulAssign),
                    TokenKind::SlashEq => Some(AssignOp::DivAssign),
                    _ => None,
                };
                if let Some(op) = assign_op {
                    self.bump();
                    let value = self.parse_expr();
                    let end = value.span;
                    Stmt {
                        kind: StmtKind::Assign {
                            target: expr,
                            op,
                            value,
                        },
                        span: start.merge(end),
                    }
                } else {
                    let span = expr.span;
                    Stmt {
                        kind: StmtKind::Expr(expr),
                        span,
                    }
                }
            }
        }
    }

    fn starts_statement_on_new_line(&self, prev: Span) -> bool {
        match self.peek().kind {
            TokenKind::Let
            | TokenKind::Var
            | TokenKind::Return
            | TokenKind::Defer
            | TokenKind::With
            | TokenKind::Trusted
            | TokenKind::Par
            | TokenKind::For
            | TokenKind::While => true,
            TokenKind::If | TokenKind::Match => {
                let start = (prev.end as usize).min(self.src.len());
                let end = (self.peek().span.start as usize).min(self.src.len());
                start <= end && self.src.as_bytes()[start..end].contains(&b'\n')
            }
            _ => false,
        }
    }

    fn parse_if_stmt(&mut self) -> Stmt {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return Stmt {
                kind: StmtKind::Return(None),
                span: start,
            };
        }
        // Parse `if ... else if ... else ...` chains iteratively so long dispatch ladders
        // (e.g., 125+ applets) consume O(1) parser stack frames!
        let mut branches: Vec<(Span, Expr, Block)> = Vec::new();
        let mut final_else: Option<Block> = None;
        loop {
            let bstart = self.expect(&TokenKind::If, "`if`");
            let cond = self.parse_expr_no_struct();
            let then_block = self.parse_block();
            branches.push((bstart, cond, then_block));
            if self.eat(&TokenKind::Else) {
                if self.at(&TokenKind::If) && !self.depth_exceeded {
                    continue;
                }
                final_else = Some(self.parse_block());
            }
            break;
        }
        self.leave_depth();

        let mut cur_else = final_else.map(|b| Box::new(ElseBranch::Block(b)));
        let mut result_stmt = None;
        while let Some((bstart, cond, then_block)) = branches.pop() {
            let end = match cur_else.as_deref() {
                Some(ElseBranch::Block(b)) => b.span,
                Some(ElseBranch::If(s)) => s.span,
                None => then_block.span,
            };
            let span = bstart.merge(end);
            let stmt = match try_split_is_pattern(cond) {
                Ok((scrutinee, pattern, guard)) => {
                    let mut arms = vec![MatchArm {
                        pattern,
                        guard,
                        body: MatchArmBody::Block(then_block),
                        span,
                    }];
                    if let Some(eb) = cur_else {
                        let else_block = match *eb {
                            ElseBranch::Block(b) => b,
                            ElseBranch::If(s) => {
                                let sspan = s.span;
                                Block {
                                    stmts: vec![s],
                                    span: sspan,
                                }
                            }
                        };
                        let esp = else_block.span;
                        arms.push(MatchArm {
                            pattern: Pattern::Wildcard(esp),
                            guard: None,
                            body: MatchArmBody::Block(else_block),
                            span: esp,
                        });
                    } else {
                        arms.push(MatchArm {
                            pattern: Pattern::Wildcard(end),
                            guard: None,
                            body: MatchArmBody::Block(Block {
                                stmts: Vec::new(),
                                span: end,
                            }),
                            span: end,
                        });
                    }
                    Stmt {
                        kind: StmtKind::Match { scrutinee, arms },
                        span,
                    }
                }
                Err(cond) => Stmt {
                    kind: StmtKind::If {
                        cond,
                        then_block,
                        else_branch: cur_else,
                    },
                    span,
                },
            };
            if branches.is_empty() {
                result_stmt = Some(stmt);
                cur_else = None;
            } else {
                cur_else = Some(Box::new(ElseBranch::If(stmt)));
            }
        }
        result_stmt.unwrap_or(Stmt {
            kind: StmtKind::Return(None),
            span: start,
        })
    }

    fn parse_const_decl(&mut self) -> ConstDecl {
        let start = self.expect(&TokenKind::Const, "`const`");
        let (name, _) = self.expect_ident("constant name");
        self.expect(&TokenKind::Colon, "`:`");
        let ty = self.parse_type();
        self.expect(&TokenKind::Eq, "`=`");
        let value = self.parse_expr();
        let end = value.span;
        self.eat(&TokenKind::Semi);
        ConstDecl {
            name,
            ty,
            value,
            span: start.merge(end),
        }
    }

    fn parse_match_arms(&mut self) -> (Vec<MatchArm>, Span) {
        self.expect(&TokenKind::LBrace, "`{`");
        let mut arms = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            let astart = self.peek().span;
            let pattern = self.parse_pattern();
            let guard = if self.eat(&TokenKind::If) {
                Some(self.parse_expr_no_struct())
            } else {
                None
            };
            self.expect(&TokenKind::FatArrow, "`=>`");
            let (body, aend) = if self.at(&TokenKind::LBrace) {
                let b = self.parse_block();
                let s = b.span;
                (MatchArmBody::Block(b), s)
            } else {
                let e = self.parse_expr();
                let s = e.span;
                (MatchArmBody::Expr(e), s)
            };
            self.eat(&TokenKind::Comma);
            arms.push(MatchArm {
                pattern,
                guard,
                body,
                span: astart.merge(aend),
            });
            if self.pos == before {
                self.bump();
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`");
        (arms, end)
    }

    fn parse_if_expr(&mut self) -> Expr {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return Expr {
                kind: ExprKind::Null,
                span: start,
            };
        }
        let mut branches: Vec<(Span, Expr, Block)> = Vec::new();
        let mut final_else: Option<Block> = None;
        loop {
            let bstart = self.expect(&TokenKind::If, "`if`");
            let cond = self.parse_expr_no_struct();
            let then_block = self.parse_block();
            branches.push((bstart, cond, then_block));
            if self.eat(&TokenKind::Else) {
                if self.at(&TokenKind::If) && !self.depth_exceeded {
                    continue;
                }
                final_else = Some(self.parse_block());
            }
            break;
        }
        self.leave_depth();

        let mut cur_else = match final_else {
            Some(b) => b,
            None => {
                let sp = self.peek().span;
                self.diags.push(Diagnostic::error(
                    "E0110",
                    Category::Syntax,
                    "`if` expression requires an `else` branch",
                    sp,
                ));
                Block {
                    stmts: Vec::new(),
                    span: sp,
                }
            }
        };
        let mut result_expr = None;
        while let Some((bstart, cond, then_block)) = branches.pop() {
            let span = bstart.merge(cur_else.span);
            let expr = match try_split_is_pattern(cond) {
                Ok((scrutinee, pattern, guard)) => {
                    let esp = cur_else.span;
                    Expr {
                        kind: ExprKind::Match {
                            scrutinee: Box::new(scrutinee),
                            arms: vec![
                                MatchArm {
                                    pattern,
                                    guard,
                                    body: MatchArmBody::Block(then_block),
                                    span,
                                },
                                MatchArm {
                                    pattern: Pattern::Wildcard(esp),
                                    guard: None,
                                    body: MatchArmBody::Block(cur_else),
                                    span: esp,
                                },
                            ],
                        },
                        span,
                    }
                }
                Err(cond) => Expr {
                    kind: ExprKind::If {
                        cond: Box::new(cond),
                        then_block: Box::new(then_block),
                        else_block: Box::new(cur_else),
                    },
                    span,
                },
            };
            if branches.is_empty() {
                result_expr = Some(expr);
                break;
            }
            cur_else = Block {
                stmts: vec![Stmt {
                    kind: StmtKind::Expr(expr),
                    span,
                }],
                span,
            };
        }
        result_expr.unwrap_or(Expr {
            kind: ExprKind::Null,
            span: start,
        })
    }

    fn parse_pattern(&mut self) -> Pattern {
        let span = self.peek().span;
        if !self.enter_depth(span) {
            self.bump();
            return Pattern::Wildcard(span);
        }
        let pat = self.parse_pattern_inner();
        self.leave_depth();
        pat
    }

    fn parse_pattern_inner(&mut self) -> Pattern {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(ref s) if s == "_" => Pattern::Wildcard(tok.span),
            TokenKind::Int(v) => Pattern::Int(v, tok.span),
            TokenKind::Minus => {
                if let TokenKind::Int(v) = self.peek().kind {
                    let ispan = self.bump().span;
                    Pattern::Int(-v, tok.span.merge(ispan))
                } else {
                    Pattern::Wildcard(tok.span)
                }
            }
            TokenKind::Str(s) => Pattern::Str(s, tok.span),
            TokenKind::True => Pattern::Bool(true, tok.span),
            TokenKind::False => Pattern::Bool(false, tok.span),
            TokenKind::Null => Pattern::Null(tok.span),
            TokenKind::Ident(first) => {
                let mut path = vec![first];
                let mut end = tok.span;
                while self.eat(&TokenKind::ColonColon) || self.eat(&TokenKind::Dot) {
                    let (seg, sspan) = self.expect_ident("pattern segment");
                    path.push(seg);
                    end = sspan;
                }
                if self.eat(&TokenKind::LParen) {
                    let mut args = Vec::new();
                    while !self.at(&TokenKind::RParen) && !self.at_eof() {
                        args.push(self.parse_pattern());
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    end = self.expect(&TokenKind::RParen, "`)`");
                    Pattern::Variant {
                        path,
                        args,
                        span: tok.span.merge(end),
                    }
                } else if path.len() > 1 || path.first().is_some_and(|s| s == "None") {
                    Pattern::Variant {
                        path,
                        args: Vec::new(),
                        span: tok.span.merge(end),
                    }
                } else {
                    Pattern::Ident(path.into_iter().next().unwrap_or_default(), tok.span)
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0108",
                    Category::Syntax,
                    format!("expected pattern, found {:?}", tok.kind),
                    tok.span,
                ));
                Pattern::Wildcard(tok.span)
            }
        }
    }

    fn parse_expr(&mut self) -> Expr {
        let prev = self.allow_struct_lit;
        self.allow_struct_lit = true;
        let expr = self.parse_expr_bp(0);
        self.allow_struct_lit = prev;
        expr
    }

    fn parse_expr_no_struct(&mut self) -> Expr {
        let prev = self.allow_struct_lit;
        self.allow_struct_lit = false;
        let expr = self.parse_expr_bp(0);
        self.allow_struct_lit = prev;
        expr
    }

    fn parse_expr_bp(&mut self, min_bp: u8) -> Expr {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return Expr {
                kind: ExprKind::Int(0),
                span: start,
            };
        }
        let mut lhs = self.parse_unary();

        loop {
            // Contextual pattern-check operator: `expr is Pattern`
            if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "is")
                && !self.has_newline_between(lhs.span, self.peek().span)
            {
                let l_bp = 5;
                if l_bp < min_bp {
                    break;
                }
                self.bump();
                let pat = self.parse_pattern();
                let pspan = pattern_span(&pat);
                let span = lhs.span.merge(pspan);
                lhs = Expr {
                    kind: ExprKind::Match {
                        scrutinee: Box::new(lhs),
                        arms: vec![
                            MatchArm {
                                pattern: pat,
                                guard: None,
                                body: MatchArmBody::Expr(Expr {
                                    kind: ExprKind::Bool(true),
                                    span: pspan,
                                }),
                                span: pspan,
                            },
                            MatchArm {
                                pattern: Pattern::Wildcard(pspan),
                                guard: None,
                                body: MatchArmBody::Expr(Expr {
                                    kind: ExprKind::Bool(false),
                                    span: pspan,
                                }),
                                span: pspan,
                            },
                        ],
                    },
                    span,
                };
                continue;
            }

            // Range operator `..` / `..=`
            if matches!(self.peek().kind, TokenKind::DotDot | TokenKind::DotDotEq) {
                let (l_bp, r_bp) = (7, 8);
                if l_bp < min_bp {
                    break;
                }
                let inclusive = matches!(self.bump().kind, TokenKind::DotDotEq);
                let rhs = self.parse_expr_bp(r_bp);
                let span = lhs.span.merge(rhs.span);
                lhs = Expr {
                    kind: ExprKind::Range {
                        start: Box::new(lhs),
                        end: Box::new(rhs),
                        inclusive,
                    },
                    span,
                };
                continue;
            }

            let Some((op, l_bp, r_bp)) = infix_binding_power(&self.peek().kind) else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            self.bump();
            let rhs = self.parse_expr_bp(r_bp);
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            };
        }

        self.leave_depth();
        lhs
    }

    fn parse_unary(&mut self) -> Expr {
        let start = self.peek().span;
        if !self.enter_depth(start) {
            return Expr {
                kind: ExprKind::Int(0),
                span: start,
            };
        }
        let op = match self.peek().kind {
            TokenKind::Bang => Some(UnaryOp::Not),
            TokenKind::Minus => Some(UnaryOp::Neg),
            TokenKind::Inout => Some(UnaryOp::Inout),
            TokenKind::Sink => Some(UnaryOp::Sink),
            _ => None,
        };
        if let Some(op) = op {
            self.bump();
            let expr = self.parse_unary();
            let span = start.merge(expr.span);
            self.leave_depth();
            return Expr {
                kind: ExprKind::Unary {
                    op,
                    expr: Box::new(expr),
                },
                span,
            };
        }
        let res = self.parse_postfix();
        self.leave_depth();
        res
    }

    fn parse_postfix(&mut self) -> Expr {
        let mut expr = self.parse_primary();
        let mut entered = 0usize;

        loop {
            let next_sp = self.peek().span;
            match self.peek().kind {
                TokenKind::Dot
                | TokenKind::ColonColon
                | TokenKind::LBracket
                | TokenKind::Question
                | TokenKind::Bang
                | TokenKind::Catch
                | TokenKind::LParen => {
                    if !self.enter_depth(next_sp) {
                        break;
                    }
                    entered += 1;
                }
                TokenKind::LBrace
                    if self.allow_struct_lit
                        && self.looks_like_brace_closure()
                        && !self.has_newline_between(expr.span, next_sp) =>
                {
                    if !self.enter_depth(next_sp) {
                        break;
                    }
                    entered += 1;
                }
                _ => break,
            }
            match self.peek().kind {
                TokenKind::Dot | TokenKind::ColonColon => {
                    self.bump();
                    let (field, fspan) = self.expect_ident("field or method name");
                    let type_args = if self.looks_like_generic_call_args() {
                        self.parse_type_arg_list()
                    } else {
                        Vec::new()
                    };
                    if self.at(&TokenKind::LParen) {
                        let (mut args, mut end_span) = self.parse_call_args();
                        if self.allow_struct_lit
                            && self.looks_like_brace_closure()
                            && !self.has_newline_between(end_span, self.peek().span)
                        {
                            let cl = self.parse_brace_closure();
                            end_span = cl.span;
                            args.push(CallArg {
                                name: None,
                                span: cl.span,
                                value: cl,
                            });
                        }
                        let span = expr.span.merge(end_span);
                        expr = Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(expr),
                                method: field,
                                type_args,
                                args,
                            },
                            span,
                        };
                    } else if self.allow_struct_lit
                        && self.looks_like_brace_closure()
                        && !self.has_newline_between(fspan, self.peek().span)
                    {
                        let cl = self.parse_brace_closure();
                        let span = expr.span.merge(cl.span);
                        expr = Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(expr),
                                method: field,
                                type_args,
                                args: vec![CallArg {
                                    name: None,
                                    span: cl.span,
                                    value: cl,
                                }],
                            },
                            span,
                        };
                    } else {
                        let span = expr.span.merge(fspan);
                        expr = Expr {
                            kind: ExprKind::Field {
                                base: Box::new(expr),
                                field,
                            },
                            span,
                        };
                    }
                }
                TokenKind::LBracket => {
                    self.bump();
                    let index = self.parse_expr();
                    let rbrack = self.expect(&TokenKind::RBracket, "`]`");
                    let span = expr.span.merge(rbrack);
                    expr = Expr {
                        kind: ExprKind::Index {
                            base: Box::new(expr),
                            index: Box::new(index),
                        },
                        span,
                    };
                }
                TokenKind::Question => {
                    let qspan = self.bump().span;
                    let span = expr.span.merge(qspan);
                    expr = Expr {
                        kind: ExprKind::Try(Box::new(expr)),
                        span,
                    };
                }
                TokenKind::Bang => {
                    let bspan = self.bump().span;
                    let span = expr.span.merge(bspan);
                    expr = Expr {
                        kind: ExprKind::Unwrap(Box::new(expr)),
                        span,
                    };
                }
                TokenKind::Catch => {
                    self.bump();
                    if self.at(&TokenKind::LBrace) {
                        let block = self.parse_block();
                        let span = expr.span.merge(block.span);
                        expr = Expr {
                            kind: ExprKind::Catch {
                                expr: Box::new(expr),
                                binding: None,
                                handler: CatchHandler::Block(block),
                            },
                            span,
                        };
                    } else {
                        self.expect(&TokenKind::Pipe, "`|`");
                        let (binding, _) = self.expect_ident("error binding");
                        self.expect(&TokenKind::Pipe, "`|`");
                        let handler_expr = self.parse_expr();
                        let span = expr.span.merge(handler_expr.span);
                        expr = Expr {
                            kind: ExprKind::Catch {
                                expr: Box::new(expr),
                                binding: Some(binding),
                                handler: CatchHandler::Expr(Box::new(handler_expr)),
                            },
                            span,
                        };
                    }
                }
                TokenKind::LParen => {
                    let (mut args, mut end_span) = self.parse_call_args();
                    if self.allow_struct_lit
                        && self.looks_like_brace_closure()
                        && !self.has_newline_between(end_span, self.peek().span)
                    {
                        let cl = self.parse_brace_closure();
                        end_span = cl.span;
                        args.push(CallArg {
                            name: None,
                            span: cl.span,
                            value: cl,
                        });
                    }
                    let span = expr.span.merge(end_span);
                    expr = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(expr),
                            type_args: Vec::new(),
                            args,
                        },
                        span,
                    };
                }
                TokenKind::LBrace => {
                    let cl = self.parse_brace_closure();
                    let span = expr.span.merge(cl.span);
                    expr = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(expr),
                            type_args: Vec::new(),
                            args: vec![CallArg {
                                name: None,
                                span: cl.span,
                                value: cl,
                            }],
                        },
                        span,
                    };
                }
                _ => break,
            }
        }

        for _ in 0..entered {
            self.leave_depth();
        }
        expr
    }

    fn parse_primary(&mut self) -> Expr {
        if matches!(self.peek().kind, TokenKind::If) {
            return self.parse_if_expr();
        }
        if matches!(self.peek().kind, TokenKind::LBrace) {
            let start_span = self.peek().span;
            if self.looks_like_brace_closure() {
                return self.parse_brace_closure();
            }
            if self.looks_like_record_lit() {
                self.bump();
                let mut fields = Vec::new();
                while !self.at(&TokenKind::RBrace) && !self.at_eof() {
                    let before = self.pos;
                    let (fname, _) = self.expect_ident("record field name");
                    self.expect(&TokenKind::Colon, "`:`");
                    let val = self.parse_expr();
                    fields.push((fname, val));
                    self.eat(&TokenKind::Comma);
                    if self.pos == before {
                        self.bump();
                    }
                }
                let end = self.expect(&TokenKind::RBrace, "`}`");
                return Expr {
                    kind: ExprKind::Record(fields),
                    span: start_span.merge(end),
                };
            }
            let block = self.parse_block();
            let span = block.span;
            return Expr {
                kind: ExprKind::Block(block),
                span,
            };
        }
        let tok = self.bump();
        match tok.kind {
            TokenKind::Int(v) => Expr {
                kind: ExprKind::Int(v),
                span: tok.span,
            },
            TokenKind::Float(v) => Expr {
                kind: ExprKind::Float(v),
                span: tok.span,
            },
            TokenKind::Str(s) => Expr {
                kind: ExprKind::Str(s),
                span: tok.span,
            },
            TokenKind::FStr(raw) => {
                let parts = self.parse_fstr_parts(&raw, tok.span);
                Expr {
                    kind: ExprKind::FStr(parts),
                    span: tok.span,
                }
            }
            TokenKind::True => Expr {
                kind: ExprKind::Bool(true),
                span: tok.span,
            },
            TokenKind::False => Expr {
                kind: ExprKind::Bool(false),
                span: tok.span,
            },
            TokenKind::Null => Expr {
                kind: ExprKind::Null,
                span: tok.span,
            },
            TokenKind::Continue => Expr {
                kind: ExprKind::Continue,
                span: tok.span,
            },
            TokenKind::Break => Expr {
                kind: ExprKind::Break,
                span: tok.span,
            },
            // Zero-arg closure `|| ...`
            TokenKind::PipePipe => {
                let (body, end) = if self.at(&TokenKind::LBrace) {
                    let b = self.parse_block();
                    let s = b.span;
                    (ClosureBody::Block(b), s)
                } else {
                    let e = self.parse_expr();
                    let s = e.span;
                    (ClosureBody::Expr(Box::new(e)), s)
                };
                Expr {
                    kind: ExprKind::Closure {
                        params: Vec::new(),
                        body,
                    },
                    span: tok.span.merge(end),
                }
            }
            // Closure `|a, b| ...`
            TokenKind::Pipe => {
                let mut params = Vec::new();
                while !self.at(&TokenKind::Pipe) && !self.at_eof() {
                    let (p, _) = self.expect_ident("closure parameter");
                    params.push(p);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::Pipe, "`|`");
                let (body, end) = if self.at(&TokenKind::LBrace) {
                    let b = self.parse_block();
                    let s = b.span;
                    (ClosureBody::Block(b), s)
                } else {
                    let e = self.parse_expr();
                    let s = e.span;
                    (ClosureBody::Expr(Box::new(e)), s)
                };
                Expr {
                    kind: ExprKind::Closure { params, body },
                    span: tok.span.merge(end),
                }
            }
            // Column projection `.px`, `.symbol`, etc.
            TokenKind::Dot => {
                let (col, cspan) = self.expect_ident("column name");
                Expr {
                    kind: ExprKind::ColumnRef(col),
                    span: tok.span.merge(cspan),
                }
            }
            // Parenthesized or tuple expression
            TokenKind::LParen => {
                if self.at(&TokenKind::RParen) {
                    let end = self.bump().span;
                    return Expr {
                        kind: ExprKind::Tuple(Vec::new()),
                        span: tok.span.merge(end),
                    };
                }
                let first = self.parse_expr();
                if self.eat(&TokenKind::Comma) {
                    let mut elems = vec![first];
                    while !self.at(&TokenKind::RParen) && !self.at_eof() {
                        elems.push(self.parse_expr());
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    let end = self.expect(&TokenKind::RParen, "`)`");
                    Expr {
                        kind: ExprKind::Tuple(elems),
                        span: tok.span.merge(end),
                    }
                } else {
                    let end = self.expect(&TokenKind::RParen, "`)`");
                    Expr {
                        kind: first.kind,
                        span: tok.span.merge(end),
                    }
                }
            }
            // Array literal `[a, b, c]`
            TokenKind::LBracket => {
                let mut elems = Vec::new();
                while !self.at(&TokenKind::RBracket) && !self.at_eof() {
                    elems.push(self.parse_expr());
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RBracket, "`]`");
                Expr {
                    kind: ExprKind::Array(elems),
                    span: tok.span.merge(end),
                }
            }
            TokenKind::Match => {
                let scrutinee = self.parse_expr_no_struct();
                let (arms, end) = self.parse_match_arms();
                Expr {
                    kind: ExprKind::Match {
                        scrutinee: Box::new(scrutinee),
                        arms,
                    },
                    span: tok.span.merge(end),
                }
            }
            TokenKind::Ident(name) => {
                // Macro call: `embed_file!("path")`
                if self.at(&TokenKind::Bang) && matches!(self.peek_at(1).kind, TokenKind::LParen) {
                    self.bump();
                    let (args, rparen) = self.parse_call_args();
                    return Expr {
                        kind: ExprKind::MacroCall { name, args },
                        span: tok.span.merge(rparen),
                    };
                }
                // Generic call: `foo<T>(args)`
                if self.looks_like_generic_call_args() {
                    let type_args = self.parse_type_arg_list();
                    let (args, rparen) = self.parse_call_args();
                    return Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Ident(name),
                                span: tok.span,
                            }),
                            type_args,
                            args,
                        },
                        span: tok.span.merge(rparen),
                    };
                }
                // Struct literal: `VolResult { realized_vol: vol, ... }`
                if self.allow_struct_lit
                    && self.at(&TokenKind::LBrace)
                    && self.looks_like_record_lit()
                {
                    self.bump();
                    let mut fields = Vec::new();
                    while !self.at(&TokenKind::RBrace) && !self.at_eof() {
                        let before = self.pos;
                        let (fname, _) = self.expect_ident("struct field name");
                        self.expect(&TokenKind::Colon, "`:`");
                        let val = self.parse_expr();
                        fields.push((fname, val));
                        self.eat(&TokenKind::Comma);
                        if self.pos == before {
                            self.bump();
                        }
                    }
                    let end = self.expect(&TokenKind::RBrace, "`}`");
                    return Expr {
                        kind: ExprKind::StructLit { name, fields },
                        span: tok.span.merge(end),
                    };
                }
                Expr {
                    kind: ExprKind::Ident(name),
                    span: tok.span,
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0109",
                    Category::Syntax,
                    format!("expected expression, found {:?}", tok.kind),
                    tok.span,
                ));
                Expr {
                    kind: ExprKind::Null,
                    span: Span::new(self.file, tok.span.start, tok.span.end),
                }
            }
        }
    }

    fn has_newline_between(&self, prev: Span, next: Span) -> bool {
        let start = (prev.end as usize).min(self.src.len());
        let end = (next.start as usize).min(self.src.len());
        start <= end && self.src.as_bytes()[start..end].contains(&b'\n')
    }

    fn looks_like_let_pattern(&self) -> bool {
        match &self.peek().kind {
            TokenKind::Ident(s) => {
                matches!(
                    self.peek_at(1).kind,
                    TokenKind::LParen | TokenKind::ColonColon | TokenKind::Dot
                ) || (s == "None" && matches!(self.peek_at(1).kind, TokenKind::Eq))
            }
            _ => false,
        }
    }

    fn looks_like_brace_closure(&self) -> bool {
        if !self.at(&TokenKind::LBrace) {
            return false;
        }
        // `{ => expr }`
        if matches!(self.peek_at(1).kind, TokenKind::FatArrow) {
            return true;
        }
        // `{ x => ... }` or `{ x, y => ... }`
        let mut idx = self.pos + 1;
        let mut saw_param = false;
        while let Some(tok) = self.tokens.get(idx) {
            match &tok.kind {
                TokenKind::Ident(_) => {
                    saw_param = true;
                    idx += 1;
                    match self.tokens.get(idx).map(|t| &t.kind) {
                        Some(TokenKind::FatArrow) => return true,
                        Some(TokenKind::Comma) => idx += 1,
                        _ => return false,
                    }
                }
                TokenKind::FatArrow if saw_param => return true,
                _ => return false,
            }
        }
        false
    }

    fn parse_brace_closure(&mut self) -> Expr {
        let lbrace = self.expect(&TokenKind::LBrace, "`{`");
        let mut params = Vec::new();
        while !self.at(&TokenKind::FatArrow) && !self.at_eof() {
            let (p, _) = self.expect_ident("closure parameter");
            params.push(p);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::FatArrow, "`=>`");
        let mut stmts = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at_eof() {
            let before = self.pos;
            stmts.push(self.parse_stmt());
            self.eat(&TokenKind::Semi);
            if self.pos == before {
                self.bump();
            }
        }
        let rbrace = self.expect(&TokenKind::RBrace, "`}`");
        let span = lbrace.merge(rbrace);
        let body = if stmts.len() == 1 && matches!(stmts[0].kind, StmtKind::Expr(_)) {
            if let StmtKind::Expr(e) = stmts.remove(0).kind {
                ClosureBody::Expr(Box::new(e))
            } else {
                unreachable!()
            }
        } else {
            ClosureBody::Block(Block { stmts, span })
        };
        Expr {
            kind: ExprKind::Closure { params, body },
            span,
        }
    }

    fn looks_like_record_lit(&self) -> bool {
        if !self.at(&TokenKind::LBrace) {
            return false;
        }
        matches!(
            (&self.peek_at(1).kind, &self.peek_at(2).kind),
            (TokenKind::RBrace, _) | (TokenKind::Ident(_), TokenKind::Colon)
        )
    }

    /// Speculative lookahead: `< TypeArgs > (` with balanced angle brackets.
    fn looks_like_generic_call_args(&self) -> bool {
        if !self.at(&TokenKind::Lt) {
            return false;
        }
        let mut depth = 0i32;
        let mut brace_depth = 0i32;
        let mut idx = self.pos;
        while let Some(tok) = self.tokens.get(idx) {
            match tok.kind {
                TokenKind::Lt => depth += 1,
                TokenKind::Gt => {
                    depth -= 1;
                    if depth == 0 && brace_depth == 0 {
                        return matches!(
                            self.tokens.get(idx + 1).map(|t| &t.kind),
                            Some(TokenKind::LParen)
                        );
                    }
                }
                TokenKind::LBrace => brace_depth += 1,
                TokenKind::RBrace => brace_depth -= 1,
                TokenKind::Ident(_)
                | TokenKind::Comma
                | TokenKind::Colon
                | TokenKind::Question
                | TokenKind::LParen
                | TokenKind::RParen => {}
                _ => return false,
            }
            idx += 1;
        }
        false
    }

    fn parse_type_arg_list(&mut self) -> Vec<TypeExpr> {
        self.expect(&TokenKind::Lt, "`<`");
        let mut args = Vec::new();
        while !self.at(&TokenKind::Gt) && !self.at_eof() {
            args.push(self.parse_type());
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::Gt, "`>`");
        args
    }

    fn parse_call_args(&mut self) -> (Vec<CallArg>, Span) {
        self.expect(&TokenKind::LParen, "`(`");
        let mut args = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.at_eof() {
            let astart = self.peek().span;
            let (name, value) = if matches!(self.peek().kind, TokenKind::Ident(_))
                && matches!(self.peek_at(1).kind, TokenKind::Colon)
            {
                let (aname, _) = self.expect_ident("argument name");
                self.bump(); // `:`
                (Some(aname), self.parse_expr())
            } else {
                (None, self.parse_expr())
            };
            let aend = value.span;
            args.push(CallArg {
                name,
                value,
                span: astart.merge(aend),
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let rparen = self.expect(&TokenKind::RParen, "`)`");
        (args, rparen)
    }

    fn parse_fstr_parts(&mut self, raw: &str, span: Span) -> Vec<FStrPart> {
        let mut parts = Vec::new();
        let mut lit = String::new();
        let chars: Vec<char> = raw.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            match chars[i] {
                '{' if i + 1 < chars.len() && chars[i + 1] == '{' => {
                    lit.push('{');
                    i += 2;
                }
                '}' if i + 1 < chars.len() && chars[i + 1] == '}' => {
                    lit.push('}');
                    i += 2;
                }
                '{' => {
                    if !lit.is_empty() {
                        parts.push(FStrPart::Literal(std::mem::take(&mut lit)));
                    }
                    i += 1;
                    let expr_char_start = i;
                    let mut depth = 1usize;
                    // `usize::MAX` = plain nested `"..."`, `d` = nested `f"..."` started at brace depth `d`.
                    let mut str_stack: Vec<usize> = Vec::new();
                    let mut esc = false;
                    let mut expr_src = String::new();
                    while i < chars.len() && depth > 0 {
                        let ch = chars[i];
                        let top = str_stack.last().copied();
                        if top == Some(usize::MAX) {
                            expr_src.push(ch);
                            if esc {
                                esc = false;
                            } else if ch == '\\' {
                                esc = true;
                            } else if ch == '"' {
                                str_stack.pop();
                            }
                        } else if let Some(d) = top
                            && d == depth
                        {
                            if esc {
                                expr_src.push(ch);
                                esc = false;
                            } else if ch == '\\' {
                                expr_src.push(ch);
                                esc = true;
                            } else if ch == '"' {
                                expr_src.push('"');
                                str_stack.pop();
                            } else if ch == '{' {
                                if i + 1 < chars.len() && chars[i + 1] == '{' {
                                    expr_src.push_str("{{");
                                    i += 2;
                                    continue;
                                }
                                depth += 1;
                                expr_src.push('{');
                            } else if ch == '}' {
                                if i + 1 < chars.len() && chars[i + 1] == '}' {
                                    expr_src.push_str("}}");
                                    i += 2;
                                    continue;
                                }
                                expr_src.push('}');
                            } else {
                                expr_src.push(ch);
                            }
                        } else {
                            match ch {
                                'f' if i + 1 < chars.len() && chars[i + 1] == '"' => {
                                    str_stack.push(depth);
                                    expr_src.push_str("f\"");
                                    i += 2;
                                    continue;
                                }
                                '"' => {
                                    str_stack.push(usize::MAX);
                                    expr_src.push('"');
                                }
                                '{' => {
                                    depth += 1;
                                    expr_src.push('{');
                                }
                                '}' => {
                                    depth -= 1;
                                    if depth > 0 {
                                        expr_src.push('}');
                                    }
                                }
                                c => expr_src.push(c),
                            }
                        }
                        i += 1;
                    }
                    if depth != 0 {
                        self.diags.push(Diagnostic::error(
                            "E0112",
                            Category::Syntax,
                            "unclosed `{` in interpolated string `f\"...\"`",
                            span,
                        ));
                    } else if !expr_src.trim().is_empty() {
                        // Split optional Python/Rust format spec (`{expr:spec}`), ignoring `::` paths and nested brackets/strings.
                        let (expr_part, fmt_spec) = split_fstr_format_spec(&expr_src);
                        // Approximate base offset inside the enclosing f-string literal (`f"` = 2 bytes)
                        let base_off = span
                            .start
                            .saturating_add(2)
                            .saturating_add(expr_char_start as u32)
                            .min(span.end);
                        let mut sub_diags = DiagBag::new();
                        let mut lexed = lex(self.file, expr_part, &mut sub_diags);
                        for tok in &mut lexed.tokens {
                            tok.span.start = tok.span.start.saturating_add(base_off).min(span.end);
                            tok.span.end = tok.span.end.saturating_add(base_off).min(span.end);
                        }
                        let mut sub = Parser {
                            file: self.file,
                            src: expr_part,
                            tokens: lexed.tokens,
                            pos: 0,
                            diags: &mut sub_diags,
                            allow_struct_lit: true,
                            depth: self.depth + 1,
                            depth_exceeded: self.depth_exceeded,
                        };
                        let e = sub.parse_expr();
                        self.depth_exceeded = sub.depth_exceeded;
                        // Rebase any diagnostics emitted by the sub-lexer (which had 0-based spans)
                        for d in sub_diags.items() {
                            let mut d = d.clone();
                            if d.primary_span.start < span.start {
                                d.primary_span.start =
                                    d.primary_span.start.saturating_add(base_off).min(span.end);
                                d.primary_span.end =
                                    d.primary_span.end.saturating_add(base_off).min(span.end);
                            }
                            self.diags.push(d);
                        }
                        if let Some(spec) = fmt_spec {
                            parts.push(FStrPart::Formatted(Box::new(e), spec.to_string()));
                        } else {
                            parts.push(FStrPart::Expr(Box::new(e)));
                        }
                    }
                }
                c => {
                    lit.push(c);
                    i += 1;
                }
            }
        }
        if !lit.is_empty() || parts.is_empty() {
            parts.push(FStrPart::Literal(lit));
        }
        parts
    }
}

fn split_fstr_format_spec(raw: &str) -> (&str, Option<&str>) {
    let bytes = raw.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut str_stack: Vec<usize> = Vec::new();
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let top = str_stack.last().copied();
        if top == Some(usize::MAX) {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                str_stack.pop();
            }
            i += 1;
            continue;
        }
        if let Some(d) = top
            && d == brace
        {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                str_stack.pop();
            } else if b == b'{' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    i += 2;
                    continue;
                }
                brace += 1;
            } else if b == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        match b {
            b'f' if i + 1 < bytes.len() && bytes[i + 1] == b'"' => {
                str_stack.push(brace);
                i += 2;
                continue;
            }
            b'"' => str_stack.push(usize::MAX),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b':' if paren == 0 && bracket == 0 && brace == 0 => {
                // Skip `::` module/enum path separators!
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    i += 2;
                    continue;
                }
                let lhs = raw[..i].trim_end();
                let rhs = &raw[i + 1..];
                if !lhs.is_empty() && !rhs.is_empty() {
                    return (lhs, Some(rhs));
                }
            }
            _ => {}
        }
        i += 1;
    }
    (raw, None)
}

fn pattern_span(pat: &Pattern) -> Span {
    match pat {
        Pattern::Wildcard(s)
        | Pattern::Ident(_, s)
        | Pattern::Int(_, s)
        | Pattern::Str(_, s)
        | Pattern::Bool(_, s)
        | Pattern::Null(s)
        | Pattern::Variant { span: s, .. } => *s,
    }
}

fn collect_pattern_idents(pat: &Pattern, out: &mut Vec<(String, Span)>) {
    match pat {
        Pattern::Ident(name, sp) => out.push((name.clone(), *sp)),
        Pattern::Variant { args, .. } => {
            for a in args {
                collect_pattern_idents(a, out);
            }
        }
        _ => {}
    }
}

fn is_desugared_is_expr(expr: &Expr) -> bool {
    if let ExprKind::Match { arms, .. } = &expr.kind
        && arms.len() == 2
        && arms[0].guard.is_none()
        && matches!(
            &arms[0].body,
            MatchArmBody::Expr(Expr {
                kind: ExprKind::Bool(true),
                ..
            })
        )
        && matches!(arms[1].pattern, Pattern::Wildcard(_))
        && matches!(
            &arms[1].body,
            MatchArmBody::Expr(Expr {
                kind: ExprKind::Bool(false),
                ..
            })
        )
    {
        return true;
    }
    false
}

fn try_split_is_pattern(cond: Expr) -> Result<(Expr, Pattern, Option<Expr>), Expr> {
    if is_desugared_is_expr(&cond) {
        if let ExprKind::Match {
            scrutinee,
            mut arms,
        } = cond.kind
        {
            return Ok((*scrutinee, arms.remove(0).pattern, None));
        }
        unreachable!()
    }
    if let ExprKind::Binary {
        op: BinaryOp::And,
        ref lhs,
        ..
    } = cond.kind
        && is_desugared_is_expr(lhs)
    {
        if let ExprKind::Binary { lhs, rhs, .. } = cond.kind
            && let ExprKind::Match {
                scrutinee,
                mut arms,
            } = lhs.kind
        {
            return Ok((*scrutinee, arms.remove(0).pattern, Some(*rhs)));
        }
        unreachable!()
    }
    Err(cond)
}

fn infix_binding_power(kind: &TokenKind) -> Option<(BinaryOp, u8, u8)> {
    Some(match kind {
        TokenKind::PipePipe => (BinaryOp::Or, 1, 2),
        TokenKind::AmpAmp => (BinaryOp::And, 3, 4),
        TokenKind::EqEq => (BinaryOp::Eq, 5, 6),
        TokenKind::BangEq => (BinaryOp::Ne, 5, 6),
        TokenKind::Lt => (BinaryOp::Lt, 5, 6),
        TokenKind::LtEq => (BinaryOp::Le, 5, 6),
        TokenKind::Gt => (BinaryOp::Gt, 5, 6),
        TokenKind::GtEq => (BinaryOp::Ge, 5, 6),
        // 7..8 reserved for `..` / `..=`
        TokenKind::QuestionQuestion => (BinaryOp::Coalesce, 10, 9),
        TokenKind::Pipe => (BinaryOp::BitOr, 11, 12),
        TokenKind::Caret => (BinaryOp::BitXor, 13, 14),
        TokenKind::Amp => (BinaryOp::BitAnd, 15, 16),
        TokenKind::Shl => (BinaryOp::Shl, 17, 18),
        TokenKind::Shr => (BinaryOp::Shr, 17, 18),
        TokenKind::Plus => (BinaryOp::Add, 19, 20),
        TokenKind::Minus => (BinaryOp::Sub, 19, 20),
        TokenKind::Star => (BinaryOp::Mul, 21, 22),
        TokenKind::Slash => (BinaryOp::Div, 21, 22),
        TokenKind::Percent => (BinaryOp::Rem, 21, 22),
        _ => return None,
    })
}
