#![forbid(unsafe_code)]

use tektite_span::Span;

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Keywords
    Pub,
    Fn,
    Const,
    Struct,
    Linear,
    BitStruct,
    Enum,
    Type,
    Effect,
    Trait,
    Impl,
    Extern,
    Import,
    As,
    Test,
    Bench,
    Needs,
    Where,
    Let,
    Var,
    Return,
    Defer,
    With,
    Trusted,
    Par,
    For,
    In,
    While,
    If,
    Else,
    Match,
    Inout,
    Sink,
    Catch,
    Continue,
    Break,
    True,
    False,
    Null,

    // Literals & Identifiers
    Ident(String),
    Int(i128),
    Float(f64),
    Str(String),
    FStr(String),

    // Delimiters
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,

    // Punctuation & Operators
    Hash,
    Comma,
    Colon,
    ColonColon,
    Semi,
    Dot,
    DotDot,
    DotDotEq,
    Arrow,            // ->
    FatArrow,         // =>
    Question,         // ?
    QuestionQuestion, // ??
    Bang,             // !
    Eq,               // =
    EqEq,             // ==
    BangEq,           // !=
    Lt,               // <
    LtEq,             // <=
    Gt,               // >
    GtEq,             // >=
    Plus,             // +
    PlusEq,           // +=
    Minus,            // -
    MinusEq,          // -=
    Star,             // *
    StarEq,           // *=
    Slash,            // /
    SlashEq,          // /=
    Percent,          // %
    Amp,              // &
    AmpAmp,           // &&
    Pipe,             // |
    PipePipe,         // ||
    Caret,            // ^
    Shl,              // <<
    Shr,              // >>

    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

impl Token {
    #[must_use]
    pub const fn new(kind: TokenKind, span: Span) -> Self {
        Self { kind, span }
    }
}
