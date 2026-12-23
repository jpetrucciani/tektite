/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

const PREC = {
  ASSIGN: 1,
  CATCH: 2,
  RANGE: 3,
  OR: 4,
  AND: 5,
  BITOR: 6,
  BITXOR: 7,
  BITAND: 8,
  EQUALITY: 9,
  COMPARE: 10,
  SHIFT: 11,
  ADD: 12,
  MUL: 13,
  UNARY: 14,
  POSTFIX: 15,
};

module.exports = grammar({
  name: "tektite",

  extras: ($) => [/\s/, $.line_comment, $.block_comment],

  word: ($) => $.identifier,

  conflicts: ($) => [
    [$.primary_expression, $.struct_literal],
    [$.type_identifier, $.path_expression],
  ],

  rules: {
    source_file: ($) =>
      seq(optional($.shebang), repeat($._item)),

    shebang: (_) => token(seq("#!", /[^\r\n]*/)),

    line_comment: (_) => token(seq("//", /[^\r\n]*/)),

    block_comment: (_) =>
      token(seq("/*", /[^*]*\*+([^/*][^*]*\*+)*/, "/")),

    // ---------- Top-Level Items ----------

    _item: ($) =>
      choice(
        $.import_declaration,
        $.const_declaration,
        $.function_declaration,
        $.extern_function_declaration,
        $.struct_declaration,
        $.bitstruct_declaration,
        $.enum_declaration,
        $.type_alias_declaration,
        $.effect_declaration,
        $.trait_declaration,
        $.impl_declaration,
        $.test_declaration,
        $.bench_declaration
      ),

    visibility: (_) => "pub",

    attribute: ($) =>
      choice(
        "total",
        seq(
          field(
            "name",
            choice("derive", "endian", "export", "repr", "cmd", "budget")
          ),
          "(",
          optional(commaSep1($._expression)),
          ")"
        )
      ),

    _item_prefix: ($) => repeat1(choice($.visibility, $.attribute)),

    import_declaration: ($) =>
      seq(
        optional($.visibility),
        "import",
        field("path", $.scoped_identifier),
        optional(seq("as", field("alias", $.identifier))),
        optional(";")
      ),

    const_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "const",
        field("name", $.identifier),
        ":",
        field("type", $._type),
        "=",
        field("value", $._expression),
        optional(";")
      ),

    function_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "fn",
        field("name", $.identifier),
        optional($.type_parameters),
        field("parameters", $.parameter_list),
        optional(seq("->", field("return_type", $._type))),
        optional(seq("!", field("error_type", $._type))),
        repeat($._fn_clause),
        field("body", $.block)
      ),

    extern_function_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "extern",
        optional($.string_literal),
        "fn",
        field("name", $.identifier),
        field("parameters", $.parameter_list),
        optional(seq("->", field("return_type", $._type))),
        repeat($._fn_clause),
        optional(";")
      ),

    _fn_clause: ($) =>
      choice(
        $.needs_clause,
        $.where_clause,
        $.ensures_clause,
        $.decreases_clause
      ),

    needs_clause: ($) =>
      seq(
        "needs",
        choice(
          seq("{", commaSep($.identifier), "}"),
          seq("[", commaSep($.identifier), "]")
        )
      ),

    where_clause: ($) => seq("where", commaSep1($._expression)),

    ensures_clause: ($) => seq("ensures", $._expression),

    decreases_clause: ($) => seq("decreases", $._expression),

    invariant_clause: ($) => seq("invariant", $._expression),

    requires_clause: ($) => seq("requires", "(", $._expression, ")"),

    struct_declaration: ($) =>
      seq(
        optional($._item_prefix),
        optional("linear"),
        "struct",
        field("name", $.identifier),
        optional($.type_parameters),
        field("body", $.field_declaration_list)
      ),

    bitstruct_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "bitstruct",
        field("name", $.identifier),
        field("body", $.field_declaration_list)
      ),

    field_declaration_list: ($) =>
      seq("{", repeat(seq($.field_declaration, optional(","))), "}"),

    field_declaration: ($) =>
      seq(
        optional($.visibility),
        field("name", $.identifier),
        ":",
        field("type", $._type)
      ),

    enum_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "enum",
        field("name", $.identifier),
        optional($.type_parameters),
        "{",
        repeat(seq($.enum_variant, optional(","))),
        "}"
      ),

    enum_variant: ($) =>
      seq(
        field("name", $.identifier),
        optional(choice(
          seq("(", commaSep($._type), ")"),
          $.field_declaration_list
        ))
      ),

    type_alias_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "type",
        field("name", $.identifier),
        optional($.type_parameters),
        "=",
        field("type", $._type),
        optional($.where_clause),
        optional(";")
      ),

    effect_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "effect",
        field("name", $.identifier),
        "{",
        repeat($.effect_operation),
        "}"
      ),

    effect_operation: ($) =>
      seq(
        "fn",
        field("name", $.identifier),
        field("parameters", $.parameter_list),
        optional(seq("->", field("return_type", $._type))),
        optional(seq("!", field("error_type", $._type))),
        optional(";")
      ),

    trait_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "trait",
        field("name", $.identifier),
        optional($.type_parameters),
        "{",
        repeat(choice($.function_declaration, $.effect_operation)),
        "}"
      ),

    impl_declaration: ($) =>
      seq(
        optional($._item_prefix),
        "impl",
        optional($.type_parameters),
        field("target", $._type),
        optional(seq("for", field("for_type", $._type))),
        "{",
        repeat($.function_declaration),
        "}"
      ),

    test_declaration: ($) =>
      seq(
        "test",
        field("name", $.string_literal),
        optional($.needs_clause),
        field("body", $.block)
      ),

    bench_declaration: ($) =>
      seq(
        "bench",
        field("name", $.string_literal),
        optional($.needs_clause),
        field("body", $.block)
      ),

    // ---------- Parameters & Types ----------

    type_parameters: ($) => seq("<", commaSep1($.identifier), ">"),

    parameter_list: ($) => seq("(", commaSep($.parameter), ")"),

    parameter: ($) =>
      seq(
        optional(choice("inout", "sink")),
        field("name", $.identifier),
        optional(seq(":", field("type", $._type)))
      ),

    _type: ($) =>
      choice(
        $.primitive_type,
        $.generic_type,
        $.array_type,
        $.unit_type,
        $.type_identifier
      ),

    primitive_type: (_) =>
      choice(
        "i8",
        "i16",
        "i32",
        "i64",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "usize",
        "f32",
        "f64",
        "bool",
        "Str",
        "Path",
        "Bytes",
        "ByteBuf",
        "IntArr",
        "StrMap",
        "StrVec"
      ),

    type_identifier: ($) => alias($.identifier, $.type_name),

    generic_type: ($) =>
      seq(
        field("name", choice($.primitive_type, $.type_identifier)),
        "<",
        commaSep1($._type),
        ">"
      ),

    array_type: ($) => seq("[", $._type, ";", $._expression, "]"),

    unit_type: (_) => seq("(", ")"),

    // ---------- Statements ----------

    block: ($) => seq("{", repeat($._statement), "}"),

    _statement: ($) =>
      choice(
        $.let_statement,
        $.return_statement,
        $.defer_statement,
        $.if_statement,
        $.while_statement,
        $.for_statement,
        $.match_statement,
        $.trusted_block,
        $.with_statement,
        $.break_statement,
        $.continue_statement,
        $.expression_statement
      ),

    let_statement: ($) =>
      seq(
        choice("let", "var"),
        field("name", $.identifier),
        optional(seq(":", field("type", $._type))),
        "=",
        field("value", $._expression),
        optional(";")
      ),

    return_statement: ($) =>
      prec.right(seq("return", optional($._expression), optional(";"))),

    defer_statement: ($) =>
      seq("defer", choice($.block, seq($._expression, optional(";")))),

    if_statement: ($) =>
      seq(
        "if",
        field("condition", $._expression),
        field("consequence", $.block),
        optional(
          seq("else", field("alternative", choice($.if_statement, $.block)))
        )
      ),

    while_statement: ($) =>
      seq(
        "while",
        field("condition", $._expression),
        repeat(choice($.invariant_clause, $.decreases_clause)),
        field("body", $.block)
      ),

    for_statement: ($) =>
      seq(
        optional("par"),
        "for",
        field("pattern", $.identifier),
        "in",
        field("iterator", $._expression),
        repeat(choice($.invariant_clause, $.decreases_clause)),
        field("body", $.block)
      ),

    match_statement: ($) =>
      seq(
        "match",
        field("value", $._expression),
        "{",
        repeat($.match_arm),
        "}"
      ),

    match_arm: ($) =>
      seq(
        field("pattern", $._expression),
        "=>",
        field("body", choice($.block, $._expression)),
        optional(",")
      ),

    trusted_block: ($) =>
      seq("trusted", optional($.requires_clause), field("body", $.block)),

    with_statement: ($) =>
      seq("with", $._expression, field("body", $.block)),

    break_statement: (_) => seq("break", optional(";")),

    continue_statement: (_) => seq("continue", optional(";")),

    expression_statement: ($) => seq($._expression, optional(";")),

    // ---------- Expressions ----------

    _expression: ($) =>
      choice(
        $.assignment_expression,
        $.binary_expression,
        $.unary_expression,
        $.range_expression,
        $.catch_expression,
        $.closure_expression,
        $.call_expression,
        $.field_expression,
        $.index_expression,
        $.try_expression,
        $.struct_literal,
        $.primary_expression
      ),

    primary_expression: ($) =>
      choice(
        $.identifier,
        $.path_expression,
        $.integer_literal,
        $.float_literal,
        $.string_literal,
        $.fstring_literal,
        $.boolean_literal,
        $.null_literal,
        $.array_literal,
        $.parenthesized_expression
      ),

    assignment_expression: ($) =>
      prec.right(
        PREC.ASSIGN,
        seq(
          field("left", $._expression),
          field("operator", choice("=", "+=", "-=", "*=", "/=")),
          field("right", $._expression)
        )
      ),

    catch_expression: ($) =>
      prec.left(
        PREC.CATCH,
        seq($._expression, "catch", choice($.block, $._expression))
      ),

    range_expression: ($) =>
      prec.left(
        PREC.RANGE,
        seq($._expression, choice("..", "..="), $._expression)
      ),

    binary_expression: ($) =>
      choice(
        ...[
          ["||", PREC.OR],
          ["&&", PREC.AND],
          ["??", PREC.OR],
          ["|", PREC.BITOR],
          ["^", PREC.BITXOR],
          ["&", PREC.BITAND],
          ["==", PREC.EQUALITY],
          ["!=", PREC.EQUALITY],
          ["<", PREC.COMPARE],
          ["<=", PREC.COMPARE],
          [">", PREC.COMPARE],
          [">=", PREC.COMPARE],
          ["<<", PREC.SHIFT],
          [">>", PREC.SHIFT],
          ["+", PREC.ADD],
          ["-", PREC.ADD],
          ["*", PREC.MUL],
          ["/", PREC.MUL],
          ["%", PREC.MUL],
        ].map(([op, p]) =>
          prec.left(
            /** @type {number} */ (p),
            seq(
              field("left", $._expression),
              field("operator", /** @type {string} */ (op)),
              field("right", $._expression)
            )
          )
        )
      ),

    unary_expression: ($) =>
      prec(
        PREC.UNARY,
        seq(
          field("operator", choice("-", "!", "inout", "sink")),
          field("operand", $._expression)
        )
      ),

    closure_expression: ($) =>
      seq(
        "|",
        commaSep($.parameter),
        "|",
        choice($.block, $._expression)
      ),

    call_expression: ($) =>
      prec(
        PREC.POSTFIX,
        seq(
          field("function", $._expression),
          "(",
          commaSep($._expression),
          ")"
        )
      ),

    field_expression: ($) =>
      prec(
        PREC.POSTFIX,
        seq(field("value", $._expression), ".", field("field", $.identifier))
      ),

    index_expression: ($) =>
      prec(
        PREC.POSTFIX,
        seq(field("value", $._expression), "[", field("index", $._expression), "]")
      ),

    try_expression: ($) => prec(PREC.POSTFIX, seq($._expression, "?")),

    struct_literal: ($) =>
      prec(
        -1,
        seq(
          field("name", choice($.identifier, $.scoped_identifier)),
          "{",
          commaSep($.field_initializer),
          "}"
        )
      ),

    field_initializer: ($) =>
      seq(field("name", $.identifier), ":", field("value", $._expression)),

    array_literal: ($) => seq("[", commaSep($._expression), "]"),

    parenthesized_expression: ($) => seq("(", $._expression, ")"),

    scoped_identifier: ($) =>
      seq($.identifier, repeat1(seq("::", $.identifier))),

    path_expression: ($) => $.scoped_identifier,

    // ---------- Literals & Identifiers ----------

    identifier: (_) => /[a-zA-Z_][a-zA-Z0-9_]*/,

    integer_literal: (_) =>
      token(
        choice(
          /0[xX][0-9a-fA-F_]+/,
          /0[bB][01_]+/,
          /[0-9][0-9_]*/
        )
      ),

    float_literal: (_) =>
      token(
        /[0-9][0-9_]*(\.[0-9][0-9_]*([eE][+-]?[0-9_]+)?|[eE][+-]?[0-9_]+)/
      ),

    string_literal: ($) =>
      seq(
        '"',
        repeat(choice($.escape_sequence, token.immediate(prec(1, /[^"\\]+/)))),
        '"'
      ),

    fstring_literal: ($) =>
      seq(
        'f"',
        repeat(
          choice(
            $.escape_sequence,
            $.fstring_interpolation,
            token.immediate(prec(1, /[^"\\{}]+/))
          )
        ),
        '"'
      ),

    fstring_interpolation: ($) => seq("{", $._expression, "}"),

    escape_sequence: (_) =>
      token.immediate(
        choice(
          "{{",
          "}}",
          /\\x[0-9a-fA-F]{2}/,
          /\\[nrt\\"0e]/,
          /\\./
        )
      ),

    boolean_literal: (_) => choice("true", "false"),

    null_literal: (_) => "null",
  },
});

/**
 * @param {RuleOrLiteral} rule
 */
function commaSep1(rule) {
  return seq(rule, repeat(seq(",", rule)), optional(","));
}

/**
 * @param {RuleOrLiteral} rule
 */
function commaSep(rule) {
  return optional(commaSep1(rule));
}
