; Comments & Directives
(shebang) @comment.doc
(line_comment) @comment
(block_comment) @comment

; Keywords
[
  "pub"
  "fn"
  "const"
  "struct"
  "linear"
  "bitstruct"
  "enum"
  "type"
  "effect"
  "trait"
  "impl"
  "extern"
  "import"
  "as"
  "let"
  "var"
  "return"
  "defer"
  "with"
  "trusted"
  "par"
  "for"
  "in"
  "while"
  "if"
  "else"
  "match"
  "inout"
  "sink"
  "catch"
  "continue"
  "break"
  "needs"
  "where"
  "test"
  "bench"
  "total"
  "requires"
  "ensures"
  "invariant"
  "decreases"
] @keyword

; Attributes / Decorators
(attribute
  name: (_) @attribute)

; Types
(primitive_type) @type.builtin
(type_name) @type

(struct_declaration
  name: (identifier) @type)
(bitstruct_declaration
  name: (identifier) @type)
(enum_declaration
  name: (identifier) @type)
(enum_variant
  name: (identifier) @variant)
(type_alias_declaration
  name: (identifier) @type)
(effect_declaration
  name: (identifier) @type)
(trait_declaration
  name: (identifier) @type)

; Constants
(const_declaration
  name: (identifier) @constant)
((identifier) @constant
  (#match? @constant "^[A-Z][A-Z0-9_]{2,}$"))

; Functions & Methods
(function_declaration
  name: (identifier) @function)
(extern_function_declaration
  name: (identifier) @function)
(effect_operation
  name: (identifier) @function.method)
(call_expression
  function: (identifier) @function)
(call_expression
  function: (field_expression
    field: (identifier) @function.method))

; Fields & Parameters
(field_declaration
  name: (identifier) @property)
(field_initializer
  name: (identifier) @property)
(field_expression
  field: (identifier) @property)
(parameter
  name: (identifier) @variable.parameter)

; Literals
(string_literal) @string
(fstring_literal) @string
(escape_sequence) @string.escape
(integer_literal) @number
(float_literal) @number
(boolean_literal) @boolean
(null_literal) @constant.builtin

; Operators & Punctuation
[
  "->"
  "=>"
  "::"
  ".."
  "..="
  "=="
  "!="
  "<"
  "<="
  ">"
  ">="
  "&&"
  "||"
  "<<"
  ">>"
  "+"
  "-"
  "*"
  "/"
  "%"
  "="
  "+="
  "-="
  "*="
  "/="
  "!"
  "&"
  "|"
  "^"
  "??"
  "?"
] @operator

[
  "("
  ")"
  "{"
  "}"
  "["
  "]"
] @punctuation.bracket

[
  ","
  ":"
  ";"
  "."
] @punctuation.delimiter

(fstring_interpolation
  "{" @punctuation.special
  "}" @punctuation.special)
