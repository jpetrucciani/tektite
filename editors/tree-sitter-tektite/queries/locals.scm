[
  (function_declaration)
  (block)
  (for_statement)
  (while_statement)
  (closure_expression)
] @local.scope

(parameter
  name: (identifier) @local.definition)
(let_statement
  name: (identifier) @local.definition)
(for_statement
  pattern: (identifier) @local.definition)

(identifier) @local.reference
