# tree-sitter-tektite

[Tree-sitter](https://tree-sitter.github.io/) grammar and queries for the [Tektite](https://tektite.gemologic.dev) programming language (`.tek`).

Used by:

- **Zed** (`editors/zed`)
- **Neovim** (`nvim-treesitter`)
- **Helix** (`languages.toml`)

## Generate & Test

```bash
npm install
npx tree-sitter generate
npx tree-sitter test
npx tree-sitter parse ../../examples/32_ergonomics_fstr_methods_raii.tek
```

## Publishing for Zed

Zed extensions reference a standalone Git repository + pinned commit SHA for Tree-sitter grammars:

1. Push the contents of this directory (including the generated `src/parser.c`) to `https://github.com/jpetrucciani/tree-sitter-tektite`.
2. Update `[grammars.tektite].rev` in `editors/zed/extension.toml` to that commit SHA.
