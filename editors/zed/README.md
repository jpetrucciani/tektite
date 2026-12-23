# Tektite for Zed

Official [Zed](https://zed.dev) extension providing Tree-sitter syntax highlighting, outline symbols, bracket matching, and `tektite lsp` integration for [Tektite](https://tektite.gemologic.dev) (`.tek`).

## Features

- Tree-sitter syntax highlighting, indentation, bracket matching, and outline navigation.
- Automatic `tektite lsp` discovery:
  1. Uses `lsp.tektite-lsp.binary.path` in Zed `settings.json` if configured.
  2. Uses `tektite` from your shell `PATH`.
  3. Falls back to auto-downloading the latest release archive from `jpetrucciani/tektite` GitHub Releases.

## Local Dev Install

1. Push `editors/tree-sitter-tektite` (with generated `src/parser.c`) to `https://github.com/jpetrucciani/tree-sitter-tektite` and set its commit SHA in `extension.toml` under `[grammars.tektite].rev`.
2. In Zed, open the Command Palette and run **`zed: install dev extension`**, then select `editors/zed/`.

## Custom LSP Binary Path (Optional)

In Zed `settings.json`:

```json
{
  "lsp": {
    "tektite-lsp": {
      "binary": {
        "path": "/path/to/tektite",
        "arguments": ["lsp"]
      }
    }
  }
}
```

## Publishing to the Zed Extensions Registry

1. Push `editors/zed` as a standalone repository (`https://github.com/jpetrucciani/zed-tektite`) or publish from a dedicated tag/commit.
2. Fork `zed-industries/extensions`, add `extensions/tektite` as a git submodule, add the `[tektite]` entry to `extensions.toml`, and open a PR.
