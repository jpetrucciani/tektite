# Tektite for VS Code & Cursor

Official syntax highlighting and Language Server Protocol (`tektite lsp`) support for [Tektite](https://tektite.gemologic.dev) (`.tek`).

## Features

- **TextMate + Semantic Syntax Highlighting**: Keywords, `f"..."` interpolated strings, contracts (`where`, `requires`, `ensures`, `invariant`, `decreases`, `total`), `bitstruct`, `linear`, `effect`, `needs { SysRaw }`, `trusted`, and decorators.
- **Sub-Millisecond Diagnostics & Lints**: Real-time compiler type, refinement, capability, and lint diagnostics.
- **Navigation & Refactoring**: Go-to-definition, find references, workspace symbols, document outline, and rename symbol.
- **Formatting & Quick Fixes**: Format-on-save (`tektite fmt`) and machine-applicable compiler quick-fix code actions.
- **Inlay Hints & Hover**: BitStruct byte layouts, signatures, and statically elided bounds-check proofs.

## Requirements

Install the `tektite` CLI so `tektite` is on your `PATH`, or set `tektite.serverPath` in Settings.

## Build & Package Locally

```bash
cd editors/vscode
npm install
npm run build
npm run package # produces tektite-lang-0.1.2.vsix
```

Install the generated `.vsix` in VS Code or Cursor (`Extensions -> ... -> Install from VSIX...`).

## Publishing

- **VS Code Marketplace**: `VSCE_PAT=... npm run publish:vscode`
- **Open VSX (Cursor / VSCodium / Windsurf)**: `OVSX_PAT=... npm run publish:openvsx`
