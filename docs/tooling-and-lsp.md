# CLI, LSP & Editor Setup

Tektite ships its entire developer toolchain inside a single `tektite` binary.

---

## CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `tektite new <dir> [--name <name>]` | Scaffold a new project (`tektite.toml`, `src/main.tek`, `tests/e2e_test.tek`, `.gitignore`) |
| `tektite add <pkg\|url> [--pkg-name <n>] [--path <dir> \| --git <url>] [--rev\|--tag\|--branch <r>] [--version <v>] [--manifest-dir <d>] [--no-fetch]` | Add a path or git dependency to `tektite.toml` and refresh zero-IFD `tektite.lock` (`hash` + Nix NAR `nix_hash`) |
| `tektite check [path] [--dep <name=path>] [--allow-sys-raw] [--cache <path>] [--error-format=json]` | Incremental type, MVS, effect, refinement, privacy (`E0217`), and error-propagation check (~1.4 ms warm) |
| `tektite build [path] [--bin <name>] [--standalone] [--release] [--emit=bin\|obj\|staticlib\|cdylib\|llvm-ir] [--header <h>] [--wheel] [--lto] [--pgo-gen\|--pgo-use] [--sanitize=address,undefined,leak,thread] [--debug] [--static] [--target <t>] [--dep <name=path>] [--deps-only] [-o out]` | Emit standalone native binaries (including zero-toolchain `--standalone` ELF64 / Mach-O 64-bit / PE32+ across 5 targets), `#line` DWARF debug info, C `.a`/`.so`/`.h`, Python `.whl`, LLVM IR, or `wasm32-wasip2` |
| `tektite run [path] [--jit] [--no-cache] [--dep <name=path>] [--error-format=json] [-- <args...>]` | Compile & execute a file, project directory, or `#!/usr/bin/env -S tektite run` shebang script (Cranelift JIT or BLAKE3-cached native binary) |
| `tektite test [path] [--dep <name=path>]` | Auto-discover & run unit + E2E tests (`--unit`, `--e2e`, `--filter`, `--json`, `--format`, `--list`, `--fail-fast`, `--changed`, `--update-snapshots`, `--keep-tmp`, `--nocapture`, `--timeout-ms`, `--fuzz N`, `--jobs N`, `--coverage`, `--doc`, `--dst --seed=N`) — see [Unit & E2E Testing](/testing) |
| `tektite doc [path] [-o out] [--json]` | Generate Markdown or JSON API documentation from `//!` and `///` doc comments |
| `tektite bench [path] [--json] [--iterations <N>]` | Run built-in microbenchmarks with median/p95/p99 latency & throughput |
| `tektite dev <path> [--once]` | Live file watcher running incremental `check`, `test`, and `main()` on every save |
| `tektite repl [--eval <expr>]` | Interactive `.tek` expression & statement REPL with persistent session state |
| `tektite fmt <path> [--check \| --write]` | Canonical AST-preserving code formatter (prints to stdout unless `--write`) |
| `tektite lint [path] [--json] [--deny-warnings] [--strict-trusted]` | Static linter (`W001` duplicate import, `W002` empty `test`, `W003` unelided bounds check, `W004` naming style, `W005` unreachable statement, `W006` `SysRaw` audit notice, `W007` bare `trusted` without `requires(...)`) |
| `tektite fix <path> [--write]` | Auto-apply safe compiler fix-its and canonical formatting |
| `tektite highlight <path>` | True-color ANSI syntax highlighting directly in the terminal |
| `tektite lsp` | Full Language Server Protocol (`stdio`) for IDEs & editors (41 `std::*` modules) |
| `tektite top <dial-addr> [--ctl <cmd>] [--once] [--json]` | Live 9P2000 `/status` & flight-recorder monitor |
| `tektite sim [--nodes N] [--steps N] [--seed N] [--drop-rate R] [--trace-out p] [--json]` | Multi-node deterministic cluster simulator (~852k steps/sec) |
| `tektite verify <path> [-o out.tla] [--json]` | Export TLA+ specification and run built-in BFS invariant checker |
| `tektite codegen [path] [--json]` | Run declarative `[codegen]` hooks (Protobuf, SBE, FlatBuffers, OpenAPI) |
| `tektite inspect <symbol> [path] [--json]` | Inspect purity, exports, bounds-check elision, SIMD, CoW/DataFrame plans, GIL-safety, BLAKE3 hashes & struct/bitstruct layouts |
| `tektite schema <path> [-o out]` | Compile external schemas (`.proto`, `.xml` SBE, `.fbs` FlatBuffers, `.json` OpenAPI) into `.tek` modules |
| `tektite completions <shell>` | Generate shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`) |

---

## Language Server (`tektite lsp`)

`tektite lsp` speaks LSP over `stdio` and provides:

- Real-time diagnostics (lexer, parser, type, refinement, effect, and `?` error-propagation errors)
- Cursor-aware **hover** with inferred types, signatures, and doc comments
- Cross-file **go-to-definition**, **find all references** (`textDocument/references`), and **workspace rename** (`textDocument/prepareRename` + `textDocument/rename`)
- **Document symbols** (`textDocument/documentSymbol`) and **workspace symbol search** (`workspace/symbol`)
- **Completions** for keywords, local bindings, struct fields, and `std::*` module items
- **Semantic tokens** (`textDocument/semanticTokens/full`) for accurate syntax highlighting (including `trait`, `impl`, `extern`)
- **Inlay hints** for inferred `let` binding types and parameter hints
- **Code actions** (compiler fix-its + automatic `import std::*` insertion) and **document formatting** (`tektite fmt`)

---

## Editor Configuration

Ready-to-use editor packages live in [`editors/`](../editors/):

### VS Code

Install or symlink [`editors/vscode/`](../editors/vscode/) (`package.json`, `language-configuration.json`, and `syntaxes/tektite.tmLanguage.json`). It registers `.tek` syntax highlighting, bracket matching, and launches `tektite lsp`.

### Neovim

Source [`editors/neovim/tektite.lua`](../editors/neovim/tektite.lua) in your Neovim config to register `.tek` filetypes, Treesitter/syntax rules, and attach `tektite lsp` via `vim.lsp.start`.

### Vim

Copy [`editors/vim/ftdetect/tektite.vim`](../editors/vim/ftdetect/tektite.vim) and [`editors/vim/syntax/tektite.vim`](../editors/vim/syntax/tektite.vim) into `~/.vim/`.

### Helix

Merge [`editors/helix/languages.toml`](../editors/helix/languages.toml) into `~/.config/helix/languages.toml` to enable `.tek` language detection, `tektite lsp`, and `tektite fmt` auto-formatting.
