# 02. Compiler Architecture & Build Toolchain

## 1. End-to-End Pipeline

```text
Source (.tek) -> Lexer/Parser (tektite-syntax) -> HIR + BLAKE3 CAS (tektite-hir)
  -> Type/MVS/Linearity/Effect/Refinement Checker + Built-in Derives (tektite-types)
  -> MIR + CoW Reuse + SROA/SoA + DataFrame Fusion (tektite-mir)
  -> Multi-Target Codegen:
       ├── Dev/Test/JIT/Shebang:       Cranelift (sub-second, parallel)
       ├── Zero-Toolchain Standalone:  Pure-Rust Cranelift + direct native linker (`--standalone`: Linux ELF64, Apple Silicon Mach-O 64-bit, Windows PE32+)
       ├── Release/Cross AOT:          Optimizing C11-IR backend (`cc` / `musl-gcc` / `zig cc` + prebuilt runtime sysroots)
       ├── LLVM IR & WebAssembly:      `--emit=llvm-ir` (LLVM 18+) & `--target wasm32-wasip2`
```

---

## 2. Why Tektite Compiles 10–50x Faster Than `rustc`

1. **No Proc-Macro Compilation Bottleneck:** Built-in compiler-native `derive(Json, Toml, Cli, Mcp, JsonSchema, Parquet)` replaces `syn`/`quote` proc-macro crates.
2. **No `build.rs` Scripts:** Declarative `tektite.toml` fields and sandboxed `[codegen]` hooks replace arbitrary Rust build scripts.
3. **Cranelift + Zero-Toolchain `--standalone` Dev Codegen:** Cranelift compiles functions in milliseconds (and emits static ELF64 / Mach-O 64-bit / PE32+ binaries directly with zero external `cc`/`ld`/`zig`); optimizing C11 / LTO / PGO is reserved for `--release`.
4. **Per-Item BLAKE3 Content-Addressed Caching:** Editing a function body never re-checks or re-emits its callers.
5. **Fast Native Linking:** Parallel section GC (`-Wl,--gc-sections`) with split zero-dependency runtime archives (`core_slim`, `core_web`, `core`, `full`) keeps binaries tiny and links in tens of milliseconds.

---

## 3. Single-File Shebang Script Mode (`#!/usr/bin/env -S tektite run`)

- Running a standalone `.tek` script compiles it and caches the native binary in `~/.cache/tektite/scripts/<blake3>.bin`.
- Warm execution: **~1.60 ms** (direct `exec` of cached native binary).

---

## 4. Batteries-Included, Tree-Shaken Stdlib

The compiler ships with **62 `std/*.tek` modules**. Selected modules are listed below. See [Standard Library](/STDLIB) for details.

- **CLI & MCP:** `std::cli` (subcommands, env precedence, bash/zsh/fish completions, manpages) and `std::mcp` (JSON-RPC 2.0 MCP server).
- **Core, Systems & Plan 9:** `std::fs`, `std::io`, `std::sys`, `std::sys_raw`, `std::bytes`, `std::regex`, `std::log`, `std::config`, `std::compress`, `std::crypto`, `std::auth`, `std::ns`, `std::ninep`, `std::ninep_l`, `std::rfork`, `std::pipe`, `std::plumber`, `std::nursery`, `std::chan`, `std::mux`, `std::sim`, `std::trace`, `std::test`.
- **Networking, Web, TUI & Formats:** `std::net`, `std::net_l3`, `std::http`, `std::s3` (S3 client and SigV4 signing), `std::web`, `std::web_http`, `std::web_router`, `std::tui`, `std::db`, `std::json`, `std::toml`.
- **Browser WASM:** `std::dom`, `std::dom_ui`, `std::dom_charts`.
- **Data:** `std::table`, `std::parquet` (columnar writes and JSON reads), `std::arrow`, `std::csv`, `std::sqlite`, `std::vec`.

Zero-runtime binaries compile to **~15.6 KB** (`< 1 KB` with `--standalone`).

---

## 5. Universal Static Cross-Compilation (Standalone & Nix)

Prebuilt cross-target runtime sysroots (`lib/<triple>/libtektite_runtime_core*.a`) + `musl-gcc` / `zig cc` (or pure-Rust `--standalone` across all 5 targets) work identically on standalone hosts AND inside Nix `buildTek`:

| Target Triple                                          | Linking Strategy                                                                                 | External Runtime Deps |
| :----------------------------------------------------- | :----------------------------------------------------------------------------------------------- | :-------------------- |
| `x86_64-unknown-linux-musl`                            | 100% static (`musl-gcc` / `zig cc` / `--standalone`)                                             | **None**              |
| `aarch64-unknown-linux-musl`                           | 100% static (`musl-gcc` / `zig cc` / `--standalone`)                                             | **None**              |
| `aarch64-apple-darwin`                                 | Self-contained Mach-O + pure-Rust `LC_CODE_SIGNATURE` ad-hoc signer (`--standalone` or `zig cc`) | **OS only**           |
| `x86_64-pc-windows-gnu` / `aarch64-pc-windows-gnullvm` | Split slim/web/full MinGW/LLVM archives via `zig cc`, `mingw-w64`, or `--standalone`             | **OS only**           |
