<p align="center">
  <img src="docs/public/tektite.svg" alt="tektite" width="160" />
</p>

<h1 align="center">tektite</h1>

<p align="center">
  <a href="https://tektite.gemologic.dev">Docs</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="docs/LANGUAGE.md">Language</a> ·
  <a href="docs/STDLIB.md">Stdlib</a> ·
  <a href="docs/plan9-and-unix.md">Plan 9 &amp; Unix</a> ·
  <a href="docs/VERIFICATION.md">Verification</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

**Tektite** (`.tek`) is a statically typed, zero-GC, memory-safe systems programming language written in Rust. It pairs scripting ergonomics with standalone native binaries (`15.6 KB` zero-runtime ELFs), decidable refinements, Plan 9 namespaces & 9P2000, native Arrow/Parquet/SQLite, SIMD vector search, WebAssembly (`wasm32-wasip2`), and ~1.35 ms incremental checks.

## Highlights

- **Zero-GC Mutable Value Semantics, Verified Contracts & Safety:** No lifetime-annotation gymnastics (`'a`, `Arc<RefCell<T>>`), no mandatory garbage collector or global runtime, decidable linear-arithmetic contracts (`where`, `ensures`, `old(x)`, `invariant`, `decreases`, `total`, `trusted requires(...)`, `tektite lint --strict-trusted`), generics & traits, first-class capturing closures, native OS threads/atomics/mutexes/channels (`pthreads`/Win32), explicit `! Error` propagation (`?` / `catch`), `enum`/`match`, automatic `defer`, and capability-gated `SysRaw`.
- **Relentlessly Fast Checks, 5-Target Zero-Toolchain `--standalone` & Cross-Compilation:** Per-item BLAKE3 content-addressed checking (**1.2–2.4 ms** warm, **31×–68× faster** than `cargo check`), pure-Rust Cranelift + direct native linker (`--standalone` with empty `PATH` across all 5 targets — Linux static ELF64, ad-hoc signed Apple Silicon macOS Mach-O 64-bit, and Windows PE32+ `.exe`, including zero-libc `Vec`/`Map`/`ByteBuf`/`IntArr`/`Str`/`f"..."` support), 128-bit SIMD MIR auto-vectorization, optimizing C11 AOT builds, **1.60 ms** warm shebang scripts, and single-command cross-compilation (`--target linux-x86_64 | linux-arm64 | macos-arm64 | windows-x86_64 | windows-arm64`).
- **Cross-Platform Web, TUI & App Platform:** `epoll(7)` (Linux), `kqueue(2)` (macOS/BSD), and `WSAPoll` (Windows) HTTP/1.1 + TLS servers, pure-`.tek` RFC 9112 web framework (`std::web_http`, `std::web_router`), pure-`.tek` Elm-architecture Bubbletea TUI (`std::tui` with DEC 2026 synchronized diff rendering, SGR 1006 mouse & `SIGWINCH`), pre-compressed Brotli-11/Gzip-9 `embed_asset`, outbound `rustls` HTTPS client, Argon2id/Ed25519/JWT/CSRF auth stack, SSE/WebSockets, and structured logging (`json`/`logfmt`/`pretty`).
- **First-Class Plan 9 & Unix Primitives:** Per-process union namespaces (`MREPL`/`MBEFORE`/`MAFTER`), Linux-mountable 9P2000/9P2000.L servers & clients, monotone `rfork` capability sandboxing, Plan 9 `dial` strings, DFA `PlumbRouter`, live `tektite top` 9P flight recorder, and **4.35 GB/s** parallel SIMD `UnixPipeline`.
- **Batteries-Included Runtime & Data Engine:** Native Arrow/Parquet DataFrames, SQLite WAL, 16-wide SIMD exact & IVF-Flat hybrid vector search, BLAKE3/SHA-256/HMAC/Argon2id/ChaCha20-Poly1305/AES-256-GCM/Ed25519 crypto, zero-copy SIMD JSON, Aho-Corasick & DFA `RegexSet`, CRC32C WAL KV, and declarative Protobuf/SBE/FlatBuffers/OpenAPI `[codegen]`.
- **Deterministic Simulation, Fuzzing & Formal Verification:** Built-in 5-node cluster DST (`tektite sim` at ~852k steps/s), WAL crash fuzzer, built-in TLA+ export + BFS checker (`tektite verify`), 9 `everystate`-verified TLA+ specs + 10 mutation-kill checks ([docs/VERIFICATION.md](docs/VERIFICATION.md)), 4-way MIR/cross-backend differential oracle, and 6 `cargo-fuzz` libFuzzer targets in [`fuzz/`](fuzz/README.md).
- **Complete Toolchain & Editor DX:** Single binary providing `new`, `add`, `check`, `build`, `run`, `test`, `bench`, `dev`, `repl`, `fmt`, `lint`, `fix`, `doc`, `highlight`, `lsp`, `top`, `sim`, `verify`, `inspect`, `codegen`, `schema`, `completions`, and `wasm32-wasip2` — plus VS Code, Neovim, Vim, and Helix configs in [`editors/`](editors/).

---

## Benchmarks

Measured on `x86_64-linux` (AMD Ryzen Threadripper 9960X, `tektite 0.1.0` vs `rustc 1.102.0-nightly`, `go 1.27.4`, `Python 3.14.10` / `Polars 1.42.1` / `NumPy 2.5.4`) — every workload asserts identical output across all languages:

| Workload                                          |       **Tektite (`v0.1.0`)** | Rust (`-O` / `--release`) | Go (`1.27`) |      Python (`3.14`) | Tektite Advantage                                     |
| :------------------------------------------------ | ---------------------------: | ------------------------: | ----------: | -------------------: | :---------------------------------------------------- |
| Hybrid Vector Search (50k × 128d, 20q, IVF-Flat)  |                  **0.72 ms** |                  13.86 ms |           — |   36.26 ms _(NumPy)_ | **19.3×** vs Rust / **50.4×** vs NumPy                |
| Hybrid Vector Search (50k × 128d, 20q, Exact)     |                  **6.11 ms** |                  13.86 ms |           — |   36.26 ms _(NumPy)_ | **2.27×** vs Rust / **5.93×** vs NumPy                |
| Plan 9 / Unix SIMD Pipeline (1M lines / 52.8 MB)  |   **11.46 ms** _(4.35 GB/s)_ |                         — |           — |            237.82 ms | **20.8×** vs Python                                   |
| Messy CSV → ZSTD Parquet (500k rows)              |                 **40.81 ms** |                  87.08 ms |           — | 189.83 ms _(Polars)_ | **2.13×** vs Rust / **4.65×** vs Polars               |
| Parquet Filter & Edit (500k rows)                 |                 **41.32 ms** |                  81.91 ms |           — | 175.60 ms _(Polars)_ | **1.98×** vs Rust / **4.25×** vs Polars               |
| SBE Wire Decode (2M binary frames)                |       **3.73 ms** _(536M/s)_ |                   9.77 ms |    25.40 ms |            261.96 ms | **2.62×** vs Rust / **6.81×** vs Go                   |
| Parallel Grep (16 MB corpus)                      |                  **2.81 ms** |                   9.73 ms |     8.12 ms |             34.23 ms | **2.89×** vs Go / **3.46×** vs Rust                   |
| Multi-Rule Secret Scanner (32 MB, 5 rules)        |                 **10.90 ms** |                  30.15 ms |    17.77 ms |            135.54 ms | **1.63×** vs Go / **2.77×** vs Rust                   |
| Parallel BLAKE3 Dedup Hasher (64 MB)              |                 **13.02 ms** |                  33.56 ms |    15.98 ms |            120.06 ms | **1.23×** vs Go / **2.58×** vs Rust                   |
| Framed WAL KV Store (50k ops)                     |                 **13.89 ms** |                  15.33 ms |    18.00 ms |            152.05 ms | **1.10×** vs Rust / **1.30×** vs Go                   |
| Concurrent Reverse Proxy (16 clients)             |              **4,693 req/s** |               4,494 req/s | 4,301 req/s |                    — | **1.04×** vs Rust / **1.09×** vs Go                   |
| Pure `.tek` SQLite + 9P2000 AOT (`30`)            | **0.74 ms** _(256 ms build)_ |                         — |           — |                    — | Standalone AOT ELF, zero C/Rust glue                  |
| Incremental Check (`tektite check` vs `cargo`)    |                  **1.35 ms** |                  42.54 ms |           — |                    — | **31.5×** faster                                      |
| Minimal Standalone Native ELF Size                |                  **15.6 KB** |                4,413.4 KB |  2,299.9 KB |                    — | **147×** smaller than Go / **283×** smaller than Rust |
| Pure Compute & Systems Micro-Suite (16 workloads) |             **16 / 16 wins** |                    0 / 16 |      0 / 16 |                    — | **1.11×–9.03×** vs Rust / **1.37×–19.82×** vs Go      |

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for all 6 benchmark suites (including the 16-workload head-to-head pure-compute sweep), compile-time tables, and reproducibility commands.

---

## Quick Start

```bash
# Build compiler + static runtime
cargo build --release --locked -p tektite-runtime -p tektite-cli

# Create and run a project
./target/release/tektite new hello && cd hello
../target/release/tektite check .
../target/release/tektite run .
../target/release/tektite build --release . -o hello && ./hello

# Cross-compile native binaries for Linux, macOS (ad-hoc signed), and Windows
../target/release/tektite build --release --target macos-arm64 src/main.tek -o hello-macos
../target/release/tektite build --release --target windows-x86_64 src/main.tek -o hello.exe
cd ..

# Run the flagship pure-.tek HTTP/1.1 web server or SQLite + Plan 9 9P2000 example
./target/release/tektite build --release examples/44_pure_tek_web_server.tek -o /tmp/web44
./target/release/tektite build --release examples/30_pure_tek_sqlite_9p_app.tek -o /tmp/app30 && /tmp/app30
```

---

## Documentation Map

| Path                                                                                     | Description                                                                                                                                                                                                              |
| :--------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [docs/getting-started.md](docs/getting-started.md)                                       | Installation, project scaffolding, AOT/WASM builds, and shebang scripts                                                                                                                                                  |
| [docs/python-libraries.md](docs/python-libraries.md)                                     | Building, testing & benchmarking fast zero-copy Python `abi3` libraries & `.whl` packages                                                                                                                                |
| [docs/LANGUAGE.md](docs/LANGUAGE.md)                                                     | Surface syntax, MVS, closures, `?`/`catch`, `enum`/`match`, `defer`, refinements, effects                                                                                                                                |
| [docs/STDLIB.md](docs/STDLIB.md)                                                         | Complete reference across all 41 `std/*.tek` modules                                                                                                                                                                     |
| [docs/app-platform.md](docs/app-platform.md)                                             | HTTP/1.1 + TLS web framework, auth stack, SSE/WS, reverse proxy, and TUI/MCP                                                                                                                                             |
| [docs/plan9-and-unix.md](docs/plan9-and-unix.md)                                         | Union namespaces, 9P2000, monotone `rfork`, `dial`, `plumb`, and SIMD pipelines                                                                                                                                          |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md)                                                 | Full 6-suite benchmark report & compile-time tables vs Rust, Go, and Python                                                                                                                                              |
| [docs/testing.md](docs/testing.md)                                                       | Built-in unit & E2E testing, snapshots, effect mocks, fuzzing, coverage & DST                                                                                                                                            |
| [docs/tooling-and-lsp.md](docs/tooling-and-lsp.md)                                       | CLI commands, `tektite lsp`, `fmt`, `lint`, `repl`, `top`, and editor setup                                                                                                                                              |
| [docs/VERIFICATION.md](docs/VERIFICATION.md)                                             | Formal TLA+ verification ledger (9 specs + 10 mutation kills via `everystate`) & [`fuzz/`](fuzz/README.md)                                                                                                               |
| [docs/examples.md](docs/examples.md)                                                     | Complete gallery of examples `01`–`49` (including verified contracts, multi-bin workspaces, pure-`.tek` static CLI toolkits, post-quantum SSH/mTLS primitives, Elm-architecture TUI `std/tui.tek`, and external schemas) |
| [docs/01-language-spec.md](docs/01-language-spec.md) – [07](docs/07-packages-and-nix.md) | Deep architecture specs (compiler, Arrow/Parquet, FFI/Python, AI-DX, packages/Nix)                                                                                                                                       |
| [skills/tektite/SKILL.md](skills/tektite/SKILL.md)                                       | Drop-in AI coding-agent skill (`~/.agents/skills/tektite`) covering MVS, contracts, builtins, stdlib, and JSON-first verification                                                                                        |
| [CHANGELOG.md](CHANGELOG.md)                                                             | Release history                                                                                                                                                                                                          |

## License

MIT — see [LICENSE](LICENSE).
