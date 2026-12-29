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

**Tektite** (`.tek`) is a statically typed, zero-GC, memory-safe systems programming language written in Rust. It pairs scripting ergonomics with standalone native binaries (`14.1 KB` zero-runtime ELFs), decidable refinements, Plan 9 namespaces & 9P2000, native Arrow/Parquet/SQLite, SIMD vector search, WebAssembly (`wasm32-wasip2`), and ~1.35 ms incremental checks.

## Highlights

- **Zero-GC Mutable Value Semantics, Modern Ergonomics & Verified Contracts:** No lifetime-annotation gymnastics (`'a`, `Arc<RefCell<T>>`), no mandatory garbage collector or global runtime, decidable linear-arithmetic contracts (`where`, `ensures`, `old(x)`, `invariant`, `decreases`, `total`, `trusted requires(...)`, `tektite lint --strict-trusted`), generics & traits, first-class & trailing-block closures (`xs.filter { x => x > 0 }`), `??` coalescing, `x is Pattern` / `let Some(v) = opt else { ... }`, scoped & compile-time `with` effect handlers (`with MemFs`, `with Loopback`, `with Deterministic`, `with Store = FakeStore`), deterministic `task_race2`, `budget(max_heap_allocs = N)` tests, native OS threads/atomics/mutexes/channels (`pthreads`/Win32), explicit `! Error` propagation (`?` / `catch`), `enum`/`match`, automatic `defer`, and capability-gated `SysRaw`.
- **Relentlessly Fast Checks, 5-Target Zero-Toolchain `--standalone` & Cross-Compilation:** Per-item BLAKE3 content-addressed checking (**1.3–2.1 ms** warm, **37×–53× faster** than `cargo check`), transitive call-graph `tektite test --changed`, pure-Rust Cranelift + direct native linker (`--standalone` with empty `PATH` across all 5 targets — Linux static ELF64, ad-hoc signed Apple Silicon macOS Mach-O 64-bit, and Windows PE32+ `.exe`, including zero-libc `Vec`/`Map`/`ByteBuf`/`IntArr`/`Str`/`f"..."` support), 128-bit SIMD MIR auto-vectorization, optimizing C11 AOT builds, **2.78 ms** warm shebang scripts, and single-command cross-compilation (`--target linux-x86_64 | linux-arm64 | macos-arm64 | windows-x86_64 | windows-arm64`).
- **Full-Stack Web/WASM, Native AI Chat, OpenAI/Decisions Stdlib, Realtime SSE Hub, TUI, Native GUI & Media/Format Stdlib (64 `std::*` modules with qualified namespaces):** `epoll(7)` (Linux), `kqueue(2)` (macOS/BSD), and `WSAPoll` (Windows) HTTP/1.1 + TLS servers, zero-FFI auto-Gzip static routes, non-blocking O(ready) `epoll` + `eventfd` **SSE Pub/Sub Hub** (`~0.77 KB/sub`, `1.55 ms p50` fan-out across 500 concurrent subscribers) with zero-dep **Redis & PostgreSQL `LISTEN/NOTIFY` multi-replica bridges**, pure-`.tek` RFC 9112 web framework (`std::web_http`, `std::web_router`), OpenAI-compatible HTTP + chunked SSE streaming client (`std::openai` for LiteLLM, `llama-server`, vLLM, Ollama, and OpenAI with arbitrary headers, reasoning tokens, and tool calling) + Decisions / System One client (`std::decisions` for `/v1/decisions` and `/v1/systemone`), **100% `.tek` full-stack WASM webapps** (`std::dom` + `std::dom_ui` + `std::dom_chat` + `std::dom_charts` + `embed_wasm("frontend.tek")`: keyed DOM morphing `dom::html_patch`, native `fetch()` ReadableStream POST SSE with abort, persisted Dark/Light Obsidian & Warm Pumice themes, **6 default app layout shells** — Sidebar, Split, Bento, Reader, Kanban, Chat — **native AI Chat UI** with live streaming caret, thinking indicator + toggleable thought stream, click-to-copy markdown/code blocks, conversation forking + inline branch switcher, tool cards, & decision probability bars, **55+ Obsidian & Crimson native UI components**, Power-User DataGrid with Query Filter DSL `~=`/`==`/`!=`/`>`/`<` + zero-CLS floating bulk dock + Shift-select + keyboard nav + right-click `ContextMenu`, 50,000-row 60 FPS `VirtualScroller`, schema-driven `df_auto_*` DataFrame Auto-Table, Resizable `Splitter`, Drag-and-Drop Kanban, 7 pure-WASM SVG Charts with hover tooltips, Brotli-11 `.wasm` + auto-Gzip `/ui.css`/`/boot.js` baked into a single `1.5 MB` binary, **0 B** arena leak, and <25 ms headless `tektite test`), pure-`.tek` Elm-architecture Bubbletea TUI (`std::tui`), zero-dependency Elm-architecture **Native Desktop GUI** (`std::ui`: 22 widgets including `Split`, `Tabs`, `Kpi`, AA SDF `Sparkline`, auto-sized clickable `Table`, `Checkbox`, `Radio`, interactive `Slider`, floating `Toast`, live hover highlighting, keyboard nav, dynamic window resize, clipped scroll, focused text inputs, proportional typography + ellipsis clipping, `u32` vectorized fills @ **3,169 FPS** simple / **918 FPS** full 960×600 multi-pane studio / **548 FPS** 1080p in a **494–722 KB** binary, PNG/SVG export, and 3-OS native windowing across Linux X11, Windows Win32, and macOS AppKit), and zero-dependency media/archive/format libraries (`std::image`, `std::audio`, `std::svg`, `std::yaml`, `std::cbor`, `std::msgpack`, `std::md`, `std::lz4`, `std::zip`, `std::git`).
- **First-Class Plan 9 & Unix Primitives:** Per-process union namespaces (`MREPL`/`MBEFORE`/`MAFTER`), Linux-mountable 9P2000/9P2000.L servers & clients, monotone `rfork` capability sandboxing, Plan 9 `dial` strings, DFA `PlumbRouter`, live `tektite top` 9P flight recorder, and **4.35 GB/s** parallel SIMD `UnixPipeline`.
- **Batteries-Included Runtime & Data Engine:** Native Arrow/Parquet DataFrames, SQLite WAL, 16-wide SIMD exact & IVF-Flat hybrid vector search, BLAKE3/SHA-256/HMAC/Argon2id/ChaCha20-Poly1305/AES-256-GCM/Ed25519 crypto, zero-copy SIMD JSON, Aho-Corasick & DFA `RegexSet`, CRC32C WAL KV, and declarative Protobuf/SBE/FlatBuffers/OpenAPI `[codegen]`.
- **Deterministic Simulation, Fuzzing, Sanitizers & Formal Verification:** Built-in 5-node cluster DST (`tektite sim` at ~852k steps/s), WAL crash fuzzer, built-in TLA+ export + BFS checker (`tektite verify`), **25 `everystate`-verified TLA+ specs + 43 mutation-kill checks** ([docs/VERIFICATION.md](docs/VERIFICATION.md)), default `-fsanitize=thread` (TSan) + `-fsanitize=address,undefined` (ASan/LSan/UBSan) concurrency gates + `4×` RSS soak + exact `rt_mem_stats` HWM checks, 4-way MIR/cross-backend differential oracle, and 6 `cargo-fuzz` libFuzzer targets in [`fuzz/`](fuzz/README.md).
- **Complete Toolchain & Editor DX:** Single binary providing `new`, `add`, `check`, `build`, `run`, `test`, `bench`, `dev`, `repl`, `fmt`, `lint`, `fix`, `doc`, `map`, `show`, `highlight`, `lsp`, `top`, `sim`, `verify`, `inspect`, `codegen`, `schema`, `completions`, and `wasm32-wasip2` — plus VS Code (`tektite lsp`), Tree-sitter, Zed, Forgejo/Chroma, GitLab/Rouge, GitHub/Linguist, Neovim, Vim, and Helix configs in [`editors/`](editors/).

---

## Benchmarks

Measured on `x86_64-linux` (AMD Ryzen Threadripper 9960X, `tektite 0.4.6` vs `rustc 1.102.0-nightly`, `go 1.27.4`, `Python 3.14.10` / `Polars 1.42.1` / `NumPy 2.5.4`) — every workload asserts identical output across all languages:

| Workload                                          |          **Tektite (`v0.4.6`)** | Rust (`-O` / `--release`) | Go (`1.27`) |      Python (`3.14`) | Tektite Advantage                                                 |
| :------------------------------------------------ | ------------------------------: | ------------------------: | ----------: | -------------------: | :---------------------------------------------------------------- |
| Hybrid Vector Search (50k × 128d, 20q, IVF-Flat)  |                     **0.72 ms** |                  14.30 ms |           — |   33.02 ms _(NumPy)_ | **19.9×** vs Rust / **45.9×** vs NumPy                            |
| 100k-Vector Hybrid Search (`vector_search_100k`)  |                     **0.60 ms** |                   4.47 ms |     0.87 ms |             61.04 ms | **7.50×** vs Rust / **1.47×** vs Go / **102×** vs Python          |
| 8-Client Concurrent HMAC-SHA256 TCP KV (32k reqs) | **48.71 ms** _(10 µs p50 / 29 µs p99)_ |         458.64 ms |   760.51 ms |          6,625.44 ms | **9.42×** vs Rust / **15.61×** vs Go (**5.3×** lower p99 vs Rust) |
| Multi-Threaded Ripgrep + Merkle BLAKE3            |                     **2.71 ms** |                   7.81 ms |    15.20 ms |            281.53 ms | **2.89×** vs Rust / **5.61×** vs Go / **104×** vs Python          |
| L3 Orderbook Engine (500k events)                 |                     **6.30 ms** |                   8.13 ms |     9.28 ms |            162.37 ms | **1.29×** vs Rust / **1.47×** vs Go / **25.8×** vs Python         |
| API Gateway (200k reqs) & Log Compactor (250k)    |           **5.60 / 8.27 ms**    |          8.59 / 12.58 ms  | 6.34 / 17.36 ms |  313.95 / 74.47 ms | **1.53× / 1.52×** vs Rust / **1.13× / 2.10×** vs Go              |
| Plan 9 / Unix SIMD Pipeline (1M lines / 52.8 MB)  |      **11.48 ms** _(4.34 GB/s)_ |                         — |           — |            232.54 ms | **20.3×** vs Python                                               |
| Messy CSV → ZSTD Parquet (500k rows)              |                    **40.22 ms** |                  85.03 ms |           — | 212.51 ms _(Polars)_ | **2.11×** vs Rust / **5.28×** vs Polars                           |
| Parquet Filter & Edit (500k rows)                 |                    **37.45 ms** |                  76.26 ms |           — | 148.06 ms _(Polars)_ | **2.04×** vs Rust / **3.95×** vs Polars                           |
| SBE Wire Decode (2M binary frames)                |        **3.34 ms** _(598.5M/s)_ |                   9.61 ms |    21.90 ms |            253.19 ms | **2.88×** vs Rust / **6.56×** vs Go                               |
| Multi-Rule Secret Scanner (32 MB, 5 rules)        |                    **10.75 ms** |                  29.03 ms |    18.55 ms |            133.44 ms | **1.73×** vs Go / **2.70×** vs Rust                               |
| Parallel BLAKE3 Dedup Hasher (64 MB)              |                    **11.46 ms** |                  30.48 ms |    45.31 ms |            116.84 ms | **2.66×** vs Rust / **3.95×** vs Go                               |
| Framed WAL KV Store (50k ops)                     |                    **15.81 ms** |                  16.16 ms |    18.01 ms |            153.95 ms | **1.02×** vs Rust / **1.14×** vs Go                               |
| Concurrent Reverse Proxy (16 clients)             |                 **4,625 req/s** |               4,623 req/s | 4,349 req/s |                    — | **1.00×** vs Rust / **1.06×** vs Go                               |
| Native GUI Frame (`std::ui`, 640×440 Flexbox+SDF) | **0.32 ms/frame** _(3,169 FPS)_ |                         — |           — |                    — | Zero external GUI/GPU deps, 494 KB binary, 3-OS windowing         |
| WAV 44.1 kHz 5s Synth + ADSR + WAV (`std::audio`) |                     **1.27 ms** |                   2.53 ms |     3.46 ms |             28.39 ms | **1.99×** vs Rust / **2.72×** vs Go / **22.4×** vs Python         |
| PNG 256×256 RGBA (10× encode + decode)            |                     **9.80 ms** |                         — |    16.34 ms |             13.20 ms | **1.67×** vs Go `image/png` / **1.35×** vs Python                 |
| PKZIP 200 × 4-file DEFLATE + Extract (`std::zip`) |                     **1.80 ms** |                         — |     6.35 ms |             13.54 ms | **3.53×** vs Go `archive/zip` / **7.52×** vs Python               |
| Incremental Check (`tektite check` vs `cargo`)    |                     **1.59 ms** |                  43.67 ms |           — |                    — | **27.5×** faster (`1.7–2.4×` faster than Blood 0.0.19)            |
| Minimal Standalone Native ELF Size                |                     **14.1 KB** |                4,413.4 KB |  2,299.9 KB |                    — | **11.5×** smaller than Blood / **163×** vs Go / **313×** vs Rust  |
| Bytecode VM 5M Steps (`Full` RT, `const` switch)  |                     **2.15 ms** |                   3.62 ms |     3.85 ms |            494.23 ms | **1.68×** vs Rust / **1.79×** vs Go / **230×** vs Python          |
| Mini-Redis Loopback TCP RESP2 (64k cmds, pipe=64) |                     **5.75 ms** |                 108.75 ms |     9.36 ms |                    — | **18.93×** vs Rust / **1.63×** vs Go (`11.14M cmds/s`)            |
| 1M-Row 4-Thread Parallel Transform + GroupBy      |                     **1.02 ms** |                   1.54 ms |     1.44 ms |  11.67 ms _(Polars)_ | **1.52×** vs Rust Rayon / **1.41×** vs Go / **11.4×** vs Polars   |
| 1M-Row Exact Sort + P50/P95/P99 (`std::sort`)     |                     **1.63 ms** |                   7.02 ms |    41.44 ms |   6.14 ms _(Polars)_ | **3.77×** vs Polars / **4.31×** vs Rust / **25.5×** vs Go         |
| Full-Runtime String + Linear Regex (50k lines)    |                     **5.80 ms** |                   9.85 ms |    26.87 ms |             35.27 ms | **1.70×** vs Rust `regex` / **4.64×** vs Go / **6.08×** vs Python |
| SQLite WAL 10k Prepared + 100 JSON Queries        |                     **4.54 ms** |                   8.20 ms |           — |             16.51 ms | **1.81×** vs Rust `rusqlite` / **3.64×** vs Python `sqlite3`      |
| Real-World Full & v0.4 Suites (12 workloads)      |                **12 / 12 wins** |                    0 / 12 |      0 / 11 |               0 / 9  | **1.43×–18.93×** vs Fat-LTO Rust / **1.27×–25.5×** vs Go          |

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for all 11 benchmark tables — including the full-runtime & multi-threaded suite (`bench_realworld_full.py`), the real-world production & tail-latency suite (`bench_realworld_v040.py`), the 16-workload pure-compute sweep, the GUI/media/archive/format suite, the **5-way Tektite vs Blood `0.0.19` vs Rust vs Go vs Python** head-to-head table, and the Python `abi3` wheel suite.

---

## Quick Start

```bash
# Build compiler + static runtime
cargo build --release --locked -p tektite-runtime -p tektite-cli

# Create and run a project (`--template default | wasm-app | native-gui`)
./target/release/tektite new hello && cd hello
# Or scaffold a full-stack pure-.tek WASM webapp or native desktop GUI in one command:
# ./target/release/tektite new myweb --template wasm-app
# ./target/release/tektite new mygui --template native-gui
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

| Path                                                                                     | Description                                                                                                                                                                                                                                                                                                                                                                                     |
| :--------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [docs/getting-started.md](docs/getting-started.md)                                       | Installation, project scaffolding, AOT/WASM builds, and shebang scripts                                                                                                                                                                                                                                                                                                                         |
| [docs/python-libraries.md](docs/python-libraries.md)                                     | Building, testing & benchmarking fast zero-copy Python `abi3` libraries & `.whl` packages                                                                                                                                                                                                                                                                                                       |
| [docs/LANGUAGE.md](docs/LANGUAGE.md)                                                     | Surface syntax, MVS, closures, `?`/`catch`, `enum`/`match`, `defer`, refinements, effects                                                                                                                                                                                                                                                                                                       |
| [docs/STDLIB.md](docs/STDLIB.md)                                                         | Complete reference across all 64 `std/*.tek` modules (including `std::dom`, `std::dom_ui`, `std::dom_chat`, `std::dom_charts`, `std::openai`, `std::decisions`, `std::ui`, `std::regex`, `std::sort`, `std::hash`, `std::arena`, `std::utf8`, `std::fmt`, `std::image`, `std::audio`, `std::svg`, `std::yaml`, `std::cbor`, `std::msgpack`, `std::md`, `std::lz4`, `std::zip`, `std::git`, `std::tasks`)                                          |
| [docs/fullstack-wasm.md](docs/fullstack-wasm.md)                                         | Pure-`.tek` full-stack WebAssembly guide (`embed_wasm`, 55+ Obsidian components, SVG charts, offline-first sync, O(ready) SSE hub & `--target wasm-site`)                                                                                                                                                                                                                                       |
| [docs/app-platform.md](docs/app-platform.md)                                             | HTTP/1.1 + TLS web framework, auth stack, SSE/WS, reverse proxy, and TUI/MCP                                                                                                                                                                                                                                                                                                                    |
| [docs/plan9-and-unix.md](docs/plan9-and-unix.md)                                         | Union namespaces, 9P2000, monotone `rfork`, `dial`, `plumb`, and SIMD pipelines                                                                                                                                                                                                                                                                                                                 |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md)                                                 | Full 11-table benchmark report & compile-time tables vs Rust, Go, Blood, and Python/Polars                                                                                                                                                                                                                                                                                                      |
| [docs/testing.md](docs/testing.md)                                                       | Built-in unit & E2E testing, snapshots, effect mocks, fuzzing, coverage & DST                                                                                                                                                                                                                                                                                                                   |
| [docs/tooling-and-lsp.md](docs/tooling-and-lsp.md)                                       | CLI commands, `tektite lsp`, `fmt`, `lint --fix`, `profile`, `repl`, `top`, and editor setup                                                                                                                                                                                                                                                                                                    |
| [docs/VERIFICATION.md](docs/VERIFICATION.md)                                             | Formal TLA+ verification ledger (25 specs + 43 mutation kills via `everystate`), TSan/ASan/LSan/UBSan gates & [`fuzz/`](fuzz/README.md)                                                                                                                                                                                                                                                         |
| [docs/examples.md](docs/examples.md)                                                     | Complete gallery of examples `01`–`65` (including 1M-row 4-thread parallel analytics `65`, pipelined Mini-Redis TCP server `64`, BM25+SIMD hybrid search MCP `63`, MiniLoki WASM+SQLite+LZ4+SSE log explorer `62`, 10k-row WASM DataGrid `61`, 50k-row columnar ETL `60`, Native Desktop GUI Studio `59`, 55+ Component Studio `58`, AuthN/AuthZ offline-first WASM `57`, and external schemas) |
| [docs/01-language-spec.md](docs/01-language-spec.md) – [07](docs/07-packages-and-nix.md) | Deep architecture specs (compiler, Arrow/Parquet, FFI/Python, AI-DX, packages/Nix)                                                                                                                                                                                                                                                                                                              |
| [skills/tektite/SKILL.md](skills/tektite/SKILL.md)                                       | Drop-in AI coding-agent skill (`~/.agents/skills/tektite`) covering MVS, contracts, builtins, stdlib, and JSON-first verification                                                                                                                                                                                                                                                               |
| [CHANGELOG.md](CHANGELOG.md)                                                             | Release history                                                                                                                                                                                                                                                                                                                                                                                 |

## License

MIT — see [LICENSE](LICENSE).
