<p align="center">
  <img src="docs/public/tektite.svg" alt="Tektite interlocking obsidian and crimson Penrose prism" width="144" />
</p>

<h1 align="center">tektite</h1>

<p align="center">
  <a href="https://tektite.gemologic.dev">Docs</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="https://tektite.gemologic.dev/studio/index.html">Live Studio</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

**Tektite** (`.tek`) is a statically typed, zero-GC, memory-safe systems programming language written in Rust. It pairs scripting ergonomics with `14.1 KB` standalone native binaries, `~1.6 ms` incremental checks, decidable contracts, portable SIMD &amp; zero-crate GPU compute, Plan 9 namespaces, native Arrow/Parquet/SQLite, and pure-`.tek` WASM &amp; desktop UI.

```tek
total
pub fn clamp_index(x: i64, limit: i64) -> i64
    where limit >= 1
    ensures result >= 0 && result < limit
{
    if x < 0 { return 0 }
    if x >= limit { return limit - 1 }
    return x
}

pub fn safe_avg(sum: i64, count: i64) -> Result<i64, Str> {
    if count == 0 { return Err("empty input") }
    return Ok(sum / count)
}

pub fn main() -> i64 {
    let scores = [12, 48, 75, 91, 64]
    let top = scores.filter(|x| x >= 50).fold(0, |acc, x| acc + x)
    let avg = safe_avg(top, 3).unwrap_or(0)
    let n = scores.len()
    if n >= 1 {
        let slot = clamp_index(avg, n)
        let _ = str_print(f"top={top} avg={avg} slot={slot}")
    }
    return 0
}
```

## Quick Start

Install a prebuilt static binary from [GitHub Releases](https://github.com/jpetrucciani/tektite/releases) (`x86_64-linux`, `aarch64-linux`, `aarch64-darwin`, `x86_64-windows.exe`):

```bash
mkdir -p ~/.local/bin
curl -fsSL \
  https://github.com/jpetrucciani/tektite/releases/latest/download/tektite-x86_64-linux \
  -o ~/.local/bin/tektite && chmod +x ~/.local/bin/tektite
export PATH="$HOME/.local/bin:$PATH"

# Create, check (~1.6 ms), run, and compile a standalone binary
# Templates: --template default | wasm-app | native-gui
tektite new hello && cd hello
tektite check .
tektite run .
tektite build --release . -o hello && ./hello
```

<details>
<summary>Or build from source (Rust 1.85+ / Nix)</summary>

```bash
git clone https://github.com/jpetrucciani/tektite.git && cd tektite
cargo build --release --locked -p tektite-runtime -p tektite-cli
export PATH="$PWD/target/release:$PATH"

# Cross-compile standalone binaries with zero external linker
tektite build --standalone --target macos-arm64 examples/49_verified_contracts.tek -o contracts-macos
tektite build --standalone --target windows-x86_64 examples/49_verified_contracts.tek -o contracts.exe
```

Nix users can run `direnv allow` against the bundled `default.nix` and `.envrc`.

</details>

## Core Capabilities

- **Zero-GC safety with decidable contracts:** Mutable Value Semantics eliminates lifetime gymnastics, while capability-gated `SysRaw`, `where`/`ensures`/`decreases` contracts, algebraic `with` handlers, and 25 `everystate`-verified TLA+ specs keep unsafe paths auditable.
- **Fast checks &amp; 5-target standalone builds:** Per-item BLAKE3 checking (`1.59 ms` warm), `2.78 ms` cached shebang scripts, Cranelift JIT, optimizing C11 AOT, and zero-toolchain `--standalone` builds across Linux, macOS, Windows, and WebAssembly.
- **Portable SIMD, zero-crate GPU &amp; native data:** 24 zero-header SIMD kernels (`AVX-512`/`AVX2`/`NEON`/`WASM SIMD128`), a dynamic Vulkan 1.1+ / SPIR-V 1.3 / WGSL / Rayon / WebGPU adapter (`std::gpu`), native Arrow/Parquet DataFrames, SQLite WAL, and Python `abi3` wheels.
- **Full-stack WASM, servers, AI clients &amp; native desktop GUI:** 66 `std::*` modules covering `epoll`/`kqueue`/`WSAPoll` HTTP/1.1 + TLS, SSE Hub &amp; full-duplex WebSockets, OpenAI/Decisions clients, 55+ Obsidian WASM UI &amp; AI Chat components (`std::dom*`), TUI (`std::tui`), and 3-OS native desktop GUIs (`std::ui`).
- **Plan 9 primitives &amp; complete single-binary toolchain:** Per-process union namespaces, 9P2000 servers/clients, monotone `rfork` sandboxing, deterministic simulation (`tektite sim`), JSON-first diagnostics (`--error-format=json`), LSP, formatter, linter, and editor grammars in [`editors/`](editors/).

## Benchmarks

Measured on `x86_64-linux` (AMD Ryzen Threadripper 9960X, `tektite 0.5.0` vs `rustc 1.102.0-nightly`, `go 1.27.4`, `Python 3.14.10` / `Polars 1.42.1` / `NumPy 2.5.4`); every workload asserts identical output across all languages:

| Workload | **Tektite (`v0.5.0`)** | Rust (`-O` / `--release`) | Go (`1.27`) | Python (`3.14`) | Tektite Advantage |
| :-- | --: | --: | --: | --: | :-- |
| Hybrid Vector Search (50k × 128d, 20q, IVF-Flat) | **0.66 ms** | 14.46 ms | — | 33.02 ms _(NumPy)_ | **21.9×** vs Rust / **50.0×** vs NumPy |
| RAG Batch Dot Search (32 × 50k × 128d, `std::gpu`) | **3.47 ms** | 49.76 ms | 67.98 ms | — | **14.3×** vs Rust / **19.6×** vs Go |
| CSV Delimiter Index (32 MiB, `simd::find_all_byte`) | **1.25 ms** | 15.88 ms | 8.13 ms | — | **12.7×** vs Rust / **6.49×** vs Go (`27.2 GB/s`) |
| 8-Client Concurrent HMAC-SHA256 TCP KV (32k reqs) | **48.71 ms** | 458.64 ms | 760.51 ms | 6,625.44 ms | **9.42×** vs Rust / **15.6×** vs Go (`29 µs` p99) |
| Messy CSV → ZSTD Parquet (500k rows) | **40.22 ms** | 85.03 ms | — | 212.51 ms _(Polars)_ | **2.11×** vs Rust / **5.28×** vs Polars |
| Incremental Check (`tektite check` vs `cargo check`) | **1.59 ms** | 43.67 ms | — | — | **27.5×** faster (`1.7–2.4×` vs Blood 0.0.19) |
| Minimal Standalone Native ELF Size | **14.1 KB** | 4,413.4 KB | 2,299.9 KB | — | **163×** smaller vs Go / **313×** vs Rust |

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for all **13 reproducible benchmark suites** (pure compute `16/16` wins, real-world production `12/12` wins, SIMD &amp; GPU 5-way large-dataset suite, Blood `0.0.19` comparison, native GUI/media/archives, and Python `abi3` wheels).

## Documentation

### Start & Reference
- [Getting Started](docs/getting-started.md) — installation, project scaffolding, AOT/WASM builds, and shebang scripts
- [Language Reference](docs/LANGUAGE.md) — syntax, MVS, closures, `?`/`catch`, `enum`/`match`, `defer`, contracts, and effects
- [Standard Library](docs/STDLIB.md) — reference across all 66 `std::*` modules
- [Examples Gallery (`01`–`65`)](docs/examples.md) — runnable CLIs, servers, DataFrames, WASM apps, and desktop GUIs
- [Benchmarks (`v0.5.0`)](docs/BENCHMARKS.md) — full 13-table benchmark report and scripts in [`benches/compare/`](benches/compare/)

### Domain Guides
- [SIMD &amp; GPU Compute](docs/simd-and-gpu.md) — 24 portable CPU SIMD kernels (`std::simd`) and Vulkan/SPIR-V/WGSL/WebGPU compute (`std::gpu`)
- [Full-Stack WASM](docs/fullstack-wasm.md) — pure-`.tek` WebAssembly apps, 55+ Obsidian components, AI Chat UI, and `--target wasm-site`
- [App Platform](docs/app-platform.md) — HTTP/1.1 + TLS, SSE Hub, full-duplex WebSockets, Web Push, Auth, TUI, and MCP
- [Plan 9 &amp; Unix Primitives](docs/plan9-and-unix.md) — union namespaces, 9P2000, monotone `rfork`, `dial`, `plumb`, and SIMD pipelines
- [Python Libraries (`abi3`)](docs/python-libraries.md) — building and benchmarking zero-copy Python extensions and `.whl` packages

### Verification, Tooling & Internals
- [Formal Verification](docs/VERIFICATION.md) — 25 `everystate`-verified TLA+ specs, 43 mutation kills, sanitizer gates, and [`fuzz/`](fuzz/README.md)
- [Testing &amp; DST](docs/testing.md) — unit/E2E tests, snapshots, effect mocks, coverage, and deterministic simulation
- [CLI, LSP &amp; Editors](docs/tooling-and-lsp.md) — `tektite lsp`, `fmt`, `lint`, `repl`, `top`, and [`editors/`](editors/) configs
- [Architecture Specs (`01`–`07`)](docs/01-language-spec.md) — compiler pipeline, Arrow/Parquet, FFI/PyCapsule, AI-DX, and [packages/Nix](docs/07-packages-and-nix.md)
- [AI Coding-Agent Skill](skills/tektite/SKILL.md) — drop-in `~/.agents/skills/tektite` reference for coding agents

## License

MIT — see [LICENSE](LICENSE).
