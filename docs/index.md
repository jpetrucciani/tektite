---
layout: home

hero:
  name: tektite
  text: Systems speed, scripting ergonomics
  tagline: A zero-GC, memory-safe systems language with Mutable Value Semantics, decidable refinements, Plan 9 namespaces & 9P2000, native Arrow/Parquet/SQLite, SIMD vector search, and ~1.6 ms incremental checks.
  image:
    src: /tektite.svg
    alt: tektite
  actions:
    - theme: brand
      text: Live WASM Studio
      link: /studio/index.html
      target: _self
    - theme: alt
      text: Get Started
      link: /getting-started
    - theme: alt
      text: Examples (01–65)
      link: /examples
    - theme: alt
      text: Benchmarks
      link: /BENCHMARKS
    - theme: alt
      text: View on GitHub
      link: https://github.com/jpetrucciani/tektite

features:
  - icon: ⚡
    title: Faster Than Rust & Go Across Real Workloads
    details: 15.6 KB zero-runtime standalone ELFs, 536M frames/s SBE decoding, 4.35 GB/s parallel SIMD Unix pipelines, 0.72 ms IVF-Flat hybrid vector search (19.3× vs Rust -O3), and 1.35 ms BLAKE3 incremental checks.
    link: /BENCHMARKS
    linkText: View benchmark report
  - icon: 🛡️
    title: Zero-GC Safety & Decidable Refinements
    details: Mutable Value Semantics (MVS) eliminates lifetime-annotation gymnastics while giving the optimizer global noalias guarantees. Capability-gated SysRaw and decidable linear-arithmetic refinements keep unsafe code explicit and auditable.
    link: /LANGUAGE
    linkText: Explore the language
  - icon: 🛰️
    title: First-Class Plan 9 & Unix Primitives
    details: Per-process union namespaces (ns.bind MREPL/MBEFORE/MAFTER), Linux-mountable 9P2000 servers & clients, monotone rfork capability sandboxing, dial strings, regex plumbing, and a live 9P flight recorder (tektite top).
    link: /plan9-and-unix
    linkText: Plan 9 & Unix guide
  - icon: 🗄️
    title: Batteries-Included Data & Wire Stdlib
    details: Native Arrow/Parquet DataFrames, SQLite WAL, BLAKE3/Ed25519/ChaCha20/AES-GCM crypto, SIMD zero-copy JSON, Aho-Corasick & DFA RegexSet search, framed WAL KV, and transparent Protobuf/SBE/FlatBuffers codegen.
    link: /STDLIB
    linkText: Browse stdlib
  - icon: 🧪
    title: Deterministic Simulation & TLA+ Verification
    details: Built-in multi-node cluster DST (tektite sim at ~852k steps/s), WAL crash fuzzing, static SQL verification, built-in TLA+ export + BFS model checking (tektite verify), 25 everystate-verified TLA+ specs + 43 mutation kills, and default TSan/ASan/LSan/UBSan concurrency gates.
    link: /VERIFICATION
    linkText: Verification ledger
  - icon: 🧩
    title: Pure-.tek Full-Stack WASM & Native Desktop UI
    details: Build zero-JS WebAssembly webapps (55+ Obsidian components, Power-User DataGrid, 50k-row 60 FPS VirtualScroller, pure-WASM SVG charts, offline-first sync, O(ready) SSE hub, static GitHub Pages export via --target wasm-site) AND zero-dep 3-OS Native Desktop GUIs (std::ui, 548 FPS @ 1080p).
    link: /fullstack-wasm
    linkText: Read Full-Stack WASM guide →
  - icon: 🛠️
    title: Complete Single-Binary Toolchain & LSP
    details: tektite new (--template wasm-app|native-gui), check (~1.6 ms), build (--standalone, --target wasm-site & 5-target cross), run, test, bench, fmt, lint, doc, map, show, lsp, top, sim, verify, inspect, and VS Code / Zed / Tree-sitter / Forge highlighters.
    link: /tooling-and-lsp
    linkText: CLI & editor setup
---

### Pure `.tek` at a Glance

```tek
import std::sqlite
import std::ns

fn load_score(db: i64, name: Str) -> Result<i64, Str> {
    if name.len() == 0 { return Err("empty name") }
    let score = sqlite_query_i64_str(db, "SELECT score FROM users WHERE name = 'ada'")
    let bonus = |x| x + 1
    return match score {
        0 => Err("not found"),
        n => Ok(bonus(n)),
    }
}

pub fn main() -> i64 {
    let db = sqlite_open_str(":memory:")
    defer sqlite_close(db)
    let _ = sqlite_exec_str(db, "CREATE TABLE users (name TEXT, score INT)")
    let _ = sqlite_exec_str(db, "INSERT INTO users VALUES ('ada', 42)")

    let root = ns_new()
    let _ = ns_write_str(root, "/ctl", "mode=fast")

    let score = load_score(db, "ada").unwrap_or(0)
    let _ = str_print(f"score={score}")
    return score
}
```

### Quick Start

```bash
# Build from source (requires Rust 1.85+ / Cargo)
cargo build --release --locked -p tektite-runtime -p tektite-cli

# Scaffold, check (~1.6 ms), and run a standalone native binary
tektite new hello && cd hello
tektite check src/main.tek
tektite run src/main.tek
tektite build --release src/main.tek -o hello && ./hello
```

[Read the Getting Started guide →](/getting-started)
