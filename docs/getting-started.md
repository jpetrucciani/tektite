# Getting Started

This guide walks through installing `tektite`, creating your first project, running single-file shebang scripts, and compiling standalone native and WebAssembly binaries.

## Install

### Prebuilt Static Binaries

Tagged releases publish prebuilt binaries (`tektite-x86_64-linux`, `tektite-aarch64-linux`, `tektite-aarch64-darwin`, `tektite-x86_64-windows.exe`) and complete `.tar.gz`/`.zip` toolchains (bundling `lib/`, `std/`, cross-target runtime sysroots, and shell completions) to [GitHub Releases](https://github.com/jpetrucciani/tektite/releases):

```bash
# Linux x86_64 static musl binary
mkdir -p ~/.local/bin
curl -fsSL \
  https://github.com/jpetrucciani/tektite/releases/latest/download/tektite-x86_64-linux \
  -o ~/.local/bin/tektite && chmod +x ~/.local/bin/tektite
export PATH="$HOME/.local/bin:$PATH"
```

### Build from Source

```bash
git clone https://github.com/jpetrucciani/tektite.git
cd tektite
cargo build --release --locked -p tektite-runtime -p tektite-cli
```

Both `target/release/tektite` (compiler & CLI) and `target/release/libtektite_runtime.a` (static runtime for standalone AOT executables) are built in a single command.

### Nix / `direnv`

The repository includes a `nixup`-managed `default.nix` and `.envrc`:

```bash
direnv allow
cargo test --workspace --locked
```

## Your First Project

```bash
tektite new my-app
cd my-app
```

This creates:

```text
my-app/
├── .gitignore
├── tektite.toml
├── src/
│   └── main.tek
└── tests/
    └── e2e_test.tek
```

Run the fast developer loop:

```bash
# Incremental type, effect, refinement & error-propagation check (~1.6 ms warm)
tektite check src/main.tek

# Compile and run a file or project directory (Cranelift JIT or cached native binary)
tektite run .
tektite run src/main.tek

# Run unit tests
tektite test src/main.tek

# Watch mode: live check + test on save
tektite dev src/main.tek
```

## Standalone Native & WebAssembly Builds

Tektite compiles `.tek` sources into three standalone tiers automatically:

```bash
# Zero-dependency pure-Rust Cranelift + direct native linker (zero cc/ld/zig/libc across all 5 targets: linux-x86_64, linux-arm64, macos-arm64, windows-x86_64, windows-arm64; also used automatically when no host `cc` is installed)
tektite build --standalone --release examples/49_verified_contracts.tek -o contracts_standalone

# Zero-runtime optimizing C11 ELF (14.1 KB standalone / ~15.5 KB C11, ~50–65 ms build)
tektite build --release examples/15_network_packet_parser.tek -o pkt_parser

# Pure .tek app linking libtektite_runtime.a (SQLite, 9P2000, HTTP, Parquet)
tektite build --release examples/30_pure_tek_sqlite_9p_app.tek -o app30

# Native WebAssembly binary (wasm32-wasip2, < 2 ms emit)
tektite build --target wasm32-wasip2 examples/27_grpc_vec_cluster_verify.tek -o out.wasm

# Static / dynamic C library with generated .h header
tektite build --emit=staticlib examples/03_ffi_and_python.tek -o libcompute.a
```

## Single-File Shebang Scripts

Any `.tek` file can be run directly as a BLAKE3-cached native script (**2.78 ms** warm execution):

```tek
#!/usr/bin/env -S tektite run

pub fn main() -> i64 {
    let _ = str_print("hello from cached native tektite!")
    return 0
}
```

```bash
chmod +x hello.tek
./hello.tek
```

## Structured Diagnostics & Coding-Agent Skill

Every compiler stage emits machine-readable JSON conforming to [`spec/diagnostics.schema.json`](https://github.com/jpetrucciani/tektite/blob/main/spec/diagnostics.schema.json):

```bash
tektite check --error-format=json src/main.tek
```

To teach AI coding agents idiomatic Tektite (MVS, decidable contracts, builtins, 66 `std::*` modules, `--standalone` vs `--release`, and the JSON verification loop), install the bundled skill from `skills/tektite/`:

```bash
mkdir -p ~/.agents/skills
cp -r skills/tektite ~/.agents/skills/tektite
```

## Next Steps

- [Language Reference](/LANGUAGE): syntax, MVS, closures, `?` / `catch`, `enum` / `match`, `defer`, refinements, effects
- [Standard Library](/STDLIB): all 66 built-in `std::*` modules
- [SIMD & GPU Compute](/simd-and-gpu): 24 portable SIMD kernels and zero-crate Vulkan/SPIR-V/WGSL compute
- [Plan 9 & Unix Primitives](/plan9-and-unix): `ns`, 9P2000, `rfork`, `pipe`, `dial`, `plumb`
- [CLI, LSP & Editor Setup](/tooling-and-lsp): VS Code, Neovim, Vim, Helix, `fmt`, `lint`, `repl`, `top`
- [Benchmarks](/BENCHMARKS): full comparisons vs Rust, Go, Blood, and Python
