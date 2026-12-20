# Tektite Language Reference

Tektite (`.tek`) is a zero-GC, memory-safe systems, data, and AI-native programming language combining **Mutable Value Semantics (MVS)**, **linear resources**, **capability-gated effects**, **decidable refinement types**, and **Plan 9 namespace ergonomics**.

---

## 1. Quick Start

```bash
tektite new my_app
cd my_app
tektite check .
tektite test .
tektite run --jit src/main.tek
tektite build --release src/main.tek -o my_app
```

Single-file shebang scripts (`#!/usr/bin/env -S tektite run`) compile once into a BLAKE3-keyed native binary cache for **< 2 ms** warm execution.

---

## 2. Core Syntax & Types

| Category              | Syntax / Types                                                                                    |
| :-------------------- | :------------------------------------------------------------------------------------------------ |
| **Scalars**           | `i8`, `i16`, `i32`, `i64`, `isize`, `u8`, `u16`, `u32`, `u64`, `usize`, `f32`, `f64`, `bool`      |
| **Strings & Buffers** | `Str` (UTF-8), `Path`, `Slice<T>`                                                                 |
| **Collections**       | `Vec<T>` (`[10, 20, 30]` or `vec_new()`), `Map<K, V>` (`map_new()`)                               |
| **Bindings**          | `let x = 42` (immutable), `var acc = 0` (mutable)                                                 |
| **Functions**         | `pub fn add(a: i64, b: i64) -> i64 { return a + b }`                                              |
| **Closures**          | `let scale =                                                                                      | x   | x * 3 + 1` (zero-overhead inlined in MIR) |
| **Loops**             | `for i in 0..100 { ... }`, `while cond { ... }`                                                   |
| **Control Flow**      | `if ... { ... } else { ... }`, `match x { ... }`                                                  |
| **Cleanup**           | `defer sqlite_close(db)` (runs on normal exit, `return`, and `?` propagation)                     |
| **Error Propagation** | `expr?` (propagates `< 0` error codes after running active `defer`s), `expr catch \|e\| fallback` |

---

## 3. Mutable Value Semantics (MVS) & Linearity

Tektite eliminates borrow-checker lifetime annotations without needing a garbage collector:

- **`inout` parameters** guarantee exclusive mutable access at every call site (statically checked for aliasing; lowered to C11 `restrict` / LLVM `noalias`):
  ```tektite
  pub fn scale_in_place(inout x: i64, factor: i64) {
      x = x * factor
  }
  ```
- **`linear struct` & `sink` parameters** enforce compile-time resource consumption (no leaked sockets, file handles, or namespaces):
  ```tektite
  pub linear struct MappedFile { fd: i32, len: usize }
  ```

---

## 4. Decidable Verified Contracts, Termination & Zero-Copy `bitstruct`

Preconditions (`where`), postconditions (`ensures`, including `old(x)` for `inout` parameters), loop invariants (`invariant`), termination measures (`decreases`), and `total` functions are verified by a fast, deterministic, fuel-bounded interval/linear-arithmetic solver (including linear remainder axioms `0 <= a % b < b`) — never an unbounded SMT solver:

```tektite
total
pub fn gcd(a: i64, b: i64) -> i64
    where a >= 0 && b >= 0
    ensures result >= 0
    decreases b
{
    if b == 0 { return a }
    return gcd(b, a % b)
}

endian(big)
pub bitstruct DnsHeader {
    tx_id: u16,
    flags: u16,
    qd_count: u16,
    an_count: u16,
    ns_count: u16,
    ar_count: u16,
}

pub fn dns_questions(buf: Slice<u8>) -> u64
    where buf.len >= DnsHeader.SIZE
{
    let hdr = DnsHeader.view(buf)   // 0 runtime bounds checks!
    return hdr.qd_count
}
```

Callee `ensures` clauses automatically propagate to call sites for chained bounds-check elision (see `examples/49_verified_contracts.tek`). Inspect proven contracts, termination counts, layouts, and bounds-check elision with `tektite inspect <fn> file.tek --json`.

---

## 5. Algebraic Effects, Capability-Gated `SysRaw` & Contract-Checked `trusted`

Side effects (`Fs`, `Net`, `Clock`, `Rand`, `Trace`, `Mount`, `NineP`, `SysRaw`) are tracked explicitly via `needs`:

- Pure functions compile to **~15.5 KB** standalone native binaries with **zero runtime initialization**.
- Low-level OS/FFI primitives require `needs SysRaw`, a `trusted { ... }` block, AND explicit manifest permission (`capabilities = ["sys_raw"]` in `tektite.toml`).
- Attach statically discharged preconditions directly to `trusted` blocks (`trusted requires(pred) { ... }`, `E0706`) and `extern "C"` declarations (`where`/`ensures`), and audit for bare `trusted` blocks with `tektite lint --strict-trusted` (`W007`).

---

## 6. Transparent External Schemas (`//! schema:`)

Compile FIX SBE XML, Protobuf (including gRPC `service` effects), FlatBuffers, and OpenAPI JSON directly into `.tek` AST items—zero `protoc`, zero JVM, zero `build.rs`:

```tektite
//! schema: examples/schemas/kv_rpc.proto
```

---

## 7. Multi-File Projects, Tooling & Formal Verification

- **Multi-file imports:** `import lib_store` resolves sibling `lib_store.tek` (or `src/lib_store.tek`).
- **Toolchain commands:**
  - `tektite check`, `tektite lint`, `tektite fmt`, `tektite fix`, `tektite highlight`
  - `tektite test`, `tektite test --dst --seed=42`, `tektite bench --json`
  - `tektite run`, `tektite build --release`, `tektite build --standalone`, `tektite build --target wasm32-wasip2`
  - `tektite lsp`, `tektite dev`, `tektite repl`, `tektite top`, `tektite sim`, `tektite verify`
  - `tektite new`, `tektite add`, `tektite doc`, `tektite schema`, `tektite codegen`, `tektite inspect`, `tektite completions`

## 8. Systems Programming Extensions

- **Tagged `enum` Payloads & Exhaustive `match` (`E0215`):**
  ```tek
  pub enum MuxEvent {
      Resize(i64, i64),
      Signal(i64),
      Exit(i64),
      Closed,
  }
  ```
  Missing variants without a wildcard `_` arm emit structured compile-time error `E0215`.
- **Owned Heap `struct`s, Field Mutation & `trait` / `impl` (`E0216`):**
  Construct structs (`Counter { value: 10, step: 5 }`), mutate fields (`c.value = 30`), and define zero-cost statically dispatched methods via `trait` + `impl Trait for Type`. Missing trait methods emit `E0216`.
- **Capability-Gated `extern "C"` FFI (`E0305`):**
  Declare C symbols with `extern "C" fn ...`. Calling any `extern "C"` function outside a `trusted { ... }` block or without `SysRaw` granted in `tektite.toml` is rejected with `E0305`.
- **Multi-Package Workspaces & `[[bin]]` Targets:**
  Declare `[workspace] members = [...]`, multiple `[[bin]]` binaries (`tektite build --bin <name>`), and `[ffi]` native library links in `tektite.toml`.
- **Ergonomics & Deterministic RAII:**
  - **`f"..."` String Interpolation:** `f"dial 9p!{host}:{port + 1}"` auto-formats strings, integers, booleans, and `Bytes`.
  - **Stdlib Method Syntax:** Call `.len()`, `.trim()`, `.contains(...)`, `.split_get(...)`, `.push(...)`, `.map(|x| ...)`, `.filter(|x| ...)`, `.fold(init, |a, x| ...)`, `.read_u32_le(0)`, `.to_str()` directly on values.
  - **Built-in `Option<T>` & `Result<T, E>` + Typed `?`:** Use `Some(v)`, `None`, `Ok(v)`, `Err(e)`, `.is_ok()`, `.unwrap()`, `.unwrap_or(def)`, and `?` inside `-> Result<T, E>` functions.
  - **Automatic Scope-Exit RAII Drops:** Owned `Vec`, `Map`, `Bytes`, heap `struct`, and tagged `enum` handles are deterministically freed at lexical scope exit without a garbage collector (0 leaked handles across unbounded loops).
  - **Generics & Module Privacy (`E0217`):** Write generic functions/structs (`fn pick_max<T>`, `struct Pair<A, B>`), selective imports (`import mod_a::{sym}`), qualified calls (`mod_b::sym(...)`), and private-by-default encapsulation (private helpers in sibling modules are automatically isolated; cross-module private calls emit `E0217`).
  - **First-Class Capturing Closures & Native C11 Concurrency:** Pass/return capturing closures (`let f = |x| x * factor + offset; apply(f, 6)`) and spawn real OS threads (`thread_spawn(|| ...)` / `thread_join`) with lock-free `atomic_*`, `mutex_*`, and bounded MPMC `sync_chan_*` — compiling with **zero Rust runtime** on Linux/macOS (`pthreads` + `<stdatomic.h>`) and Windows (Win32 `CreateThread` / `CRITICAL_SECTION` / `CONDITION_VARIABLE`).
  - **5-Target Native Cross-Compilation & Zero-Toolchain `--standalone`:** `tektite build --release --target <linux-x86_64 | linux-arm64 | macos-arm64 | windows-x86_64 | windows-arm64>` with automatic pure-Rust Mach-O 64-bit `LC_CODE_SIGNATURE` ad-hoc signing for Apple Silicon macOS; add `--standalone` to compile directly to native executables across all 5 targets with zero external `cc`/`ld`/`zig`/`libc` (`PATH=""`), including heap `Vec`, `Map`, `ByteBuf`, `IntArr`, `Str`, `f"..."`, and `Slice` support.
