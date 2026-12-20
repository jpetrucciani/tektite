---
name: tektite
description: Write, verify, optimize, and ship idiomatic Tektite (.tek) systems, CLI, web, data, and scripting programs using Mutable Value Semantics, decidable contracts (where/ensures/invariant/decreases/total), capability-gated effects, and the JSON-first tektite CLI workflow.
---

# Tektite (`.tek`) Authoring Playbook

Use this skill whenever writing, editing, debugging, or auditing **Tektite** (`.tek`) programs.

## 1. Core Language Model (Think MVS, Not Borrow-Checker Lifetimes)

- **Zero-GC Mutable Value Semantics:** No `'a` lifetime annotations, no `Arc<RefCell<T>>`, no mandatory GC or global runtime.
  - Immutable bindings: `let x = 42`
  - Mutable bindings: `var acc = 0`
  - Exclusive in-place mutation across calls: `fn scale(inout x: i64, k: i64)` called as `scale(inout v, 3)` (aliasing two `inout` or `inout`+borrow of the same root is rejected with `E0301`).
  - Linear resources (`linear struct`, `sink` params): must be consumed on every path or released via `defer h.close()` (`E0401`/`E0402`/`E0403`).
  - Deterministic RAII: `Vec`, `Map`, `Bytes`, owned heap `struct`s, and tagged `enum`s are freed automatically at scope exit.
  - Error handling: `-> T ! Err` or `Result<T, E>` / `Option<T>`, propagated with `?` (runs `defer`s first) or handled with `expr catch |e| fallback`.
  - String interpolation: `f"host={host} port={port + 1}"`.

## 2. Decidable Contracts (Rattle-Style Correctness Without SMT Hangs)

Tektite includes a fuel-bounded, microsecond linear-arithmetic / difference-constraint solver (`DEFAULT_FUEL = 10_000`) that emits concrete integer counterexamples on failure:

```tek
total
pub fn sum_to(n: i64) -> i64
    where n >= 0
    ensures result >= 0
{
    var i = 0
    var acc = 0
    while i < n invariant 0 <= i && i <= n && acc >= 0 decreases n - i {
        acc = acc + i
        i = i + 1
    }
    return acc
}

pub fn bump(inout x: i64)
    where x >= 0
    ensures x == old(x) + 1
{
    x = x + 1
}
```

- **`where`**: caller-discharged preconditions (`E0701`). Unlocks zero-cost bounds-check elision on `buf[i]`, `buf[lo..hi]`, and `BitStruct.view(buf)`.
- **`ensures`**: callee-proved postconditions (`E0703`), supporting `result` and `old(param)` for `inout` params. Automatically propagated into callers!
- **`invariant`**: loop base-case + inductive preservation (`E0704`), assumed after loop exit alongside negated loop guard.
- **`decreases` + `total`**: termination proofs (`E0705`) for `while` loops and recursive functions (including Euclidean `a % b` remainder bounds `0 <= a % b < b`).
- **`trusted requires(...)` & `extern "C"` contracts**: discharge safety preconditions _at the entry_ of `trusted` blocks (`E0706`) and C FFI calls (`E0701`).

See [references/contracts-and-effects.md](references/contracts-and-effects.md) for all diagnostic codes (`E02xx`–`E07xx`, `W001`–`W007`) and `BitStruct` patterns, and [references/syntax-and-stdlib.md](references/syntax-and-stdlib.md) for surface syntax, builtin container/string APIs, the 41 `std::*` modules, `tektite.toml` manifests, and representative examples.

## 3. Capability-Gated Effects (`needs` & `SysRaw`)

- Declare side effects explicitly on functions: `needs { Stdout, Fs, Net, Db, Clock, Rand, Env, Trace, Mount, NineP, Par, SysRaw }`.
- Pure functions (`needs` omitted) compile to tiny zero-runtime binaries (`~15.6 KB` ELFs).
- Low-level OS primitives and `extern "C"` require **all three**:
  1. `needs { SysRaw }` on the function,
  2. `trusted requires(...) { ... }` around the call, and
  3. `capabilities = ["sys_raw"]` in `tektite.toml` (granted by the root package).

## 4. Mandatory Agent Verification Loop

Run these commands after every edit — never guess when the compiler gives exact JSON answers:

1. **Fast structured check (< 5 ms warm):**
   ```bash
   tektite check --error-format=json path/to/file.tek
   ```
   Read `counterexample` and `suggested_edits` directly from the JSONL output.
2. **Inspect elided bounds, purity & proved contracts:**
   ```bash
   tektite inspect my_fn path/to/file.tek --json
   ```
   Verify `bounds_checks_elided == bounds_checks_total`, `ensures_proved`, `invariants_proved`, `termination_proved`, `trusted_contracts_proved`, and `bare_trusted_blocks == 0`.
3. **Strict static lint (`W001`–`W007`):**
   ```bash
   tektite lint --strict-trusted --deny-warnings path/to/file.tek
   ```
4. **Format, test, simulate, and build:**
   ```bash
   tektite fmt path/to/file.tek
   tektite test path/to/file.tek
   tektite build --standalone --release path/to/file.tek -o app   # zero external cc/ld/zig/libc
   tektite build --release path/to/file.tek -o app_o3            # C11/LLVM -O3 + full std::*
   ```
5. **For stateful/distributed protocols:** run `tektite sim` (deterministic simulation) and `tektite verify` (built-in TLA+ BFS model checker).

## 5. Choosing Build Modes & 5-Target Cross-Compilation

| Mode                          | Command                                                                 | When to Use                                                                                                                                                                                                                                                                                                           |
| :---------------------------- | :---------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Zero-toolchain standalone** | `tektite build --standalone [--release] [--target <t>] file.tek -o out` | Pure compute + `Stdout` + zero-libc heap containers (`Vec`, `Map`, `ByteBuf`, `IntArr`, `Str`, `f"..."`, `Slice`, `ConstArray`). Works with `PATH=""` (no `cc`/`ld`/`zig`/`libc`) across all 5 targets (`linux-x86_64`, `linux-arm64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`). Tiny binaries (~2.5–17 KB). |
| **Optimizing AOT (`-O3`)**    | `tektite build --release [--static] [--target <t>] file.tek -o out`     | Maximum throughput (128-bit SIMD / C11 `-O3` / LLVM) or apps using full `std::*` modules (HTTP, TLS, SQLite, Parquet, TUI, CLI, crypto, threads). Auto-links cross-target sysroots and ad-hoc signs Apple Silicon Mach-O binaries.                                                                                    |
| **WebAssembly**               | `tektite build --target wasm32-wasip2 file.tek -o out.wasm`             | Sandboxed WASI Preview 2 modules (< 2 ms emit).                                                                                                                                                                                                                                                                       |
| **C / Python Libraries**      | `tektite build --emit=staticlib` / `--emit=cdylib`                      | Embeddable `export(c)` libraries with auto `.h` headers or zero-copy `export(python)` `abi3`/PyCapsule extensions.                                                                                                                                                                                                    |
