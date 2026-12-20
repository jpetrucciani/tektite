# 01. Tektite Language Specification (v0.1)

## 1. Design Philosophy

Tektite aims for **Python-level readability** paired with **C++/Rust-beating performance** and **capability-gated safety**.

Key design bets:

- **Mutable Value Semantics (MVS):** Values are logically unaliased. No `&'a mut` lifetime annotations, no reference cycles, no data races.
- **Linear Resource Types:** OS handles (`File`, `Socket`, `Arena`, `ParquetWriter`) must be consumed exactly once along every control-flow path.
- **Decidable Refinement Types:** Compile-time numeric and structural invariants (`i < arr.len`, `len > 0`) eliminate bounds checks and enable safe SIMD.
- **Typed Effects:** Side effects and capabilities (`Fs`, `Net`, `Clock`, `Rand`, `Alloc`, `Async`, `Par`, `Py`, `SysRaw`, `Trace`) are part of function signatures and resolved statically via monomorphization.

---

## 2. Syntax Overview

```tektite
// Pure function: no `needs` clause means guaranteed pure & thread-safe
fn dot_product(a: Slice<f64>, b: Slice<f64>) -> f64
    where a.len == b.len
{
    var acc = 0.0
    for i in 0..a.len {
        acc += a[i] * b[i]
    }
    return acc
}
```

### Nullability (`T` vs `T?`) & Error Handling (`T ! E`)

- Every type `T` is **strictly non-null** by default; nullable values are `T?` with flow-sensitive narrowing.
- Fallible functions return `T ! E` (no exceptions, no unwinding); `?` propagates errors, `catch` handles them inline.

---

## 3. Memory Model: Mutable Value Semantics (MVS) + Linear Types

- `x: T` (default, **borrow/read-only**): Zero-copy read-only view.
- `inout x: T` (**in-place mutation**): Exclusive mutable access proven non-aliasing at the call site.
- `sink x: T` (**move/consume**): Transfers ownership without copying. Required for linear types.
- **CoW with Perceus-Style Reuse:** Dynamic containers (`Vec<T>`, `Str`, `Map<K, V>`, `Table<S>`) mutate in-place when refcount == 1 (or uniqueness is statically proven). No reference cycles, no GC.
- **Linear Types (`linear struct`):** Cannot be implicitly dropped or duplicated; every path (including `?`) must consume or return them (`defer` supported).

---

## 4. Decidable Refinement Types

```tektite
type NonEmpty<T> = Slice<T> where self.len > 0
type Port = u16 where self >= 1 && self <= 65535
```

Restricted to linear integer arithmetic / difference constraints, intervals, and length facts. Runs in microseconds per function—never invokes an unbounded SMT solver—and emits concrete counterexamples on failure.

---

## 5. Typed Effects & Capability-Gated `SysRaw`

```tektite
fn process_file(path: Path) -> usize ! IoError
    needs { Fs }
{
    let data = Fs.read_bytes(path)?
    return data.len
}
```

### Capability-Gated `SysRaw` & `trusted` Boundaries

- Raw pointers, unchecked casts, and direct OS syscalls require the `SysRaw` effect.
- A library encapsulates `SysRaw` behind a safe, linear-typed API using a `trusted` block:

```tektite
pub fn unshare_user_ns() -> NamespaceHandle ! OsError
    needs { SysRaw }
{
    trusted {
        let rc = sys.raw_syscall(SYS_UNSHARE, CLONE_NEWUSER)
        if rc < 0 { return err(OsError.from_errno(-rc)) }
        return NamespaceHandle { fd: rc }
    }
}
```

- **Manifest Enforcement:** The compiler rejects `SysRaw` or `trusted` in any package that does not declare `capabilities = ["sys_raw"]` in `tektite.toml`, and rejects building any application whose root `tektite.toml` does not explicitly grant `sys_raw` to that dependency.

---

## 6. Zero-Copy Wire Structs (`bitstruct`) & Compile-Time Assets (`embed`)

### Endian-Aware `bitstruct` (For SBE, `pgwire`, 9P, HTTP/2, Binary Protocols)

`bitstruct` defines exact wire-layout views directly over `Slice<u8>` with zero copies, explicit endianness, and refinement-checked bounds:

```tektite
endian(little)
bitstruct SbeMessageHeader {
    block_length: u16,
    template_id:  u16,
    schema_id:    u16,
    version:      u16,
}

fn parse_header(buf: Slice<u8>) -> SbeMessageHeader
    where buf.len >= SbeMessageHeader.SIZE
{
    // Zero-copy view; bounds check statically elided
    return SbeMessageHeader.view(buf)
}
```

### Compile-Time Asset Embedding

Built-in `embed_str("path")` and `embed_asset("path")` (Brotli-11 + Gzip-9 pre-compressed with BLAKE3 `ETag` and MIME header) embed static files directly into the binary's read-only data section for single-binary web UIs, SQL migrations, and templates (strictly confined inside the project root).

---

## 7. Concurrency Model

- **Data Parallelism (`par for` / `par_map`):** Requires `needs { Par }`. Work-stealing pool with zero `Send`/`Sync` boilerplate.
- **Structured Async I/O:** Requires `needs { Async }`. Built on `io_uring` (Linux), `kqueue` (macOS), and `IOCP` (Windows) with lexical `async.scope`.
