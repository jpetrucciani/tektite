# Plan 9 & Unix Primitives

Tektite treats classic Unix composition and Plan 9's cleanest systems abstractions as **first-class, memory-safe, zero-boilerplate runtime primitives** rather than fragile shell glue.

---

## 1. Per-Process Union Namespaces (`std::ns`)

Every Tektite process or task can construct an isolated virtual filesystem tree (`Namespace`) supporting Plan 9 bind semantics:

- `MREPL` — replace target mount point
- `MBEFORE` — overlay before existing union entries (highest lookup priority)
- `MAFTER` — fall through after existing union entries

Built-in synthetic filesystems mount cleanly into the same namespace:

- **`MemTreeFs`** — in-memory hierarchical directory & file tree
- **`CtlStatusFs`** — Plan 9-style `/ctl` + `/status` + `/trace` control endpoints for live service introspection
- **Live 9P2000 client mounts** — mount remote TCP/Unix 9P2000 servers directly under `/srv/...`

---

## 2. Linux-Mountable 9P2000 Server & Client (`std::ninep`, `std::net`)

Tektite implements the full 9P2000 wire protocol (`Tversion`, `Tattach`, `Twalk`, `Topen`, `Tread`, `Twrite`, `Tclunk`, `Tstat`, `Twstat`, `Tcreate`, `Tremove`, and directory `Tread` stat encoding), usable over both TCP and Unix domain sockets via Plan 9 dial strings:

```text
tcp!127.0.0.1!5640
unix!/tmp/tektite-ctl.sock
9p!127.0.0.1!5640
```

Any service exposing a `CtlStatusFs` over 9P2000 can be inspected live with:

```bash
tektite top tcp!127.0.0.1!5640
```

---

## 3. Monotone `rfork` Capability Sandboxing (`std::rfork`)

Inspired by Plan 9's `rfork(2)` and Capsicum, Tektite models child capability sets as a **strictly monotone lattice (`CapMask`)**:

- Capabilities (`NET`, `FS_READ`, `FS_WRITE`, `ENV`, `SPAWN`, `SYS_RAW`, `NS_BIND`) can only be **dropped**, never escalated.
- Child tasks inherit a subset mask (`child ⊆ parent`) and belong to structured **`NoteGroup`** cancellation scopes (`std::nursery`).
- These invariants are formally model-checked with `everystate` across every reachable schedule in [`tla/RforkNursery.tla`](../tla/RforkNursery.tla) ([Verification Ledger](/VERIFICATION)).

---

## 4. 4.4 GB/s Parallel SIMD Unix Pipelines (`std::pipe`)

`UnixPipeline` combines Unix filter ergonomics with zero-copy chunk splitting, Rayon parallelism, `memchr` / Aho-Corasick / DFA `RegexSet` matching, and streaming BLAKE3/LZ4 framing (`RingPipe`, `CtlDataPipe`):

- **Measured throughput:** **4.35 GB/s** on 1,000,000 lines (52.8 MB) with multi-literal grep + BLAKE3 hashing (**11.46 ms** end-to-end, **20.8× faster** than Python).

---

## 5. Regex Plumbing (`std::plumber`)

Inspired by Plan 9's `plumber(4)`, `PlumbRouter` compiles declarative regex routing rules into a single DFA `RegexSet` so file paths, URLs, trace IDs, and log lines route deterministically in O(n) single-pass time.

---

## Runnable Examples

- [`examples/24_plan9_namespace_9p.tek`](../examples/24_plan9_namespace_9p.tek) — Union namespace `MREPL`/`MBEFORE`/`MAFTER` + 9P2000 protocol roundtrip + `CtlStatusFs`
- [`examples/25_plan9_unix_toolkit.tek`](../examples/25_plan9_unix_toolkit.tek) — Live 9P2000 dialer, `rfork` capability narrowing, `PlumbRouter`, and 4.4 GB/s `UnixPipeline`
- [`examples/30_pure_tek_sqlite_9p_app.tek`](../examples/30_pure_tek_sqlite_9p_app.tek) — Pure `.tek` standalone AOT binary combining SQLite WAL, Plan 9 namespace, closures, `?`, and `match` (**0.74 ms** exec)
