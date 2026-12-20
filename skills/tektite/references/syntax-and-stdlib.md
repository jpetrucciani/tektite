# Tektite Syntax, Builtins, Stdlib & Project Reference

Quick reference for writing idiomatic `.tek` programs without guessing syntax or API names.

---

## 1. Core Surface Syntax

- **Scalars:** `i8`, `i16`, `i32`, `i64`, `isize`, `u8`, `u16`, `u32`, `u64`, `usize`, `f32`, `f64`, `bool`
- **Built-in types:** `Str`, `Path`, `Slice<T>`, `Vec<T>`, `Map<K, V>`, `Option<T>`, `Result<T, E>`
- **Bindings:** `let x = 42` (immutable), `var acc = 0` (mutable)
- **Loops & control flow:** `for i in 0..n { ... }`, `while cond { ... }`, `if c { ... } else { ... }`, `match val { ... }`
- **Functions & methods:** `pub fn foo(a: i64, inout b: i64) -> i64 { ... }` (functions are private by default; cross-module private calls emit `E0217`)
- **Closures & higher-order ops:** `let scaled = nums.map(|x| x * factor)` / `.filter(|x| ...)` / `.fold(0, |acc, x| acc + x)`
- **String interpolation:** `f"host={host} port={port + 1} ok={true}"`
- **Cleanup & errors:** `defer sqlite_close(db)` (runs on normal exit, `return`, and `?`); `expr?` inside `-> Result<T, E>` (or `< 0` error-code propagation); `expr catch |e| fallback`
- **Inline tests:** `test "name" { assert(cond); assert_eq(a, b); assert_str_eq(s, "ok") }`

### Structs, Enums, Match, Traits & Generics

```tek
pub struct Counter { value: i64, step: i64 }

pub enum Event {
    Resize(i64, i64),
    Exit(i64),
    Closed,
}

pub trait Measurable {
    fn score(self) -> i64
}

impl Measurable for Counter {
    fn score(self) -> i64 {
        return self.value + self.step
    }
}

pub fn handle(ev: Event) -> i64 {
    // `match` arms take expressions (use `return match ...` or assign to a variable)
    return match ev {
        Event::Resize(w, h) => w * h,
        Event::Exit(code) => code,
        Event::Closed => 0,
    }
}
```

### Clap-Grade CLI (`derive(Cli)`)

```tek
cmd(name = "mytool", version = "0.1.0", about = "Example CLI")
derive(Cli)
struct Args {
    arg(short = "H", env = "APP_HOST", help = "Bind host")
    host: Str = "127.0.0.1",

    arg(short = "p", env = "APP_PORT", help = "Bind port")
    port: i64 = 8080,

    arg(short = "f", choices = "text,json", help = "Output format")
    format: Str = "text",

    arg(short = "v", help = "Verbose output")
    verbose: bool = false,
}

pub fn main() -> i64 {
    let args = Args::parse()
    let _ = str_print(f"{args.host}:{args.port} ({args.format})")
    return 0
}
```

Built-in derives: `derive(Json, Toml, Cli, Mcp, JsonSchema, Parquet)` — zero proc-macros, zero `build.rs`.

---

## 2. Core Native Builtins & Method Syntax

All container/string handles are deterministically freed at lexical scope exit via RAII (0 leaks across loops).

| Domain                       | Free Functions & Methods                                                                                                                                                    | `--standalone` Safe?              |
| :--------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------- |
| **Strings (`Str`)**          | `str_len` (`.len()`), `str_concat`, `str_eq`, `str_slice`, `str_byte_at`, `str_from_i64`, `str_print` (`.print()`), `f"..."`                                                | **Yes**                           |
| **Strings (extended)**       | `str_trim` (`.trim()`), `str_contains` (`.contains`), `str_starts_with`, `str_ends_with`, `str_split_count`, `str_split_get`, `str_replace`, `str_to_i64`, `str_blake3_i64` | Full runtime (`--release`)        |
| **`Vec<i64>`**               | `[1, 2, 3]`, `vec_new()`, `vec_push`, `vec_pop`, `vec_get`, `vec_set`, `vec_len`, `vec_sum`, `vec_free` (`.push`/`.len`/`.map`/`.filter`/`.fold`)                           | **Yes** (core ops)                |
| **`Map<i64, i64>`**          | `map_new()`, `map_set`, `map_get(m, k, default)`, `map_has`, `map_del`, `map_len`, `map_free`                                                                               | **Yes**                           |
| **`ByteBuf`**                | `buf_new(cap)`, `buf_push`, `buf_push_str`, `buf_get`, `buf_len`, `buf_as_slice`, `buf_free`                                                                                | **Yes**                           |
| **`IntArr`**                 | `arr_new(n)`, `arr_resize`, `arr_get`, `arr_set`, `arr_len`, `arr_free`                                                                                                     | **Yes**                           |
| **Binary `Bytes`**           | `bytes_new()`, `bytes_from_str`, `bytes_to_str`, `.push_u16_be`, `.push_u32_le`, `.read_u16_be`, `.read_u32_le`, `bytes_slice`                                              | Full runtime (`--release`)        |
| **Option / Result**          | `Some(v)`, `None`, `Ok(v)`, `Err(e)`, `.is_some()`, `.is_none()`, `.is_ok()`, `.is_err()`, `.unwrap()`, `.unwrap_err()`, `.unwrap_or(def)`                                  | **Yes**                           |
| **Assertions**               | `assert(cond)`, `assert_eq(a, b)`, `assert_str_eq(a, b)`, `assert_contains(hay, needle)`                                                                                    | **Yes** (core ops)                |
| **CLI & Env**                | `cli_arg_count()`, `cli_arg(i)`, `cli_argv0()`, `env_get(k)`, `env_has(k)`, `cwd_str()`, `eprint_str(s)`, `stdin_read_line()`                                               | Full runtime (`--release`)        |
| **Zero-Runtime Concurrency** | `thread_spawn`, `thread_join`, `atomic_*`, `mutex_*`, `sync_chan_*`                                                                                                         | `--release` (`RuntimeTier::None`) |

---

## 3. Standard Library Module Index (41 `std::*` Modules)

Import with `import std::<module>` (or sibling modules with `import my_mod` / `import my_mod::{sym}`):

- **Data, Storage & Search:** `std::arrow`, `std::table`, `std::parquet`, `std::csv`, `std::sqlite`, `std::vec`, `std::json`, `std::toml`, `std::bytes`, `std::regex`, `std::compress`
- **Crypto & Auth:** `std::crypto` (BLAKE3, SHA-256/512, SHA3, ML-KEM-768, X25519, Ed25519, ChaCha20-Poly1305, AES-256-GCM, OS CSPRNG), `std::auth` (Argon2id, JWT, signed cookies, CSRF, RBAC)
- **Plan 9 & Unix:** `std::ns` (union namespaces), `std::ninep` (9P2000), `std::ninep_l` (9P2000.L), `std::rfork` (monotone capability attenuation), `std::pipe` (`RingPipe` & SIMD `UnixPipeline`), `std::plumber`, `std::nursery`, `std::chan`, `std::mux`
- **Networking, Web, CLI & TUI:** `std::net` (TCP/UDP/Unix + PQ `X25519MLKEM768` TLS 1.3 & mTLS), `std::net_l3`, `std::http`, `std::web`, `std::web_http`, `std::web_router`, `std::db` (Postgres/Redis wire), `std::config`, `std::log`, `std::tui` (Elm-architecture TUI), `std::cli`, `std::mcp`, `std::fs`, `std::io`, `std::sys`, `std::sys_raw`
- **Testing, Simulation & Tracing:** `std::test`, `std::sim`, `std::trace`

---

## 4. Project Manifest (`tektite.toml`), Shebangs & External Schemas

```toml
[package]
name = "my_service"
version = "0.1.0"
edition = "2026"
capabilities = ["sys_raw"] # Only include if code uses `needs { SysRaw }` + `trusted`

[[bin]]
name = "my_service"
path = "src/main.tek"

[build]
runtime = "auto" # "auto" | "none" | "core" | "full"
```

- **Workspaces:** `[workspace] members = ["crates/a", "crates/b"]` with `tektite build --bin <name>`.
- **Transparent schemas (zero `protoc`/JVM/`build.rs`):** put `//! schema: examples/schemas/kv_rpc.proto` (path resolved relative to the `.tek` file; supports Protobuf/gRPC, FIX SBE XML, FlatBuffers, OpenAPI JSON) at the top of a `.tek` file.

### Single-File Shebang Scripts (~1.6 ms warm cache)

```tek
#!/usr/bin/env -S tektite run
pub fn main() -> i64 needs { Stdout } {
    let _ = str_print("hello from cached native tektite")
    return 0
}
```

---

## 5. Reference Examples by Task (in `examples/`)

| Need                                                                       | Example to Read                                                           |
| :------------------------------------------------------------------------- | :------------------------------------------------------------------------ |
| Verified contracts, `ensures`, `old(x)`, `invariant`, `decreases`, `total` | `examples/49_verified_contracts.tek`                                      |
| `f"..."`, methods, `Option`/`Result`, `?`, closures, zero-leak RAII        | `examples/32_ergonomics_fstr_methods_raii.tek`                            |
| Clap-grade `derive(Cli)` + subcommands + completions                       | `examples/35_cli_clap_demo.tek`                                           |
| Multi-module static CLI toolkit (`tektite.toml`, `[[bin]]`, `SysRaw`)      | `examples/47_static_toolkit_cli/`                                         |
| Multi-package workspace                                                    | `examples/46_workspace_multibin/`                                         |
| Pure-`.tek` HTTP/1.1 web server & HTMX app                                 | `examples/44_pure_tek_web_server.tek`, `examples/42_htmx_todo_webapp.tek` |
| Bubbletea Elm-architecture TUI (`std::tui`)                                | `examples/45_bubbletea_tui.tek`                                           |
| SQLite + Plan 9 9P2000 app                                                 | `examples/30_pure_tek_sqlite_9p_app.tek`                                  |
| Post-quantum SSH `mlkem768x25519` & mTLS                                   | `examples/48_pq_ssh_kex_and_mtls.tek`                                     |
| MCP JSON-RPC 2.0 server                                                    | `examples/39_mcp_server.tek`                                              |
| Zero-copy `BitStruct` packet parsing                                       | `examples/15_network_packet_parser.tek`                                   |
| Arrow/Parquet DataFrames & ETL                                             | `examples/02_dataframe_parquet.tek`, `examples/08_log_etl.tek`            |
| C FFI & Python `abi3` / PyCapsule extension                                | `examples/03_ffi_and_python.tek`                                          |
| Deterministic simulation & WAL crash fuzzing                               | `examples/16_dst_consensus_sim.tek`, `examples/21_wal_kv_dst.tek`         |
