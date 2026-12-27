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
  - Error handling & ergonomics: `-> T ! Err` or `Result<T, E>` / `Option<T>`, propagated with `?` (runs `defer`s first), `expr catch |e| fallback`, short-circuiting coalescing `opt ?? fallback`, pattern checks `x is Pattern` / `if opt is Some(v) && v > 0 { ... }`, guarded unwrap `let Some(v) = opt else { return -1 }`, and brace/trailing-block closures (`xs.filter { x => x > 0 }.map { x => x * 2 }`).
  - String interpolation: `f"host={host} port={port + 1}"`.
  - Native GUI, full-stack WASM & zero-dep media/format stdlib: `std::dom` + `std::dom_ui` + `std::dom_charts` (55+ Obsidian & Crimson browser WASM UI components, Power-User DataGrid, Query Filter DSL, 50,000-row VirtualScroller, pure-WASM SVG charts with hover tooltips, `embed_wasm("frontend.tek")`, and O(ready) `epoll` SSE Pub/Sub Hub + Redis/PG multi-replica bridges), `std::ui` (22 zero-dep native desktop widgets: `split_begin`, `tabs`/`tab_active`, `kpi`, AA SDF `sparkline`, clickable `table_begin`/`table_row`, `checkbox`, `radio`, interactive `slider`/`slider_value`, `switch`, `input`, `scroll_begin`, floating `toast`, live hover/key/resize + PNG/SVG + 3-OS X11/Win32/AppKit windowing, scaffold via `tektite new <dir> --template wasm-app|native-gui`), `std::image` (PNG/BMP/PPM), `std::audio` (PCM/ADSR/WAV), `std::svg`, `std::yaml`, `std::cbor`, `std::msgpack`, `std::md`, `std::lz4`, `std::zip`, `std::git`, `std::tasks`.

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

See [references/contracts-and-effects.md](references/contracts-and-effects.md) for all diagnostic codes (`E02xx`–`E07xx`, `W001`–`W023`) and `BitStruct` patterns, and [references/syntax-and-stdlib.md](references/syntax-and-stdlib.md) for surface syntax, builtin container/string APIs, the 61 `std::*` modules, `tektite.toml` manifests, and representative examples.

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
3. **Strict static lint (`W001`–`W023`, plus `--fix`) & profiling:**
   ```bash
   tektite lint --strict-trusted --deny-warnings path/to/file.tek
   tektite lint --fix path/to/file.tek
   tektite profile path/to/file.tek --top 15
   ```
4. **Format, test (call-graph `--changed`, allocation budgets, scoped `with` mocks), query live APIs, and build:**
   ```bash
   tektite fmt path/to/file.tek
   tektite test --changed path/to/file.tek                       # skips tests whose call graph didn't change
   tektite map path/to/dir --docs                                # query live module/function signatures + docs
   tektite show my_fn path/to/dir --docs                         # inspect a single symbol without grepping
   tektite build --standalone --release path/to/file.tek -o app  # zero external cc/ld/zig/libc
   tektite build --release path/to/file.tek -o app_o3            # C11/LLVM -O3 + full std::*
   ```
   - Use `with Fs = MemFs { ... }`, `with Net = Loopback { ... }`, `with Tasks = Deterministic { ... }`, or `with MyEffect = FakeHandler { ... }` for scoped zero-cost effect mocking and deterministic `task_race2` / `task_sleep_ms` testing.
   - Annotate zero-allocation hot-path tests with `budget(max_heap_allocs = 0) test "name" { ... }` (or `test_budget_reset()` + `assert_max_allocs(0)`).
5. **For stateful/distributed protocols:** run `tektite sim` (deterministic simulation) and `tektite verify` (built-in TLA+ BFS model checker).

## 5. Choosing Build Modes & 5-Target Cross-Compilation

| Mode                          | Command                                                                 | When to Use                                                                                                                                                                                                                                                                                                           |
| :---------------------------- | :---------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Zero-toolchain standalone** | `tektite build --standalone [--release] [--target <t>] file.tek -o out` | Pure compute + `Stdout` + zero-libc heap containers (`Vec`, `Map`, `ByteBuf`, `IntArr`, `Str`, `f"..."`, `Slice`, `ConstArray`). Works with `PATH=""` (no `cc`/`ld`/`zig`/`libc`) across all 5 targets (`linux-x86_64`, `linux-arm64`, `macos-arm64`, `windows-x86_64`, `windows-arm64`). Tiny binaries (~2.5–17 KB). |
| **Optimizing AOT (`-O3`)**    | `tektite build --release [--static] [--target <t>] file.tek -o out`     | Maximum throughput (128-bit SIMD / C11 `-O3` / LLVM) or apps using full `std::*` modules (HTTP, TLS, SQLite, Parquet, TUI, CLI, crypto, threads). Auto-links cross-target sysroots and ad-hoc signs Apple Silicon Mach-O binaries.                                                                                    |
| **WebAssembly**               | `tektite build --target wasm32-wasip2` / `--target wasm-site`           | Sandboxed WASI Preview 2 modules (< 2 ms emit), or `--target wasm-site` to export a zero-backend static site (`app.wasm`, `boot.js`, `ui.css`, `favicon.svg`, `index.html`) for GitHub Pages / S3 with `localStorage` persistence.                                                                                    |
| **C / Python Libraries**      | `tektite build --emit=staticlib` / `--emit=cdylib`                      | Embeddable `export(c)` libraries with auto `.h` headers or zero-copy `export(python)` `abi3`/PyCapsule extensions.                                                                                                                                                                                                    |

## 6. Full-Stack Pure-`.tek` WASM WebApps & Realtime SSE (`std::dom`, `std::dom_ui`, `std::dom_charts`)

Build zero-JS, strict-CSP (`script-src 'self' 'wasm-unsafe-eval'; style-src 'self'`) full-stack web apps compiled into a single static native binary (`~1.5 MB`, ~4 MB RSS):

- **1-Line Server Wiring (`server.tek`):**
  - `let wasm = embed_wasm("frontend.tek")` compiles `.tek` → `.wasm` + tree-shaking DCE + Brotli-11/Gzip-9 at build time.
  - `dom_ui::static_routes(router, wasm)` registers zero-FFI static routes for `/app.wasm` (Brotli-11), `/ui.css` (auto-Gzip), `/boot.js` (auto-Gzip), and `/favicon.svg` (auto-Gzip).
  - Return `dom_ui::page_shell(title, csrf, body)` with `dom_ui::security_headers()` on `GET /`.
- **Realtime Multi-User SSE & Multi-Replica Scaling (`server.tek` + `frontend.tek`):**
  - Server: `web_sse_subscribe(conn, "user:alice,role:admin")` detaches sockets into the O(ready) `epoll` SSE Hub (`~0.77 KB/sub`, bounded `64 KiB` queue with slow-consumer eviction); fan out via `web_hub_publish(topic, event, json_data)`. Scale horizontally with `web_hub_bridge_redis(addr, channel)` or `web_hub_bridge_pg(addr, user, db, pass, channel)`.
  - Browser WASM: `dom::sse_open("/api/events", "on_sse")` receives live events directly in `.tek`.
- **Stores, Query DSL, Auto-Tables & Power-User Components (`frontend.tek`):**
  - **Persistent vs Ephemeral Stores:** Normal store names (`"notes"`, `"kanban"`) auto-persist to `localStorage` for offline-first sync (`dom::queue_sync`); `_`-prefixed names (`"_sel"`, `"_svcs"`) are **in-memory only** (never persist stale UI selection across reloads).
  - **Numeric Sort & Structured Query DSL:** `dom::store_sort(tbl, field, asc)` sorts numbers numerically (`-12.5 < 190 < 3120`) before collator fallback; `dom::store_filter(tbl, q, fixed)` supports plain text **and** `service ~= "edge|tls"`, `service !~ "relay"`, `region == "us-east"`, `region != "ap-tokyo"`, `p95 > 1000`, `p95 <= 500`, and space-separated AND clauses.
  - **2-Line DataFrame Auto-Table:** `dom_ui::df_auto_head("#thead", schema)` + `dom_ui::df_auto_rows("#tbody", "_svcs", schema, 0, 25)` renders a full resizable Obsidian DataGrid directly from `"id:ID:id,name:Service:str,region:Region:badge,p95:P95 Lat:lat,rps:RPS:num,status:Status:status"`.
  - **Power UX Built-Ins:** URL state via `dom_ui::route_path(dom::route())` + `dom_ui::route_param(r, "q")`; zero-CLS floating bulk dock (`.tk-bulk-dock`); Shift+Click range select (`str_eq(dom::event_key(), "Shift") == 1`); global keyboard shortcuts via exported `pub fn on_key() -> i64`; right-click `ContextMenu` (`dom::popover_open("#ctx", "@cursor", "")`); Drag-and-Drop (`dom::dnd_bind`); Resizable `Splitter` (`.tk-splitter`); 50,000-row 60 FPS `VirtualScroller` (`data-vscroll-row-h="34"`); and pure-WASM SVG charts (`std::dom_charts`) with automatic `data-chart-tip` hover tooltips.
- **Important WASM Arena Rule (`sbuf` / `f"..."`):** Never call a helper that uses `f"..."` or `sbuf_begin()` _inside_ an outer `f"..."` interpolation (both share the single WASM string buffer). Always hoist inner calls first:

```tek
import std::dom
import std::dom_ui

pub fn render_service_cell(p95_us: i64, status: Str) -> Str {
    let lat_html = dom_ui::latency_cell(p95_us)
    let st_tag = dom_ui::tag(status, "done")
    return f"<td class=\"col-num\">{lat_html}</td><td>{st_tag}</td>"
}

test "wasm_dom_ui_helpers_headless" {
    let _ = dom::reset()
    let _ = dom::store_load_json("_svcs", "[{\"id\":\"s1\",\"name\":\"edge-us\",\"p95\":240}]")
    assert_eq(dom::store_filter("_svcs", "service ~= \"edge\" p95 < 500", ""), 1)
    assert(str_contains(render_service_cell(240, "Ready"), "tk-lat-bar") == 1)
}
```
