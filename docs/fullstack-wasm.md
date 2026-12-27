# Full-Stack WebAssembly WebApps (`std::dom`, `std::dom_ui`, `std::dom_charts`)

Tektite lets you build complete, reactive, offline-first, multi-user web applications in **100% pure `.tek`** — zero JavaScript application code, zero npm/bundler toolchains, strict Content-Security-Policy (`script-src 'self' 'wasm-unsafe-eval'; style-src 'self'`), and a **single standalone native server binary** (~1.0–1.5 MB) with the compiled, tree-shaken, Brotli-11 WebAssembly frontend baked straight into `.rodata`.

> **Try it live in your browser (zero backend):** [Open the Live WASM Component Studio →](/studio/index.html)

---

## 1. How It Works (Architecture)

```text
  frontend.tek  ──▶  embed_wasm("frontend.tek")  [compile-time in server.tek]
                          │
                          ├─ Direct pure-Rust WASM emitter (wasm_emit.rs)
                          ├─ Reachability DCE + Brotli-11 / Gzip-9 into .rodata
                          └─ Served with zero FFI via dom_ui::static_routes()
                                 ├─ GET /app.wasm     (Brotli-11, ~4–31 KB)
                                 ├─ GET /ui.css       (Obsidian & Crimson, auto-Gzip)
                                 ├─ GET /boot.js      (CSP-safe WASM host bridge, auto-Gzip)
                                 └─ GET /favicon.svg  (Penrose mark, auto-Gzip)

  Browser (WASM)  ◀── JSON / fetch / X-CSRF-Token ──▶  server.tek (epoll/kqueue/WSAPoll)
       ▲                                                     │
       └────────────── EventSource (SSE) ◀── O(ready) SSE Hub (0.77 KB/sub)
                                                     │
                                        Redis / PostgreSQL LISTEN-NOTIFY bridge
```

1. **Compile-time frontend bundling (`embed_wasm`):** When `server.tek` compiles, `let wasm = embed_wasm("frontend.tek")` compiles `frontend.tek` through Tektite's native binary WebAssembly emitter (`wasm_emit.rs`), runs tree-shaking dead-code elimination, compresses the `.wasm` with **Brotli quality 11** and **Gzip level 9**, computes a strong BLAKE3 `ETag`, and embeds the pre-formatted HTTP/1.1 wire asset directly inside the server executable.
2. **Zero custom JavaScript:** The browser loads a fixed, audited `/boot.js` shim (~10 KB gzipped) that instantiates `/app.wasm`, wires DOM host imports (`env.dom_*`), enforces an export allowlist, blocks dangerous attributes (`on*`, `javascript:`, `vbscript:`, `data:text/html`), attaches `credentials: 'same-origin'` + `X-CSRF-Token`, and runs every WASM event callback inside an automatic arena mark/reset frame.
3. **Zero external UI/CSS dependencies:** `std::dom` ships the complete **Obsidian & Crimson** design system (`dom::ui_css()`), 55+ components (`std::dom_ui`), and 7 pure-WASM SVG chart types (`std::dom_charts`) with hover tooltips — all CSP-safe with `style-src 'self'`.
4. **Native headless testing:** The exact same `frontend.tek` compiles natively with `tektite test frontend.tek` against an in-memory mock DOM (`dom_core.rs`) in **< 25 ms** with no browser required.

---

## 2. Quick Start: Scaffold in One Command

```bash
tektite new myweb --template wasm-app
cd myweb
tektite test src/frontend.tek          # headless native DOM tests (< 25 ms)
tektite build --release src/server.tek -o myweb
./myweb --host 127.0.0.1 --port 8080
```

### Minimal `frontend.tek`

```tek
import std::dom
import std::dom_ui

pub fn on_inc() -> i64 {
    let n = dom::state_get(0) + 1
    let _ = dom::state_set(0, n)
    let _ = dom::set_text("#count", f"{n}")
    let _ = dom::toast(f"Incremented to {n}", "ok")
    return 0
}

pub fn init() -> i64 {
    let _ = dom::state_set(0, 0)
    let _ = dom::on_click("#inc-btn", "on_inc")
    return 0
}

test "counter_increments_headless" {
    let _ = dom::reset()
    let _ = init()
    let _ = on_inc()
    assert_eq(dom::state_get(0), 1)
}
```

### Minimal `server.tek`

```tek
import std::web
import std::dom_ui

pub fn main() -> i64 needs { Net, Stdout } {
    let wasm = embed_wasm("src/frontend.tek")
    let r = web_router_new()
    let _ = dom_ui::static_routes(r, wasm)
    let _ = web_route(r, "GET", "/", "index")

    let srv = web_listen("127.0.0.1:8080")
    while true {
        let conn = web_accept_dispatch(srv, r)
        if conn < 0 { continue }
        let body = "<main class=\"tk-shell\"><h1>Counter: <span id=\"count\">0</span></h1><button id=\"inc-btn\" class=\"tk-btn tk-btn-primary\">+1</button></main>"
        let html = dom_ui::page_shell("My Tektite App", "", body)
        let _ = web_respond(conn, 200, "text/html; charset=utf-8", html)
    }
    return 0
}
```

---

## 3. WASM Memory Model & Zero-Leak Arena Discipline

Tektite's WebAssembly runtime has **no garbage collector**. Instead, linear memory is partitioned into three clean regions verified by [`tla/WasmArenaSafety.tla`](../tla/WasmArenaSafety.tla) and our V8 test harness (`scripts/test-wasm-runtime.mjs`):

| Region                                                                             | Purpose                                                                                                       | Lifetime                                                                                                            |
| :--------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------ |
| **Event Arena** (`__tk_arena_mark` / `__tk_arena_reset`)                           | Temporary strings, `f"..."` buffers, HTML renders during an event callback                                    | Automatically reclaimed to the exact mark when every callback returns (**0 B net leak** across 1,000+ events in V8) |
| **Persistent Scalar Slots** (`dom::state_get(slot)` / `dom::state_set(slot, val)`) | Integer UI state (active tab, counters, flags, sort direction)                                                | Survives arena resets for the entire page session                                                                   |
| **Persistent String Slots** (`dom::str_get(slot)` / `dom::str_set(slot, s)`)       | Disjoint `PERSIST_STR_BASE` region (`32 × 2 KiB` slots) for session strings (user, CSRF token, active filter) | Immune to arena resets                                                                                              |

> **Important WASM `sbuf` / `f"..."` Rule:** Inside WASM, `f"..."` and `sbuf_begin()` share a single linear-memory string builder. Always hoist helper calls that build strings _before_ interpolating them into an outer `f"..."`:
>
> ```tek
> // Good — hoist inner helpers first
> let lat_html = dom_ui::latency_cell(p95_us)
> let status_tag = dom_ui::tag(status, "done")
> let row = f"<td>{lat_html}</td><td>{status_tag}</td>"
> ```

---

## 4. DOM Primitives, 55+ Components & Pure-WASM SVG Charts

### Core DOM & O(N) HTML Rendering (`std::dom`)

- **O(N) HTML Buffer:** `dom::html_begin()`, `dom::html_push(raw)`, `dom::html_push_esc(untrusted_text)`, `dom::html_commit(selector)` — builds large tables and views in a single linear-memory pass with zero quadratic string concatenation.
- **XSS-Safe by Construction:** `dom::escape_html(s)` escapes `& < > " '` in pure WASM; `dom::set_text(sel, s)` writes `textContent`; `/boot.js` blocks `on*` attributes and `javascript:` / `vbscript:` / `data:text/html` URLs.
- **Delegated Events & Keyboard Shortcuts:** `dom::on_delegate(sel, "on_action")` reads `data-action` (`dom::event_action()`), `data-id` (`dom::event_id()`), and modifier/key names (`dom::event_key()` — e.g. `"Shift"` for range selection). Export `pub fn on_key() -> i64` for global shortcuts (`j`/`k`/`x`/`Enter`/`/`/`Escape`).
- **Hash Routing & URL State:** `dom::route()`, `dom::navigate(path)`, `dom_ui::route_path(r)`, `dom_ui::route_param(r, "q")`, and `dom::url_encode(s)`.
- **Micro-Primitives:** Floating auto-dismiss toasts (`dom::toast(msg, kind)` / `dom::toast_pos`), non-blocking confirm dialogs (`dom::confirm`), viewport-clamped anchored & `@cursor` right-click popovers (`dom::popover_open`/`popover_close`) with WCAG `FocusTrap`, HTML5 drag-and-drop (`dom::dnd_bind`), file dropzone upload (`dom::file_bind`/`upload`), client-side export (`dom::download_text` for CSV/JSON/NDJSON/Markdown/TSV), and timers (`dom::set_timeout`/`set_interval`/`clear_timer`).

### 55+ Obsidian & Crimson UI Components (`std::dom_ui`)

`dom::ui_css()` + `std::dom_ui` provide PrimeVue-grade components out of the box:

- **Power-User DataGrid:** Query Filter DSL (`service ~= "edge|tls"`, `service !~ "relay"`, `region == "us-east"`, `p95 > 1000`, space-separated AND clauses), numeric-aware `dom::store_sort` (`Int32Array` index sorting), drag-to-resize columns, zero-CLS floating bulk action dock (`.tk-bulk-dock`), Shift+Click range select, keyboard navigation, and right-click `ContextMenu`.
- **2-Call Schema-Driven DataFrame Auto-Table:**
  ```tek
  let schema = "id:ID:id,name:Service:str,region:Region:badge,p95:P95 Lat:lat,rps:RPS:num,status:Status:status"
  let _ = dom_ui::df_auto_head("#thead", schema)
  let _ = dom_ui::df_auto_rows("#tbody", "_svcs", schema, 0, 25)
  ```
- **Scale & Layout:** 50,000-row 60 FPS `VirtualScroller` (`data-vscroll-row-h="34"`), Resizable `Splitter`, Drag-and-Drop Kanban, Account Dropdown (`menu_header`/`menu_item`/`menu_sep`), Rich Selector, Gregorian `calendar_month` DatePicker, SelectButton, Star Rating, 6-Digit OTP, Password Strength, MeterGroup, Stepper, Timeline, Tree, Drawer, Command Palette (`⌘K`), and Interactive WASM Terminal REPL.

### Pure-WASM SVG Charts v2 (`std::dom_charts`)

Zero JavaScript charting libraries — pure-WASM SVG strings with instant floating Obsidian hover tooltips (`data-chart-tip`):

- `dom_charts::area_chart_8`, `bar_chart_6`, `sparkline_6`, `donut_3`, `gauge`, `hbar_chart_5`, `multi_area_6`.

---

## 5. Persistent vs Ephemeral Stores, AuthN/AuthZ & Offline-First Sync

### Keyed Entity Stores (`dom::store_*`)

`dom::store_*` provides a fast client-side table store indexed in `/boot.js` and controlled from `.tek`:

- **Persistent stores** (e.g. `"notes"`, `"kanban"`): automatically persist to `localStorage`, enabling instant reload and offline-first editing.
- **Ephemeral stores** (`_`-prefixed names, e.g. `"_sel"`, `"_svcs"`): live strictly in memory and reset cleanly on page reload so transient UI selections never leak stale state across refreshes (verified by [`tla/WasmEphemeralReload.tla`](../tla/WasmEphemeralReload.tla)).
- **Fast querying:** `dom::store_load_json(tbl, json)`, `dom::store_filter(tbl, query, fixed_filter)`, `dom::store_sort(tbl, field, asc)`, `dom::store_count(tbl)`, `dom::store_get(tbl, id, field)`.

### Offline-First Outbox Sync (`dom::queue_sync`)

Mutations work identically online or offline:

1. Apply the optimistic update to the local persistent store immediately.
2. Call `dom::queue_sync(method, url, json_body)`.
3. `/boot.js` persists the queued mutation in `localStorage` with a deterministic `X-Idempotency-Key`, flushes sequentially with exponential backoff, halts retries on `401`/`403` (prompting re-auth), and automatically flushes when `window` fires `'online'` (verified by [`tla/WasmOfflineSync.tla`](../tla/WasmOfflineSync.tla)).

### Hardened AuthN / AuthZ Pattern (`examples/57_fullstack_auth_offline_wasm/`)

- **Passwords:** Salted Argon2id (`auth_hash_password_argon2` / `auth_verify_password`) + per-IP token-bucket login rate limiting.
- **Sessions:** `HttpOnly; SameSite=Lax` signed JWT cookies (`auth_jwt_sign` / `auth_jwt_verify`) + server-side revocation table on sign-out.
- **CSRF:** Double-submit `X-CSRF-Token` automatically attached by `/boot.js` on all mutating `fetch` calls and verified server-side.
- **Tenant Isolation & RBAC:** Server enforces per-user ownership (`alice`/`bob`) vs elevated `admin` scopes on every API route and SSE subscription topic (verified by [`tla/AuthMultiTenantNotes.tla`](../tla/AuthMultiTenantNotes.tla)).

---

## 6. Realtime Multi-User SSE & Multi-Replica Horizontal Scaling

Tektite includes a lazily spawned, zero-dependency **O(ready) Linux `epoll(7)` + `eventfd(2)` SSE Pub/Sub Hub** directly in `tektite-runtime-core`:

- **Server subscribe (`server.tek`):** `web_sse_subscribe(conn, f"user:{uid},role:{role}")` immediately detaches the socket from HTTP worker loops into the dedicated SSE hub (~**0.77 KB RAM per subscriber**, bounded `64 KiB` per-client send queue with slow-consumer eviction and 25s `: ping\n\n` keepalives).
- **Server fan-out:** `web_hub_publish("user:alice", "note_updated", json_payload)` delivers end-to-end in **1.55 ms p50 / 3.23 ms p99** across 500 concurrent authenticated TCP subscribers with zero head-of-line blocking.
- **Browser subscribe (`frontend.tek`):** `dom::sse_open("/api/events", "on_sse")` invokes your exported `on_sse()` handler whenever an event arrives.
- **Multi-replica scaling (zero external drivers):**
  - **Redis:** `web_hub_bridge_redis("10.0.0.5:6379", "app:events")` (zero-dep RESP2 `SUBSCRIBE`/`PUBLISH`)
  - **PostgreSQL:** `web_hub_bridge_pg("10.0.0.6:5432", "postgres", "app", pw, "app_events")` (zero-dep `pgwire` v3 `LISTEN` + parameterized `pg_notify($1, $2)` with SCRAM-SHA-256)
  - Both bridges include CSPRNG `replica_id` echo-loop suppression, bounded `4,096`-frame queues, and auto-reconnect backoff (verified by [`tla/WebHubSseFanout.tla`](../tla/WebHubSseFanout.tla) and [`tla/WebHubMultiReplicaBridge.tla`](../tla/WebHubMultiReplicaBridge.tla)).

---

## 7. Zero-Backend Static Sites (`--target wasm-site`)

When your app only needs browser storage (`localStorage`) or static hosting (GitHub Pages, Cloudflare Pages, S3, Nginx), export a self-contained static site directory with zero server binary:

```bash
tektite build --target wasm-site src/frontend.tek -o dist/
```

This emits `index.html`, `app.wasm`, `boot.js`, `ui.css`, and `favicon.svg` ready to deploy anywhere. Use `dom_ui::page_shell_static(...)` for custom static shells — this is exactly how the [Live WASM Component Studio](/studio/index.html) (`docs/public/studio/`) is built and hosted on GitHub Pages.

---

## 7b. Passkeys (WebAuthn Level 2/3) — 100% Pure `.tek`

Tektite ships a built-in WebAuthn browser bridge in `boot.js` (`std::dom`) and zero-dependency server-side ES256 (NIST P-256) + EdDSA (Ed25519) verification in `std::auth` / `std::crypto` — no custom JS and no CSP relaxations required:

- **Frontend (`std::dom`):**
  - `dom::webauthn_supported() -> i64` (`1` when `PublicKeyCredential` + `navigator.credentials` are available)
  - `dom::webauthn_create(options_json, callback_export) -> i64` (marshals base64url ↔ `Uint8Array` for `challenge`, `user.id`, `excludeCredentials`, calls `navigator.credentials.create`, returns serialized JSON or `{"error":"..."}` to `callback_export`)
  - `dom::webauthn_get(options_json, callback_export) -> i64` (calls `navigator.credentials.get` and returns base64url `clientDataJSON`, `authenticatorData`, `signature`, `userHandle`)
- **Backend (`std::auth` & `std::crypto`):**
  - `auth::webauthn_challenge() -> Str` (32-byte OS CSPRNG base64url challenge)
  - `auth::webauthn_verify_register(response_json, expected_challenge, expected_origin, expected_rp_id) -> Str` (verifies `webauthn.create` clientData, CBOR `attestationObject`, `rpIdHash`, `UP`/`AT` flags, and ES256/EdDSA COSE public key; returns `{"ok":true,"credential_id":"...","alg":-7,"public_key":"...","sign_count":0,...}` or `""`)
  - `auth::webauthn_verify_assert(response_json, expected_challenge, expected_origin, expected_rp_id, public_key_b64url, alg, prev_sign_count) -> i64` (verifies `webauthn.get` assertion + monotonic `signCount` clone detection; returns new `sign_count >= 0` or `-1`)
  - `crypto::p256_verify_buf(pk_buf, msg_buf, sig_buf) -> i64` (low-level NIST P-256 ECDSA-SHA256 verification accepting DER or raw 64B signatures)

---

## 8. Verification, Performance & Formal Safety

Every full-stack WASM release is gated by three layers of automated checks:

1. **Headless native unit tests:** `tektite test frontend.tek` runs full UI flows against `dom_core.rs` in `< 25 ms`.
2. **Real V8 runtime & leak gate:** `node scripts/test-wasm-runtime.mjs docs/public/studio` executes the compiled `.wasm` inside V8, asserts **0 B net linear-memory arena growth** across 1,000 events, verifies `boot.js` parity, and checks 10k-row DataGrid latencies (`0.50 ms` 1k-row filter+render; `2.14 ms` 10k-row search; `3.43 ms` 10k-row numeric sort; `0.84 ms` virtual scroll frame).
3. **7 `everystate`-verified TLA+ models:** `WasmArenaSafety`, `WasmOfflineSync`, `WasmStoreRouter`, `WasmEphemeralReload`, `AuthMultiTenantNotes`, `WebHubSseFanout`, and `WebHubMultiReplicaBridge` (see [Formal Verification Ledger](/VERIFICATION)).

---

## 9. Reference Examples

| Example                                                                                    | What It Demonstrates                                                                                                                                     | Footprint / Measured Perf                                |
| :----------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------- |
| [`56_fullstack_wasm_webapp/`](../examples/56_fullstack_wasm_webapp/server.tek)             | Minimal pure-`.tek` full-stack WASM app (`embed_wasm`, strict CSP, `derive(Cli)`, headless tests)                                                        | `1,711 B` br `.wasm` · `1.03 MB` single binary           |
| [`57_fullstack_auth_offline_wasm/`](../examples/57_fullstack_auth_offline_wasm/server.tek) | AuthN/AuthZ (Argon2id + JWT + CSRF + RBAC) + offline-first outbox sync + live `epoll` SSE + `--redis-addr` / `--pg-addr` bridges                         | `1.55 ms p50` SSE @ 500 subs · `0.77 KB/sub`             |
| [`58_wasm_component_kitchen_sink/`](../examples/58_wasm_component_kitchen_sink/server.tek) | **Tektite WASM Component Studio** (55+ Obsidian components, Query DSL DataGrid, 50k VirtualScroller, SVG Charts v2, Kanban, Terminal, `--export-static`) | `1.5 MB` single binary · `0.50 ms` 1k-row render         |
| [`61_wasm_datagrid_10k/`](../examples/61_wasm_datagrid_10k/server.tek)                     | 10,000-row virtual DataGrid + Query DSL + multi-column sort + sparklines + V8 perf harness                                                               | `31.4 KB` `.wasm` · `0 B` arena leak · `0.84 ms` scroll  |
| [`62_miniloki_log_explorer/`](../examples/62_miniloki_log_explorer/server.tek)             | Single-binary **MiniLoki Log Explorer** (WASM UI + SQLite WAL prepared ingest + LZ4 archives + live SSE tail)                                            | `10.9 KB` br `.wasm` · `10.5 ms` 10k ingest · `7.2 µs/q` |
