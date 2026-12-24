# App Platform: Web, TLS/WS/SSE, TUI, Wire DBs & MCP

Tektite ships a zero-dependency application platform directly inside `libtektite_runtime_core.a` so real servers, TUIs, MCP tools, and workers compile to single static musl binaries with zero external runtime libraries.

> **Building a reactive zero-JS WebAssembly frontend?** See the dedicated [Full-Stack WebAssembly WebApps Guide](/fullstack-wasm) (`std::dom`, `std::dom_ui`, `std::dom_charts`, `embed_wasm`, offline-first sync, O(ready) SSE Pub/Sub Hub + Redis/PG bridges, and `--target wasm-site`).

## 1. Production Web Servers & Auth (`std::web`, `std::auth`)

- **Router & Params:** `web_router_new()`, `web_route(r, method, "/users/:id", "tag")`, `web_match(r, method, path)`, `web_param("id")`, `web_query(path, "page")`, `web_cors_headers("*")`.
- **Forms, Cookies, XSS Escape & Caching:** `web_form_get(body, "field")`, `web_cookie_get(headers, "name")`, `web_cookie_set(name, val, max_age, flags)`, `web_html_escape(s)`, `web_etag(body)` (with `304 Not Modified`), `web_json_get(json, "key")`.
- **Zero-Dep AuthN & AuthZ (`std::auth`):**
  - Constant-time secret equality: `auth_const_eq(a, b)`
  - Salted Argon2id (RFC 9106) & PBKDF2-HMAC-SHA256 password hashing: `auth_hash_password_argon2(pw)` / `auth_hash_password(pw)` / `auth_verify_password(pw, hash)`
  - HS256 & Ed25519 (RFC 8032) JWT tokens (`iat`/`exp` enforced): `auth_jwt_sign(claims_json, secret, ttl_secs)` / `auth_jwt_verify(token, secret)`, `auth_jwt_sign_ed25519` / `auth_jwt_verify_ed25519`
  - HMAC-SHA256 signed session cookies & CSRF double-submit tokens: `auth_sign_cookie(val, secret)` / `auth_verify_cookie(signed, secret)`, `auth_csrf_token` / `auth_csrf_verify`
  - Header extractors & RBAC/OAuth2 scopes: `auth_bearer(headers)`, `auth_basic_user(headers)`, `auth_basic_pass(headers)`, `auth_has_role(claims, "admin")`, `auth_has_scope(claims, "todos:write")`.
- **Cross-Platform Plain HTTP & Native `rustls` HTTPS/TLS:** `web_listen("127.0.0.1:8080")` (`SO_REUSEPORT` + backlog 4096 on Linux) or `web_listen_tls("0.0.0.0:443", "cert.pem", "key.pem")` — Linux **`epoll(7)`** with FIFO ready-queue batching, macOS/BSD **`kqueue(2)`**, and Windows **`WSAPoll`**, `TCP_NODELAY`, HTTP/1.1 Keep-Alive connection reuse, capacity-reusing thread-local string arena (`str_arena_mark()` / `str_arena_reset(mark)`), zero-FFI static/asset fast-path dispatching (`web_route_static`, `web_route_asset_unauth`, `web_accept_dispatch`), and multi-core scaling via `web_spawn_workers(n, ctx, worker_fn)`.
- **Realtime SSE & RFC 6455 WebSocket Server:** `web_sse_begin(conn)` / `web_sse_send(conn, event, data)` and `web_ws_accept(conn)` / `web_ws_recv(conn)` / `web_ws_send(conn, msg)`.
- **L7 Reverse Proxy & SSRF Guard:** `web_proxy_forward_safe(url, method, path, body)` (blocks private/loopback/link-local/metadata IP ranges before connect) and `web_proxy_forward(...)`.
- **Compile-Time Pre-Compressed Assets (`embed_asset` & `embed_str`):** `embed_asset("examples/assets/todo_login.html")` compresses assets at compile time with **Brotli quality 11** + **Gzip level 9**, computes a strong **BLAKE3 `ETag`** and MIME `Content-Type`, and bakes pre-formatted HTTP/1.1 wire buffers into `.rodata`. Serving via `web_resp_asset(conn, headers, asset)` negotiates `Accept-Encoding` (`br` > `gzip` > identity) and `If-None-Match` (`304 Not Modified`) in **one single `write()` syscall** with zero runtime compression CPU and zero allocations.

## 2. Logging, CLI Env Precedence, Layered Config, Rate Limiting, Cron & Watchers (`std::log`, `std::cli`, `std::config`)

- **Structured Leveled Logging (`std::log`):** `log_init_color(level, format, color)` + `log_emit("info", "started", "port=8080;workers=4")` — built-in **`auto`**, **`pretty`**, **`logfmt`**, and **`json`** formats with configurable ANSI colors (`auto`, `always`, `never`, respecting `NO_COLOR`, `CLICOLOR_FORCE`, `LOG_LEVEL`, `LOG_FORMAT`, `LOG_COLOR`).
- **CLI Flag Precedence (`CLI flag > Env Var > Default`):** Every CLI option can bind an environment variable via `cli_env(app, "port", "TODO_PORT")` (or `arg(env = "TODO_PORT")` on `derive(Cli)` structs) and value choices via `cli_choices(app, "log-format", "auto,pretty,logfmt,json")`. Precedence is strictly **CLI flag > Env Var > Default**, boolean flags support `--no-<flag>` to override truthy env vars, and `--help` auto-documents `[env: ...] [default: ...] [possible values: ...]`.
- **Layered Config:** `cfg_load(".env", "config.toml", "APP_")` loads TOML/YAML/JSON + `.env` + `APP_*` env overrides; read via `cfg_get(h, key, def)` / `cfg_get_i64(h, key, def)`.
- **Resilience & Scheduling:** `rate_limiter_new(rate, burst)` / `rate_limiter_allow(h)`, `retry_backoff_ms(attempt, base_ms, max_ms)`, `cron_matches("*/5 * * * *", epoch_secs)`, and `fs_watch_poll(path, timeout_ms)`.

## 3. Pure-Wire Database Clients (`std::db`)

Zero C libraries (`libpq` / `hiredis` not required):

- **Redis RESP2/RESP3:** `redis_connect("127.0.0.1:6379")`, `redis_cmd(h, "SET k v")`, `redis_close(h)`.
- **PostgreSQL `pgwire` v3:** `pg_connect("127.0.0.1:5432", "postgres", "app", "pw")`, `pg_query(h, "SELECT 1")`, `pg_close(h)` (returns JSON rows, supports MD5/cleartext/trust auth).

## 4. Interactive Elm-Architecture TUI Framework (`std::tui`)

- **Cross-Platform Terminal Engine (`tui_core`):** Linux + macOS/BSD `termios` raw mode (`tui_enter()` / `tui_leave()`), `TIOCGWINSZ` dimensions (`tui_cols()` / `tui_rows()`), async-signal-safe `SIGWINCH` live resize events (`"resize:<cols>:<rows>"`), rich event polling (`tui_poll_event(timeout_ms)` for arrows, Home/End/PgUp/PgDn/F1–F12, Ctrl/Alt, UTF-8, SGR 1006 mouse `tui_enable_mouse(1|0)`, and bracketed paste), OSC 0 window titles (`tui_set_title`), and zero-flicker DEC 2026 synchronized line-diff rendering (`tui_render_diff`).
- **Pure-`.tek` Bubbletea + Lipgloss + Bubbles (`import std::tui`):**
  - Elm Architecture (`Model` / `Update` / `View` / `Cmd` batching, `tui_program_run`, `tui_prog_step_headless` for TTY-free unit tests, `tui_msg_*` & `tui_cmd_*`).
  - Lipgloss-style ANSI-aware styling & layout (`tui_ansi_len`, `tui_truncate`, `tui_pad_*`, `tui_fg`/`tui_bg`/`tui_rgb_fg`, `tui_badge`, `tui_border_colored` with normal/rounded/double/thick/ASCII styles, `tui_hstack`, `tui_vstack`, `tui_place_center`).
  - Bubbles stateful components (`tui_input_*`, `tui_list_*`, `tui_viewport_*`, `tui_spinner_frame`, `tui_progress_view`, `tui_tabs_view`, `tui_help_view`, `tui_confirm_view`).

## 5. Flagship Examples

| Example                                                                 | What It Demonstrates                                                                                                                                  |
| ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| [examples/38_tektop.tek](../examples/38_tektop.tek)                     | Interactive TUI live system monitor (`htop`-lite, supports `--once` snapshot mode)                                                                    |
| [examples/39_mcp_server.tek](../examples/39_mcp_server.tek)             | Standalone static JSON-RPC 2.0 MCP server over `stdio` (`initialize`, `tools/list`, `tools/call`)                                                     |
| [examples/40_job_queue.tek](../examples/40_job_queue.tek)               | Single-binary persistent job queue + retries/DLQ + `embed_str()` HTML dashboard + SSE + WebSocket                                                     |
| [examples/41_reverse_proxy.tek](../examples/41_reverse_proxy.tek)       | Standalone static L7 reverse proxy with layered config, token-bucket rate limiter, `/metrics`, & optional TLS                                         |
| [examples/42_htmx_todo_webapp.tek](../examples/42_htmx_todo_webapp.tek) | Full single-binary responsive HTMX Todo WebApp + JSON REST API with PBKDF2, HS256 JWT, Basic, API-Key, RBAC/scopes & `ETag`/`304`                     |
| [examples/45_bubbletea_tui.tek](../examples/45_bubbletea_tui.tek)       | Pure-`.tek` Bubbletea Elm-Architecture TUI with Tabs, List, TextInput filter, Viewport scrollbar, Spinner, ProgressBar, ConfirmModal & headless tests |
