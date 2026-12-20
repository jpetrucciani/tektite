# Tektite Standard Library (`std`)

Tektite ships **41 batteries-included `std::*` modules** designed for zero-GC speed, SIMD execution, Plan 9 composability, systems networking, web/TUI apps, and deterministic simulation testing.

---

## 1. Core Data, Storage & Search

| Module                      | Highlights                                                                                                                          |
| :-------------------------- | :---------------------------------------------------------------------------------------------------------------------------------- |
| `std::arrow` / `std::table` | Arrow columnar `Table` (`Utf8View`), morsel-driven DataFrame fusion (`MORSEL_ROWS = 2048`)                                          |
| `std::parquet`              | ZSTD / LZ4 / Snappy Parquet reader & writer with row-group min/max predicate + projection pushdown                                  |
| `std::csv`                  | Parallel `mmap` `\n`-aligned messy-CSV ingestor (quoted fields, malformed-row accounting)                                           |
| `std::sqlite`               | Bundled SQLite WAL engine (`sqlite_open_str`, `sqlite_exec_str`, `sqlite_query_i64_str`, `sqlite_close`, static SQL query verifier) |
| `std::vec`                  | 16-wide SIMD exact & IVF-Flat cosine/L2 vector search with dictionary-interned `u32` metadata tags                                  |
| `std::json` / `std::toml`   | Zero-copy `JsonTape` structural scanner (`json_get_str`, `json_get_i64`, `json_kv_i64`, `.to_json()`) + TOML parser                 |
| `std::bytes` / `std::regex` | SIMD `memchr`/`memmem`, Teddy/DFA Aho-Corasick `MultiLiteralMatcher`, and ReDoS-immune `DfaRegexSet`                                |
| `std::compress`             | Zstd, LZ4, and Gzip/Deflate codecs                                                                                                  |

---

## 2. Cryptography & Security

| Module        | Highlights                                                                                                                                                                                                                                                                                                                                              |
| :------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `std::crypto` | SIMD BLAKE3, SHA-256/512, SHA3-256 (FIPS 202), HMAC-SHA256, constant-time **ML-KEM-768** (NIST FIPS 203 post-quantum KEM), **X25519** (RFC 7748), **Ed25519** (RFC 8032), **ChaCha20-Poly1305** (RFC 8439 + raw OpenSSH stream/MAC), table-free constant-time **AES-256-GCM** (NIST SP 800-38D), constant-time equality, and OS CSPRNG (`crypto_*_buf`) |
| `std::auth`   | Argon2id/PBKDF2 password hashing, HS256/Ed25519 JWT signing & verification, signed cookies, CSRF protection, sessions, and RBAC helpers                                                                                                                                                                                                                 |

---

## 3. Plan 9 & Unix Philosophy

| Module         | Highlights                                                                                                                                                                  |
| :------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `std::ns`      | Zero-root per-process union `Namespace` (`BindMode::Replace`, `Before`, `After`; `ns_new`, `ns_write_str`, `ns_read_str`, `ns_put_i64`, `ns_get_i64`)                       |
| `std::ninep`   | Full Linux-mountable 9P2000 wire codec & live TCP/Unix socket transport (`Tstat`/`Rstat`, `Twstat`, packed directory `Tread`, synthetic `/ctl`, `/status`, `/trace`, `/kv`) |
| `std::rfork`   | Monotone capability attenuation (`CapMask`, `rfork_attenuate`), `RFNAMEG`/`RFCNAMEG`/`RFENVG`/`RFNOTEG`, lock-free cancellation `NoteGroup`                                 |
| `std::pipe`    | Power-of-2 zero-alloc `RingPipe` (`pipe_new`, `pipe_write_i64`, `pipe_read_i64`), Plan 9 `ctl`/`data` LZ4 streams, and 4.43 GB/s parallel SIMD `UnixPipeline`               |
| `std::plumber` | Linear-time DFA `PlumbRouter` for typed message dispatch                                                                                                                    |
| `std::nursery` | Structured concurrency (`run_scoped`, `par_map`, `par_sum`) with automatic `NoteGroup` cancellation and zero orphaned threads                                               |

---

## 4. Networking, CLI, MCP & Observability

| Module                                           | Highlights                                                                                                                                                                                                                                                                                                                                                  |
| :----------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `std::net`                                       | TCP, UDP, Unix domain sockets (`unix_connect_ms` for `SSH_AUTH_SOCK` / CRI), persistent streaming **Post-Quantum `X25519MLKEM768` TLS 1.3** sockets with custom CA bundles & mTLS client certs (`tls_dial`, `tls_dial_ca`, `tls_dial_mtls`, `tls_send_buf`, `tls_recv_buf`, `tls_timeout_ms`, `tls_kx`, `tls_hangup`), DNS queries, and Plan 9 dial strings |
| `std::http`                                      | HTTP/1.1 server, reverse proxy, and `rustls` HTTPS client (`http_get_status`, `http_get_body`)                                                                                                                                                                                                                                                              |
| `std::web` / `std::web_http` / `std::web_router` | Pure-`.tek` RFC 9112 HTTP/1.1 parser & `:param`/`*wild` router over cross-platform `epoll`/`kqueue`/`WSAPoll` event loops, SSE, WebSockets, and TLS                                                                                                                                                                                                         |
| `std::db` / `std::config` / `std::log`           | Pooled PostgreSQL & Redis wire clients, layered TOML/env config loader, and structured JSON/human logging                                                                                                                                                                                                                                                   |
| `std::tui`                                       | Pure-`.tek` Elm-architecture (`Model` / `Msg` / `update` / `view`) TUI framework: `TextInput`, `List`, `Viewport`, `Spinner`, `Progress`, `Tabs`, `KeyHelp`, `ConfirmModal`, Lipgloss ANSI styling, DEC 2026 synchronized diff rendering, `SIGWINCH`, SGR 1006 mouse, bracketed paste, & `tui_prog_step_headless`                                           |
| `std::fs` / `std::io` / `std::sys`               | Read-only `MappedFile`, directory walking, `fs_write_str`, `fs_read_str`, `fs_exists_str`                                                                                                                                                                                                                                                                   |
| `std::cli` / `std::mcp`                          | `derive(Cli, Mcp)` auto-help, shell completions, manpages, JSON-RPC 2.0 MCP server, `cli_arg_count`, `cli_arg`                                                                                                                                                                                                                                              |
| `std::ninep_l`                                   | 9P2000.L (Linux `v9fs` dialect) server & client with root-confined `LocalFsProvider` and read-only `NixStoreProvider` closure filtering                                                                                                                                                                                                                     |
| `std::chan`                                      | Bounded MPMC channels (`chan_new`, `chan_send`, `chan_try_send`, `chan_recv`, `chan_select2`, `chan_close`)                                                                                                                                                                                                                                                 |
| `std::mux`                                       | Credit-based multiplexed binary stream framing (`back9-mux`) with non-starvable Stream 0 control priority (formally verified in `tla/Back9MuxFlowControl.tla`)                                                                                                                                                                                              |
| `std::net_l3`                                    | Userspace IPv4/UDP packet builder/verifier (RFC 1071), UDP egress forwarder, RFC 6455 WebSocket framing, and K8s EphemeralContainer patch builder                                                                                                                                                                                                           |
| `std::sys_raw`                                   | Audited capability-gated POSIX/Linux primitives (`sys_getpid`, `sys_getuid`, `sys_resolve_beneath`, `sys_userns_available`, `sys_tun_available`, `sys_mount_9p_cmd`, `sys_pty_exec`)                                                                                                                                                                        |
| `std::test`                                      | Baked-in unit & E2E harness, effect mocks (`test_mock_http`, `test_mock_fs`, `test_mock_reset`), deterministic fuzz (`test_fuzz_i64`), snapshots, ephemeral HTTP & tempdirs                                                                                                                                                                                 |
| `std::trace` / `std::sim`                        | Lock-free Perfetto/OTLP flight recorder (`tektite top`), seeded DST (`tektite test --dst`), WAL crash fuzzer, and multi-node cluster simulator (`tektite sim`)                                                                                                                                                                                              |

---

## 5. Direct Native Intrinsics Available in Pure `.tek`

Every intrinsic below lowers directly through MIR into both Cranelift JIT and standalone AOT native binaries (`tektite build --release`):

- **Strings:** `"..."` literals, `str_from_i64`, `str_len`, `str_concat`, `str_eq`, `str_contains`, `str_slice`, `str_print`, `str_blake3_i64`, `str_free`
- **Collections:** `[a, b, c]`, `vec_new`, `vec_push`, `vec_get`, `vec_set`, `vec_len`, `vec_sum`, `vec_sort`, `vec_free`, `map_new`, `map_set`, `map_get`, `map_has`, `map_del`, `map_len`, `map_free`
- **Storage & Plan 9:** `fs_write_str`, `fs_read_str`, `fs_exists_str`, `sqlite_open_str`, `sqlite_exec_str`, `sqlite_query_i64_str`, `sqlite_close`, `ns_new`, `ns_write_str`, `ns_read_str`, `ns_put_i64`, `ns_get_i64`, `pipe_new`, `pipe_write_i64`, `pipe_read_i64`, `rfork_attenuate`
- **JSON, HTTP, Crypto, Vector & Concurrency:** `json_get_str`, `json_get_i64`, `json_kv_i64`, `.to_json()`, `http_get_status`, `http_get_body`, `blake3_i64`, `sha256_i64`, `csprng_i64`, `par_sum`, `vec_search_count`, `cli_arg_count`, `cli_arg`
- **Binary Framing, Channels, Mux, 9P2000.L & L3 Net:** `bytes_new`, `bytes_from_str`, `bytes_to_str`, `bytes_push_u16_be`, `bytes_push_u32_le`, `bytes_read_u16_be`, `bytes_read_u32_le`, `bytes_slice`, `chan_*`, `mux_*`, `mux_serve_tcp`, `mux_tcp_roundtrip`, `ninep_l_*`, `l3_*`, `ws_*`, `k8s_ephemeral_patch`, `sys_*`
- **Daily-Driver CLI, OS Signals & Subprocess IPC:** `env_get`, `env_has`, `cwd_str`, `eprint_str`, `stdin_read_line`, `str_trim`, `str_starts_with`, `str_ends_with`, `str_split_count`, `str_split_get`, `str_to_i64`, `str_replace`, `sqlite_query_str`, `sqlite_query_rows_str`, `sys_install_signals`, `sys_poll_signal`, `sys_tty_cols`, `sys_tty_rows`, `sys_poll_fd`, `proc_exec_stdout`, `proc_exec_code`, `proc_spawn_pipe`, `proc_write_line`, `proc_read_line`, `proc_wait`, `sys_nix_closure`, `sys_write_resolv_conf`, `rt_live_handles`
- **Native Zero-Runtime Concurrency & Closures (`RuntimeTier::None`):** `thread_spawn`, `thread_join`, `atomic_new`, `atomic_load`, `atomic_store`, `atomic_add`, `atomic_cas`, `atomic_free`, `mutex_new`, `mutex_lock`, `mutex_unlock`, `mutex_free`, `sync_chan_new`, `sync_chan_send`, `sync_chan_recv`, `sync_chan_try_recv`, `sync_chan_close`, `sync_chan_free`, `closure_free`, `call_closure`, `call_closure1`, `call_closure2`
- **Outbound HTTP/HTTPS Client (`rustls` + `webpki-root-certs`):** `http_fetch_body`, `http_client_request(method, url, headers, body)`, `http_client_post(url, content_type, body)`, `web_proxy_forward_safe` (with SSRF IP blocking before connect)
