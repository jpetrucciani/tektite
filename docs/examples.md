# Examples Gallery (`01`–`49`)

Every example under [`examples/`](../examples/) is type-checked, compiled, and verified in CI. Run any example with `tektite run examples/<name>.tek` or build a standalone binary with `tektite build --release examples/<name>.tek`.

## Flagship Pure-`.tek` Applications & Workspaces

| # | Example | Highlights |
| :-: | :--- | :--- |
| 46 | [`46_workspace_multibin/`](../examples/46_workspace_multibin/tektite.toml) | Multi-package `.tek` systems workspace (`mux-proto`, `sys-net`) + 2 `[[bin]]` CLI binaries (`mux-client`, `mux-server`): `pub enum` tuple matching, `pub trait`/`impl`, credit-based TCP & two-process stdio mux framing, confined 9P2000.L LocalFS, L3 IPv4/UDP + WebSocket, POSIX signals & TTY geometry, `#line` DWARF debug info, `tektite doc`, and executable doctests (`tektite test --doc`) |
| 47 | [`47_static_toolkit_cli/`](../examples/47_static_toolkit_cli/tektite.toml) | Multi-module pure-`.tek` static CLI toolkit (`tekhash`): multi-call `argv[0]` symlink dispatch (`crc32`, `b64`, `wcount`, `fscan`, `sigcheck`), hardware `PCLMULQDQ` CRC32, zero-copy `ByteBuf` Base64 & SIMD `wc`, zero-stat `d_type` directory scanner (`buf_readdir_typed`), shell completions, and capability-gated `needs { SysRaw }` + `trusted { ... }` signal delivery |
| 48 | [`48_pq_ssh_kex_and_mtls.tek`](../examples/48_pq_ssh_kex_and_mtls.tek) | Post-quantum OpenSSH `mlkem768x25519-sha256` hybrid KEX (FIPS 203 ML-KEM-768 + RFC 7748 X25519), Ed25519 host signing, ChaCha20-Poly1305 & AES-256-GCM AEAD, Unix domain sockets, and custom-CA mTLS (`X25519MLKEM768`) building blocks |
| 49 | [`49_verified_contracts.tek`](../examples/49_verified_contracts.tek) | Decidable verified contracts & termination (`total`, `where`, `ensures`, `old(x)` on `inout`, loop `invariant`, `decreases`, Euclidean `gcd` remainder termination, chained call-site 100% bounds-check elision, `tektite lint --strict-trusted`, and zero-toolchain `--standalone` native compilation) |
| 34 | [`34_daily_cli_todo.tek`](../examples/34_daily_cli_todo.tek) | Daily-driver SQLite WAL task manager CLI (`add`, `list`, `done`, `stats`, `--help`, `TODO_DB` env var) using `f"..."`, `.method()` syntax, and `Result<i64, Str>` |
| 33 | [`33_generics_and_modules/`](../examples/33_generics_and_modules/main.tek) | Generic functions (`pick_max<T>`) & structs (`Pair<A, B>`), selective & qualified module imports (`math_a::{...}`, `math_b::...`), and private helper isolation |
| 32 | [`32_ergonomics_fstr_methods_raii.tek`](../examples/32_ergonomics_fstr_methods_raii.tek) | `f"..."` interpolation, stdlib method syntax, built-in `Option`/`Result`/`?`, capturing closures (`map`/`filter`/`fold`), and 1,000-iteration zero-leak RAII proof |
| 29 | [`29_pure_tek_app/`](../examples/29_pure_tek_app/main.tek) | Multi-file pure `.tek` project importing `lib_store.tek` (`Vec`, `Map`, `Str`, `RingPipe`, Plan 9 `Namespace`, `rfork`) with unit tests |
| 30 | [`30_pure_tek_sqlite_9p_app.tek`](../examples/30_pure_tek_sqlite_9p_app.tek) | Standalone AOT binary (**0.74 ms** exec) combining SQLite WAL, Plan 9 9P2000 namespace, closures, `defer`, `?`, `catch`, and `match` |
| 31 | [`31_testing_showcase.tek`](../examples/31_testing_showcase.tek) | Baked-in unit + E2E testing showcase (rich assertions, Plan 9/SQLite isolation, ephemeral HTTP server, tempdir, black-box CLI runner) |
| 26 | [`26_direct_stdlib_native.tek`](../examples/26_direct_stdlib_native.tek) | Direct native MIR lowering across `Vec`, `Map`, `Str`, `Fs`, `SQLite`, and `NS` (**1.28 ms** exec) |

## Core CLI, Data, Web & FFI (`01`–`12`)

| # | Example | Highlights |
| :-: | :--- | :--- |
| 01 | [`01_cli_grep.tek`](../examples/01_cli_grep.tek) | Parallel grep CLI (`17.0 KB` native ELF, **2.81 ms** on 16 MB corpus) |
| 02 | [`02_dataframe_parquet.tek`](../examples/02_dataframe_parquet.tek) | Typed `Table<{...}>` DataFrame pipeline with native Parquet I/O |
| 03 | [`03_ffi_and_python.tek`](../examples/03_ffi_and_python.tek) | `export(c)` and `export(python)` zero-copy C-ABI & Arrow PyCapsule library |
| 04 | [`04_sqlite_webserver.tek`](../examples/04_sqlite_webserver.tek) | HTTP/1.1 JSON API server with `/healthz`, `/readyz`, and SQLite WAL (**4,545 POST req/s**) |
| 05 | [`05_parquet_edit.tek`](../examples/05_parquet_edit.tek) | Read 500k-row Parquet, filter/edit columns, write ZSTD Parquet (**41.32 ms**, 4.25× faster than Polars) |
| 06 | [`06_sqlite_cli.tek`](../examples/06_sqlite_cli.tek) | Ergonomic SQLite query & inspection CLI |
| 07 | [`07_sbe_decoder.tek`](../examples/07_sbe_decoder.tek) | Zero-copy `bitstruct` SBE binary decoder (**536M frames/sec**, `20.6 KB` ELF) |
| 08 | [`08_log_etl.tek`](../examples/08_log_etl.tek) | Streaming `.jsonl.zst` log ETL (**17.98 ms** on 200k lines, 9.7× faster than Polars) |
| 09 | [`09_reverse_proxy.tek`](../examples/09_reverse_proxy.tek) | Concurrent HTTP reverse proxy (**4,693 req/s** at 16c, outperforming Rust & Go) |
| 10 | [`10_sqlite_parquet_join.tek`](../examples/10_sqlite_parquet_join.tek) | Hybrid SQLite + Parquet 500k-row join (**20.42 ms**, 8.6× faster than Polars) |
| 11 | [`11_startup_script.tek`](../examples/11_startup_script.tek) | Single-file shebang script (**1.60 ms** warm, **0.46 ms** AOT, `15.5 KB` ELF) |
| 12 | [`12_remote_api_cli.tek`](../examples/12_remote_api_cli.tek) | Remote JSON HTTP API client CLI |

## Zero-Runtime Compute, Wire Protocols & Practical Workloads (`13`–`22`)

| # | Example | Highlights |
| :-: | :--- | :--- |
| 13 | [`13_proto_order_router.tek`](../examples/13_proto_order_router.tek) | Transparent Protobuf order router (**3.17 ms**, `15.5 KB` ELF) |
| 14 | [`14_flatbuf_tick_engine.tek`](../examples/14_flatbuf_tick_engine.tek) | FlatBuffers market tick engine (**6.13 ms**, `15.5 KB` ELF) |
| 15 | [`15_network_packet_parser.tek`](../examples/15_network_packet_parser.tek) | Zero-copy Ethernet/IPv4/TCP `bitstruct` parser (**2.19 ms**, `15.5 KB` ELF) |
| 16 | [`16_dst_consensus_sim.tek`](../examples/16_dst_consensus_sim.tek) | Deterministic state-machine consensus simulation (**1.61 ms**, `15.5 KB` ELF) |
| 17 | [`17_mvs_matrix_ops.tek`](../examples/17_mvs_matrix_ops.tek) | Mutable Value Semantics dense matrix math (**4.68 ms**, `15.5 KB` ELF) |
| 18 | [`18_csv_to_parquet.tek`](../examples/18_csv_to_parquet.tek) | Messy CSV sanitizer → ZSTD Parquet (**40.81 ms** on 500k rows, 4.65× vs Polars) |
| 19 | [`19_blake3_dedup_hasher.tek`](../examples/19_blake3_dedup_hasher.tek) | Parallel BLAKE3 content-addressed deduplicator (**13.02 ms** on 64 MB) |
| 20 | [`20_secret_scanner.tek`](../examples/20_secret_scanner.tek) | Multi-rule DFA secret scanner (**10.90 ms** on 32 MB, 2.77× vs Rust) |
| 21 | [`21_wal_kv_dst.tek`](../examples/21_wal_kv_dst.tek) | CRC32C framed WAL KV store with crash-recovery DST (**13.89 ms** on 50k ops) |
| 22 | [`22_dns_mqtt_wire.tek`](../examples/22_dns_mqtt_wire.tek) | DNS + MQTT wire protocol frame decoder (**1.11 ms** on 5M frames, `15.6 KB` ELF) |

## Crypto, Plan 9, Vector Search, WASM & Formal Verification (`23`–`28`)

| # | Example | Highlights |
| :-: | :--- | :--- |
| 23 | [`23_crypto_search_json.tek`](../examples/23_crypto_search_json.tek) | BLAKE3, ChaCha20-Poly1305, AES-256-GCM, Ed25519, Aho-Corasick & SIMD JSON tape |
| 24 | [`24_plan9_namespace_9p.tek`](../examples/24_plan9_namespace_9p.tek) | Plan 9 union `Namespace` (`MREPL`/`MBEFORE`/`MAFTER`) + 9P2000 protocol + `CtlStatusFs` |
| 25 | [`25_plan9_unix_toolkit.tek`](../examples/25_plan9_unix_toolkit.tek) | Plan 9 `dial`, `rfork` monotone caps, `PlumbRouter`, and **4.35 GB/s** `UnixPipeline` |
| 27 | [`27_grpc_vec_cluster_verify.tek`](../examples/27_grpc_vec_cluster_verify.tek) | Compiles to **479-byte** `wasm32-wasip2`, runs `tektite sim` & `tektite verify` |
| 28 | [`28_vec_hybrid_search.tek`](../examples/28_vec_hybrid_search.tek) | 50k × 128d hybrid SIMD vector search (**0.72 ms** IVF-Flat, **6.11 ms** Exact) |

## CLI Tools, App Platform, WebApps, TUI & MCP (`35`–`45`)

| # | Example | Highlights |
| :-: | :--- | :--- |
| 35 | [`35_cli_clap_demo.tek`](../examples/35_cli_clap_demo.tek) | Clap-grade CLI flags, subcommands, env-var precedence, typo suggestions, & bash/zsh/fish completions |
| 36 | [`36_argus.tek`](../examples/36_argus.tek) | Multi-threaded HTTP request logger & Prometheus metrics sidecar |
| 37 | [`37_epimetheus.tek`](../examples/37_epimetheus.tek) | Local & HTTP/HTTPS JSON/YAML/CSV flattener exposed as Prometheus metrics |
| 38 | [`38_tektop.tek`](../examples/38_tektop.tek) | Interactive `termios` TUI live system monitor (`htop`-lite, `--once` snapshot mode) |
| 39 | [`39_mcp_server.tek`](../examples/39_mcp_server.tek) | Standalone static JSON-RPC 2.0 MCP server over `stdio` |
| 40 | [`40_job_queue.tek`](../examples/40_job_queue.tek) | Single-binary job queue with `embed_str()`, `:id` router, retries/DLQ, SSE & RFC 6455 WebSocket |
| 41 | [`41_reverse_proxy.tek`](../examples/41_reverse_proxy.tek) | Static L7 reverse proxy with layered config, SSRF blocking, rate limiting (`429`), `/metrics`, & native TLS |
| 42 | [`42_htmx_todo_webapp.tek`](../examples/42_htmx_todo_webapp.tek) | Single-binary responsive HTMX Todo WebApp + JSON REST API with Argon2id/PBKDF2, HS256 JWT, CSRF, RBAC/scopes, & Brotli/Gzip `embed_asset` |
| 43 | [`43_teknews_hn.tek`](../examples/43_teknews_hn.tek) | Full-featured Hacker News-style reactive HTMX webapp with seeded posts, nested comments, salted auth, CSRF, & SQLite WAL |
| 44 | [`44_pure_tek_web_server.tek`](../examples/44_pure_tek_web_server.tek) | Pure-`.tek` RFC 9112 HTTP/1.1 parser & router running over cross-platform `epoll`/`kqueue`/`WSAPoll` (cross-compiled to Linux, macOS, & Windows) |
| 45 | [`45_bubbletea_tui.tek`](../examples/45_bubbletea_tui.tek) | Pure-`.tek` Elm-architecture (`std::tui`) Bubbletea-style interactive TUI app with list, filter, text input, viewport, and `--once` snapshot mode |

## External Schemas (`examples/schemas/`)

- [`orders.proto`](../examples/schemas/orders.proto) · [`market_tick.fbs`](../examples/schemas/market_tick.fbs) · [`mdp3.xml`](../examples/schemas/mdp3.xml) · [`api.openapi.json`](../examples/schemas/api.openapi.json) · [`kv_rpc.proto`](../examples/schemas/kv_rpc.proto)
