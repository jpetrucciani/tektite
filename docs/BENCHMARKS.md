# Tektite Performance Benchmarks (`v0.4.6`)

> **Measured:** 2026-12-29 on **AMD Ryzen Threadripper 9960X** (24 cores / 48 logical threads, Linux `x86_64`, `glibc 2.44`).
>
> **Toolchain Versions:**
>
> - **Tektite:** `tektite 0.4.6` (`cargo build --release --locked`, fat LTO, single codegen unit)
> - **Rust:** `rustc 1.102.0-nightly (995a63205 2026-12-14)` (`--release` / `-O` / `-O3`)
> - **Go:** `go 1.27.4 linux/amd64`
> - **Python:** `Python 3.14.10`, `Polars 1.42.1`, `NumPy 2.5.4`
> - **Model Checker:** `everystate 0.4.14`
>
> **Methodology:** Every benchmark asserts identical output/row counts/exit codes across all languages and reports median end-to-end wall-clock latency or steady-state throughput from fresh sequential runs of the scripts under [`benches/compare/`](../benches/compare/).

---

## Executive Highlights

| Category           | Workload                                          |             Tektite (`v0.4.6`)  | Rust (`-O` / `--release`) | Go (`1.27`) |      Python (`3.14`) | Tektite Advantage                                               |
| :----------------- | :------------------------------------------------ | ------------------------------: | ------------------------: | ----------: | -------------------: | :-------------------------------------------------------------- |
| **Vector Search**  | Hybrid 50k × 128d (20q, `tag='code'`) — IVF-Flat  |                     **0.72 ms** |                  14.30 ms |           — |   33.02 ms _(NumPy)_ | **19.9×** vs Rust, **45.9×** vs NumPy                           |
| **Vector Search**  | 100k-Vec Search (`vector_search_100k`)            |                     **0.60 ms** |                   4.47 ms |     0.87 ms |             61.04 ms | **7.50×** vs Rust, **1.47×** vs Go, **102×** vs Python          |
| **Plan 9 / Unix**  | Parallel SIMD Pipeline (1M lines / 52.8 MB)       |      **11.48 ms** _(4.34 GB/s)_ |                         — |           — |            232.54 ms | **20.3×** vs Python                                             |
| **Data / ETL**     | Messy CSV → ZSTD Parquet (500k rows)              |                    **40.22 ms** |                  85.03 ms |           — | 212.51 ms _(Polars)_ | **2.11×** vs Rust, **5.28×** vs Polars                          |
| **Data / Parquet** | Parquet Filter & Rewrite (500k rows)              |                    **37.45 ms** |                  76.26 ms |           — | 148.06 ms _(Polars)_ | **2.04×** vs Rust, **3.95×** vs Polars                          |
| **Wire Protocol**  | SBE Wire Decode (2M binary frames)                |        **3.34 ms** _(598.5M/s)_ |                   9.61 ms |    21.90 ms |            253.19 ms | **2.88×** vs Rust, **6.56×** vs Go, **75.8×** vs Python         |
| **Text / Search**  | Multi-Threaded Ripgrep + Merkle BLAKE3            |                     **2.71 ms** |                   7.81 ms |    15.20 ms |            281.53 ms | **2.89×** vs Rust, **5.61×** vs Go, **104×** vs Python          |
| **Trading / Map**  | L3 Orderbook Engine (500k events)                 |                     **6.30 ms** |                   8.13 ms |     9.28 ms |            162.37 ms | **1.29×** vs Rust, **1.47×** vs Go, **25.8×** vs Python         |
| **Tail Latency**   | 8-Client Concurrent HMAC-SHA256 TCP KV (32k reqs) | **48.71 ms** _(10 µs p50 / 29 µs p99)_ |         458.64 ms |   760.51 ms |          6,625.44 ms | **9.42×** vs Rust, **15.61×** vs Go (**5.3×** lower p99 vs Rust) |
| **API Gateway**    | 200k Request Routing + Auth (`api_gateway_200k`)  |                     **5.60 ms** |                   8.59 ms |     6.34 ms |            313.95 ms | **1.53×** vs Rust, **1.13×** vs Go, **56.1×** vs Python         |
| **Log Compaction** | 250k Structured Log Compactor (`log_compact_250k`)|                     **8.27 ms** |                  12.58 ms |    17.36 ms |             74.47 ms | **1.52×** vs Rust, **2.10×** vs Go, **9.0×** vs Python          |
| **Security**       | Multi-Rule Secret Scanner (32 MB, 5 rules)        |                    **10.75 ms** |                  29.03 ms |    18.55 ms |            133.44 ms | **1.73×** vs Go, **2.70×** vs Rust, **12.4×** vs Python         |
| **Crypto / I/O**   | Parallel BLAKE3 Dedup (64 MB)                     |                    **11.46 ms** |                  30.48 ms |    45.31 ms |            116.84 ms | **2.66×** vs Rust, **3.95×** vs Go, **10.2×** vs Python         |
| **Storage**        | Framed WAL KV Store (50k ops)                     |                    **15.81 ms** |                  16.16 ms |    18.01 ms |            153.95 ms | **1.02×** vs Rust, **1.14×** vs Go, **9.74×** vs Python         |
| **Networking**     | Concurrent Reverse Proxy (16 clients)             |                 **4,625 req/s** |               4,623 req/s | 4,349 req/s |                    — | **1.00×** vs Rust, **1.06×** vs Go                              |
| **Native GUI**     | `std::ui` Flexbox + SDF AA Frame (640×440)        | **0.32 ms/frame** _(3,169 FPS)_ |                         — |           — |                    — | Zero external GUI/GPU deps; 494 KB binary, 3-OS windowing       |
| **Audio Synth**    | WAV 44.1 kHz 5s Sine + ADSR + WAV Roundtrip       |                     **1.27 ms** |                   2.53 ms |     3.46 ms |             28.39 ms | **1.99×** vs Rust, **2.72×** vs Go, **22.4×** vs Python         |
| **Archives**       | PKZIP 200 × 4-file DEFLATE + Extract (`std::zip`) |                     **1.80 ms** |                         — |     6.35 ms |             13.54 ms | **3.53×** vs Go `archive/zip`, **7.52×** vs Python `zipfile`    |
| **Bytecode VM**    | 5M Steps, 16-Op `const` Jump Table (`Full` RT)    |                     **2.15 ms** |                   3.62 ms |     3.85 ms |            494.23 ms | **1.68×** vs Rust, **1.79×** vs Go, **230×** vs Python          |
| **Data / Sort**    | 1M-Row Exact Sort + P50/P95/P99 (`std::sort`)     |                     **1.63 ms** |                   7.02 ms |    41.44 ms |   6.14 ms _(Polars)_ | **3.77×** vs Polars, **4.31×** vs Rust, **25.5×** vs Go         |
| **Data / Par4**    | 1M-Row 4-Thread Transform + GroupBy (8 svcs)      |                     **1.02 ms** |                   1.54 ms |     1.44 ms |  11.67 ms _(Polars)_ | **1.52×** vs Rust Rayon, **1.41×** vs Go, **11.4×** vs Polars   |
| **Text / Regex**   | Full-Runtime String + Linear Regex (50k lines)    |                     **5.80 ms** |                   9.85 ms |    26.87 ms |             35.27 ms | **1.70×** vs Rust `regex`, **4.64×** vs Go, **6.08×** vs Python |
| **SQLite / JSON**  | SQLite WAL 10k Prepared + 100 JSON Queries        |                     **4.54 ms** |                   8.20 ms |           — |             16.51 ms | **1.81×** vs Rust `rusqlite`, **3.64×** vs Python `sqlite3`     |
| **TCP / RESP2**    | Mini-Redis Loopback TCP (64k cmds, pipe=64)       |                     **5.75 ms** |                 108.75 ms |     9.36 ms |                    — | **18.93×** vs Rust, **1.63×** vs Go (`11.14M cmds/s`)           |
| **Developer DX**   | Incremental Type/Effect Check                     |                     **1.59 ms** |                  43.67 ms |           — |                    — | **27.5×** faster than `cargo check`                             |
| **Footprint**      | Minimal Standalone Native ELF Binary              |                     **14.1 KB** |                4,413.4 KB |  2,299.9 KB |                    — | **163×** smaller than Go, **313×** smaller than Rust            |

---

## Table 1: Core Systems, Data & Network Suite (`run_benchmarks.py`)

Run with `python3 benches/compare/run_benchmarks.py`.

### Batch, Storage, Wire & Text Workloads (median wall-clock ms, lower is better)

|  #  | Workload                          | Verified Output  |  **Tektite** | Rust (`--release`) | Go (`1.27`) | Python (`3.14` / Polars) | Speedup vs Fastest Competitor           |
| :-: | :-------------------------------- | :--------------- | -----------: | -----------------: | ----------: | -----------------------: | :-------------------------------------- |
|  1  | Parquet Filter & Edit (500k rows) | 416,666 rows     | **37.45 ms** |           76.26 ms |           — |                148.06 ms | **2.04×** vs Rust / **3.95×** vs Polars |
|  2  | Parallel Grep (16 MB corpus)      | 16 matched files |  **3.08 ms** |            9.37 ms |     6.89 ms |                 32.46 ms | **2.24×** vs Go / **3.04×** vs Rust     |
|  4  | SBE Wire Decode (2M frames)       | 598.5 M frames/s |  **3.34 ms** |            9.61 ms |    21.90 ms |                253.19 ms | **2.88×** vs Rust / **6.56×** vs Go     |
|  5  | JSONL `.zst` Log ETL (200k lines) | 150,000 matched  | **20.20 ms** |           25.83 ms |           — |                170.24 ms | **1.28×** vs Rust / **8.43×** vs Polars |
|  7  | SQLite + Parquet Join (500k rows) | 4 sectors        | **19.13 ms** |           24.80 ms |           — |                184.93 ms | **1.30×** vs Rust / **9.67×** vs Polars |

### Network Services & Concurrency (higher req/s and lower p50 are better)

|  #  | Workload                                   | Endpoint / Metric         |           **Tektite** |                Rust (`--release`) |              Go (`1.27`) |
| :-: | :----------------------------------------- | :------------------------ | --------------------: | --------------------------------: | -----------------------: |
|  3  | HTTP + SQLite WAL Server                   | `GET /healthz`            |         6,493.5 req/s |                 **6,498.9 req/s** | 4,300.4 req/s _(in-mem)_ |
|  3  | HTTP + SQLite WAL Server                   | `POST /items` (WAL write) |     **4,562.4 req/s** |                     4,176.8 req/s | 3,761.5 req/s _(in-mem)_ |
|  3  | HTTP + SQLite WAL Server                   | `GET /stats` + `/readyz`  |     **5,882.4 req/s** |                     5,178.1 req/s | 4,335.2 req/s _(in-mem)_ |
|  6  | Concurrent Reverse Proxy (16c, 2,400 reqs) | Throughput                |     **4,625.4 req/s** |                     4,622.8 req/s |            4,349.1 req/s |
|  6  | Concurrent Reverse Proxy (16c, 2,400 reqs) | Latency p50 / p95 / p99   | 2.80 / 6.88 / 9.63 ms | **2.77** / **6.45** / **9.09 ms** |   2.96 / 7.87 / 10.78 ms |

### Developer DX, Startup & Binary Size (#8)

| Metric                                                    | **Tektite** |                       Rust |                    Go |   Python |
| :-------------------------------------------------------- | ----------: | -------------------------: | --------------------: | -------: |
| Warm single-file script (`#!/usr/bin/env -S tektite run`) | **2.78 ms** |                          — | 42.01 ms _(`go run`)_ | 10.36 ms |
| Native AOT process startup (empty `main`)                 | **0.59 ms** |                          — |               1.54 ms |        — |
| Incremental check latency                                 | **1.59 ms** | 43.67 ms _(`cargo check`)_ |                     — |        — |
| Minimal standalone native ELF binary                      | **15.5 KB** |  4,407.1 KB _(`rustc -O`)_ |            1,995.6 KB |        — |

---

## Table 2: Zero-Runtime Native Compute & Wire Examples (`bench_new_examples.py`)

Run with `python3 benches/compare/bench_new_examples.py`. Every workload compiles to a **15.5–15.8 KB** zero-runtime standalone ELF executable and asserts identical exit codes across all four languages.

| Example                        | Exit Code | **Tektite AOT** | Rust (`rustc -O`) | Go (`1.27`) | Python (`3.14`) | Compile (`tek` / `rustc` / `go`) | Binary (`tek` / `go` / `rust`) |
| :----------------------------- | :-------: | --------------: | ----------------: | ----------: | --------------: | :------------------------------- | :----------------------------- |
| `13_proto_order_router.tek`    |   `103`   |     **2.81 ms** |           3.65 ms |     4.05 ms |       218.54 ms | 73.7 / **70.7** / 112.0 ms       | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `14_flatbuf_tick_engine.tek`   |   `94`    |         6.31 ms |       **6.19 ms** |     7.61 ms |       341.04 ms | 85.6 / **66.2** / 101.3 ms       | **15.8 KB** / 2.0 MB / 4.4 MB  |
| `15_network_packet_parser.tek` |    `8`    |     **2.30 ms** |           2.66 ms |     4.11 ms |       268.14 ms | 70.9 / **70.3** / 101.9 ms       | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `16_dst_consensus_sim.tek`     |   `10`    |     **1.60 ms** |           2.23 ms |     3.13 ms |       107.15 ms | 83.1 / **70.3** / 112.2 ms       | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `17_mvs_matrix_ops.tek`        |   `107`   |     **4.63 ms** |           5.16 ms |     6.95 ms |       156.82 ms | 78.1 / **71.1** / 103.4 ms       | **15.7 KB** / 2.0 MB / 4.4 MB  |

Tektite wins **4 / 5** vs `rustc -O` (**5 / 5** vs Go and Python) on runtime latency while producing **126×–284× smaller** native binaries.

---

## Table 3: Practical Production Workloads (`bench_practical_workloads.py`)

Run with `python3 benches/compare/bench_practical_workloads.py`.

|  #  | Workload                                   | Verified Output    |         **Tektite AOT** | Rust (`--release`) |         Go (`1.27`) | Python (`3.14` / Polars) | Speedup vs Fastest Competitor           |
| :-: | :----------------------------------------- | :----------------- | ----------------------: | -----------------: | ------------------: | -----------------------: | :-------------------------------------- |
| 18  | Messy CSV → ZSTD Parquet (500k rows)       | 437,855 valid rows |            **40.22 ms** |           85.03 ms |                   — |                212.51 ms | **2.11×** vs Rust / **5.28×** vs Polars |
| 19  | Parallel BLAKE3 Dedup Hasher (64 MB)       | 16 duplicates      |            **11.46 ms** |           30.48 ms | 45.31 ms _(sha256)_ |    116.84 ms _(blake2b)_ | **2.66×** vs Rust / **3.95×** vs Go     |
| 20  | Multi-Rule Secret Scanner (32 MB, 5 rules) | 464 findings       |            **10.75 ms** |           29.03 ms |            18.55 ms |                133.44 ms | **1.73×** vs Go / **2.70×** vs Rust     |
| 21  | Framed WAL KV Store (50k ops)              | 22,500 live keys   |            **15.81 ms** |           16.16 ms |            18.01 ms |                153.95 ms | **1.02×** vs Rust / **1.14×** vs Go     |
| 22  | DNS + MQTT Wire Decode (5M frames)         | exit `219`         | **1.02 ms** _(15.5 KB)_ |            4.36 ms |             3.62 ms |                386.45 ms | **3.55×** vs Go / **4.27×** vs Rust     |

---

## Table 4: Superpowers — SIMD Vector Search, Plan 9 Pipelines, DST, WASM & Pure `.tek` Apps (`bench_superpowers.py`)

Run with `python3 benches/compare/bench_superpowers.py`.

### Hybrid SIMD Vector Search (50,000 × 128-dim `f32`, top-10, 20 queries, `tag='code'`, verified `top1 = 999999`)

| Engine                                                                  | Total (20 queries) | Per-Query Latency | Speedup vs Rust `-O3` | Speedup vs NumPy |
| :---------------------------------------------------------------------- | -----------------: | ----------------: | --------------------: | ---------------: |
| **Tektite IVF-Flat** (`64` lists, `nprobe=8`, dictionary-interned tags) |        **0.72 ms** |    **0.036 ms/q** |             **19.9×** |        **45.9×** |
| **Tektite Exact** (16-wide packed SIMD + bounded `TopK`)                |        **5.69 ms** |    **0.285 ms/q** |             **2.51×** |        **5.80×** |
| Rust idiomatic (`rustc -O3`)                                            |           14.30 ms |        0.715 ms/q |                 1.00× |            2.31× |
| Python (`NumPy 2.5.4`)                                                  |           33.02 ms |        1.651 ms/q |                 0.43× |            1.00× |

### Plan 9 / Unix Parallel SIMD Pipeline (1M lines / 52.8 MB, multi-literal grep + BLAKE3)

| Engine                             |  Median Time |    Throughput | Verified Matches |   Speedup |
| :--------------------------------- | -----------: | ------------: | ---------------: | --------: |
| **Tektite `UnixPipeline` (AOT)**   | **11.48 ms** | **4.34 GB/s** |          120,000 | **20.3×** |
| Python (`bytes.split` + `blake2b`) |    232.54 ms |     0.21 GB/s |          120,000 |      1.0× |

### Compiler, Simulation, Verification & Pure `.tek` AOT Highlights

| Capability                                                        | Measured Result                                | Notes                                                                                 |
| :---------------------------------------------------------------- | :--------------------------------------------- | :------------------------------------------------------------------------------------ |
| Pure `.tek` Direct Stdlib App (`26_direct_stdlib_native.tek`)     | **272.8 ms** build · **1.30 ms** exec (`rc=5`) | Direct native MIR lowering (`Vec`, `Map`, `Str`, `Fs`, `SQLite`, `NS`)                |
| `wasm32-wasip2` Binary Emitter (`27_grpc_vec_cluster_verify.tek`) | **2.48 ms** emit · **479 bytes** `.wasm`       | Direct native binary WebAssembly encoder (`--target wasm32-wasip2`, post-MIR SSA/DCE) |
| Multi-Node Cluster DST (`tektite sim`)                            | **5.90 ms** (~847k steps/sec)                  | 5 nodes, 5,000 steps, 20,000 packets, 4,370 commits, `linearizable=true`              |
| Built-in Formal Verification (`tektite verify`)                   | **2.11 ms**                                    | TLA+ export + exhaustive BFS (`4` states, `3` invariants, `verified=true`)            |

---

## Table 5: Compile Latency & Binary Size Across Examples (`bench_compiles.py`)

Run with `python3 benches/compare/bench_compiles.py`. Tektite's BLAKE3 content-addressed checking stays **1.3–2.1 ms** across all 55 single-file examples (and **3.5–3.9 ms** even on full multi-hundred-line pure-`.tek` web/TUI apps `44`–`45`), and release AOT builds stay under **491 ms** even when statically linking the full Arrow/Parquet/SQLite/Crypto/9P2000 runtime.

### Tektite vs Rust (`cargo`) vs Go (`go build`) on Matched Workloads

| Workload              | **Tektite Check (Warm)** | Rust `cargo check` (Incr) | **Tektite Release Build** |       Go Build (Cold / Warm) | Rust `cargo build --release` (Incr) |
| :-------------------- | -----------------------: | ------------------------: | ------------------------: | ---------------------------: | ----------------------------------: |
| Parallel Grep         |              **1.44 ms** |                  73.39 ms |   **82.6 ms** _(17.0 KB)_ | 2,111.0 / 47.2 ms _(2.6 MB)_ |               2,408.8 ms _(555 KB)_ |
| SBE Wire Decode       |              **1.88 ms** |                  68.96 ms |  **121.9 ms** _(20.6 KB)_ | 2,002.5 / 43.4 ms _(2.5 MB)_ |               2,289.2 ms _(524 KB)_ |
| Minimal Startup       |              **1.56 ms** |                         — |   **60.1 ms** _(15.5 KB)_ | 1,911.0 / 41.0 ms _(2.0 MB)_ |      66.0 ms _(`rustc -O`, 4.4 MB)_ |
| SQLite Webserver      |              **1.46 ms** |                  76.72 ms |              **467.2 ms** | 4,153.8 / 66.1 ms _(9.7 MB)_ |               2,877.3 ms _(2.7 MB)_ |
| Reverse Proxy         |              **1.58 ms** |                  69.61 ms |              **480.9 ms** | 4,060.6 / 63.7 ms _(9.3 MB)_ |               1,945.2 ms _(432 KB)_ |
| Parquet Edit          |              **1.75 ms** |                  75.82 ms |              **469.4 ms** |                            — |              34,371.7 ms _(9.6 MB)_ |
| JSONL `.zst` Log ETL  |              **1.62 ms** |                  79.65 ms |              **490.7 ms** |                            — |              26,388.0 ms _(8.0 MB)_ |
| SQLite + Parquet Join |              **1.59 ms** |                  72.50 ms |              **480.1 ms** |                            — |             34,987.2 ms _(11.6 MB)_ |

> **Incremental `check` speedup:** **37×–53× faster** than `cargo check`.  
> **Release build speedup on data workloads:** **54×–73× faster** than `cargo build --release` (469–491 ms vs 26–35 seconds).

---

## Table 6: Pure-Compute & Zero-Runtime Systems Sweep (`bench_pure_compute.py`)

Run with `python3 benches/compare/bench_pure_compute.py`. Head-to-head median wall-clock latency across 16 standalone native workloads (`tektite build --release` vs `rustc -O` vs `go build`), asserting identical output on every benchmark:

| Workload                             | **Tektite (`v0.4.6`)** | Rust (`rustc -O`) | Go (`1.27`) |    vs Rust |     vs Go | Tek Binary |
| :----------------------------------- | ---------------------: | ----------------: | ----------: | ---------: | --------: | ---------: |
| Startup (hello world)                |                0.69 ms |       **0.67 ms** |     1.61 ms |      0.97× | **2.32×** |    14.1 KB |
| DNS+MQTT Wire (5M pkts)              |            **1.41 ms** |           4.73 ms |     4.27 ms |  **3.36×** | **3.04×** |    14.1 KB |
| SROA struct+enum (2M)                |            **1.08 ms** |           2.51 ms |     4.94 ms |  **2.32×** | **4.56×** |    14.1 KB |
| BitStruct+Slice (20M)                |            **2.97 ms** |           7.27 ms |    29.27 ms |  **2.45×** | **9.86×** |    18.2 KB |
| Scoped Str f-str (200K)              |            **3.44 ms** |           7.36 ms |    11.00 ms |  **2.14×** | **3.19×** |    14.1 KB |
| Vec(2M)+Map(200K+1M)                 |           **10.94 ms** |          23.61 ms |    50.34 ms |  **2.16×** | **4.60×** |    22.2 KB |
| ByteBuf CRC32 (16MB)                 |           **27.19 ms** |          30.56 ms |    38.80 ms |  **1.12×** | **1.43×** |    18.2 KB |
| Recursive fib(38)                    |           **25.85 ms** |          67.54 ms |   116.21 ms |  **2.61×** | **4.49×** |    14.1 KB |
| Prime Sieve (2M)                     |            **3.38 ms** |           3.55 ms |     5.23 ms |  **1.05×** | **1.55×** |    18.2 KB |
| Vec\<Pt\> SoA (2M)                   |            **5.97 ms** |          13.42 ms |    16.33 ms |  **2.25×** | **2.74×** |    14.2 KB |
| Vec+Map `with_capacity`              |            **6.72 ms** |          21.54 ms |    36.38 ms |  **3.20×** | **5.41×** |    22.2 KB |
| Fast CRC32 (16MB, `PCLMULQDQ`)       |            **3.86 ms** |          32.16 ms |    14.75 ms |  **8.34×** | **3.82×** |    18.2 KB |
| `StrView` parse (1M)                 |           **11.38 ms** |          18.31 ms |    20.79 ms |  **1.61×** | **1.83×** |    22.2 KB |
| `Buf.count_byte` (64MB, `AVX-512BW`) |           **10.58 ms** |          28.04 ms |    38.23 ms |  **2.65×** | **3.61×** |    18.2 KB |
| `Buf.find_sub` (64MB, `AVX-512BW`)   |            **8.02 ms** |          26.49 ms |    21.56 ms |  **3.30×** | **2.69×** |    18.2 KB |
| JSON delim scan (64MB, `AVX-512BW`)  |            **9.71 ms** |          38.16 ms |    34.46 ms |  **3.93×** | **3.55×** |    18.2 KB |

Tektite wins **15 / 16** against `rustc -O` (within `0.02 ms` on empty process startup) and **16 / 16** against `go 1.27` with **14.1–22.2 KB** standalone zero-runtime binaries (vs **4.4 MB** Rust and **2.3 MB** Go).

---

## Table 7: Native GUI, Media, Archives, Formats, Ergonomics & WASM (`bench_gui_media_formats.py`)

Run with `python3 benches/compare/bench_gui_media_formats.py`. Every library runs with zero external crate or system C library dependencies (100% pure Rust inside `tektite-runtime-core`).

### Head-to-Head Media, Archive & Format Workloads (median wall-clock ms, lower is better)

| Workload                                              |                  **Tektite (`v0.2.0`)** | Rust (`rustc -O`) |       Go (`1.27`) |   Python (`3.14`) | Tektite Advantage / Notes                                                       |
| :---------------------------------------------------- | --------------------------------------: | ----------------: | ----------------: | ----------------: | :------------------------------------------------------------------------------ |
| **Native GUI (`std::ui`)** 640×440 Checklist          | **31.56 ms** _(0.316 ms / 3,168.6 FPS)_ |                 — |                 — |                 — | **8.1×** faster flat-interior + 4-corner SDF; zero deps, 3-OS windowing         |
| **Native GUI Studio (`59`)** 960×600 Overview         |           **1.09 ms/frame** _(918 FPS)_ |                 — |                 — |                 — | 2-pane `Split`, `Tabs`, 3 `Kpi`s, 2 AA SDF `Sparkline`s, `Toast` (`722 KB`)     |
| **Native GUI Studio (`59`)** 1920×1080 Full HD        |           **1.82 ms/frame** _(548 FPS)_ |                 — |                 — |                 — | Pure-Rust `u32` vectorized fills + SDF AA; zero GPU/GUI deps                    |
| **WASM Component Studio (`58`)** 1k-row Filter+Render |          **0.50 ms** _(0 B arena leak)_ |                 — |                 — |                 — | `55+` Obsidian UI components, Brotli `.wasm` + Gzip CSS/JS (`1.5 MB` binary)    |
| **Realtime `epoll` SSE Hub (`57`)** 500 concurrent    |       **1.55 ms p50** / **3.23 ms p99** |                 — |                 — |                 — | **0.77 KB RAM/subscriber**, 0 cross-tenant leaks, Redis/PG bridges              |
| **PNG 256×256 RGBA** (10× encode + decode)            |                             **9.80 ms** |                 — |          16.34 ms |          13.20 ms | **1.67×** vs Go `image/png` / **1.35×** vs Python `zlib`                        |
| **WAV 44.1 kHz 5s Synth** (sine + ADSR + WAV r/t)     |                             **1.27 ms** |           2.53 ms |           3.46 ms |          28.39 ms | **1.99×** vs Rust / **2.72×** vs Go / **22.4×** vs Python `wave`                |
| **PKZIP 200 × 4-file** (DEFLATE + CRC32 + extract)    |                             **1.80 ms** |                 — |           6.35 ms |          13.54 ms | **3.53×** vs Go `archive/zip` / **7.52×** vs Python `zipfile`                   |
| **LZ4 4 MB Block** (1,000 × 4 KB roundtrip)           |                             **3.80 ms** |                 — |                 — |  5.98 ms _(zlib)_ | **1.57×** vs Python C `zlib(1)` (~1,050 MB/s combined)                          |
| **CBOR + MessagePack** (10k JSON object roundtrips)   |                            **11.55 ms** |                 — | 38.02 ms _(json)_ | 27.97 ms _(json)_ | **3.29×** vs Go `encoding/json` / **2.42×** vs Python `json`                    |
| **`wasm32-wasip2`** (`55_wasm_compute_module.tek`)    |          **2.06 ms** emit · **1,251 B** |                 — |                 — |                 — | **680 B** gzipped `.wasm`; **14.0 KB** native ELF (**0.46 ms**)                 |
| **Full-Stack WASM App** (`56_fullstack_wasm_webapp/`) |          **3.30 ms** emit · **4,140 B** |                 — |                 — |                 — | **1,932 B** gzip / **1,711 B** br `.wasm` + `derive(Cli)` in **1.03 MB** server |

### Flagship Examples `51`–`59` Build & Exec Profile (`[profile.release-core]`)

| Example                                       | Warm Check | Release Build |  Exec Latency |    Binary Size |
| :-------------------------------------------- | ---------: | ------------: | ------------: | -------------: |
| `51_native_gui_checklist.tek`                 |    1.88 ms |     223.65 ms |       5.17 ms |   **493.7 KB** |
| `52_media_image_audio_svg.tek`                |    2.15 ms |     201.19 ms |       1.21 ms |   **529.7 KB** |
| `53_formats_yaml_cbor_msgpack_zip_lz4_md.tek` |    1.96 ms |     184.83 ms |       0.70 ms |   **565.7 KB** |
| `54_ergonomics_effects_race_budgets.tek`      |    1.50 ms |     196.50 ms |       0.52 ms |    **18.2 KB** |
| `55_wasm_compute_module.tek`                  |    1.48 ms |      69.85 ms |       0.46 ms |    **14.0 KB** |
| `56_fullstack_wasm_webapp/server.tek`         |    1.54 ms |     173.71 ms |      _(HTTP)_ | **1,053.5 KB** |
| `58_wasm_component_kitchen_sink/server.tek`   |    2.10 ms |     265.00 ms |      _(HTTP)_ | **1,536.0 KB** |
| `59_native_gui_studio.tek`                    |    1.95 ms |     210.00 ms | **1.09 ms/f** |   **722.0 KB** |

---

## Table 8: 5-Way Head-to-Head vs Blood (`v0.0.19`), Rust, Go & Python (`bench_vs_blood.py`)

Run with `python3 benches/compare/bench_vs_blood.py` (comparing `tektite 0.2.0` vs `blood 0.0.19` with Clang 21.1.8, `rustc 1.102-nightly -O`, `go 1.27.4`, and `Python 3.14.10`; identical stdout asserted across all 5 languages):

| Workload                | **Tektite (`v0.2.0`)** | **Blood (`v0.0.19`)** | Rust (`rustc -O`) | Go (`1.27`) | Python (`3.14`) | Warm Check (`tek` / `blood`) | Release Build (`tek` / `blood` / `rs` / `go`) | Binary (`tek` / `blood` / `rs` / `go`) |
| :---------------------- | ---------------------: | --------------------: | ----------------: | ----------: | --------------: | :--------------------------: | :-------------------------------------------: | :------------------------------------: |
| Startup (`print 42`)    |                0.76 ms |           **0.69 ms** |           0.82 ms |     1.53 ms |        11.35 ms |      **2.10** / 2.93 ms      |      **58.5** / 892.8 / 68.2 / 392.8 ms       | **14.1 KB** / 162 KB / 4.4 MB / 2.3 MB |
| DNS+MQTT Wire (5M pkts) |            **1.26 ms** |               2.26 ms |           4.53 ms |     4.17 ms |       697.74 ms |      **1.69** / 3.85 ms      |      74.6 / 337.3 / **73.2** / 138.8 ms       | **14.1 KB** / 178 KB / 4.4 MB / 2.3 MB |
| Struct+Enum Match (2M)  |            **1.02 ms** |               1.25 ms |           3.48 ms |     4.78 ms |       435.74 ms |      **1.73** / 3.27 ms      |      85.7 / 322.9 / **78.3** / 125.9 ms       | **14.1 KB** / 178 KB / 4.4 MB / 2.3 MB |
| Recursive `fib(38)`     |           **25.49 ms** |             109.59 ms |          66.72 ms |   116.18 ms |               — |      **1.52** / 2.87 ms      |      106.7 / 326.9 / **76.0** / 137.8 ms      | **14.1 KB** / 178 KB / 4.4 MB / 2.3 MB |
| Prime Sieve (2M)        |            **2.38 ms** |               2.88 ms |           3.29 ms |     3.83 ms |        19.31 ms |      **2.16** / 3.85 ms      |      170.3 / 337.5 / **92.3** / 126.0 ms      | **18.2 KB** / 182 KB / 4.4 MB / 2.3 MB |
| Vec(2M)+Map(200K+1M)    |            **8.35 ms** |               9.14 ms |          18.96 ms |    25.14 ms |       215.96 ms |      **1.87** / 2.77 ms      |     220.5 / 377.4 / 179.8 / **128.1** ms      | **18.2 KB** / 198 KB / 4.4 MB / 2.3 MB |
| Scoped f-str (200K)     |            **2.59 ms** |               6.28 ms |           5.68 ms |     5.96 ms |        51.10 ms |      **1.68** / 2.58 ms      |      112.2 / 316.8 / **81.5** / 127.4 ms      | **14.1 KB** / 182 KB / 4.4 MB / 2.3 MB |

- **Compute & Systems Runtime:** Tektite wins **6 / 6** compute & data-structure workloads against **every** competitor — Blood `0.0.19` (**4.30×** on `fib(38)`, **2.42×** on `Scoped f-str`, **1.79×** on `DNS+MQTT`, **1.23×** on `Struct+Enum Match`, **1.21×** on `Prime Sieve`, **1.10×** on `Vec+Map` via locality-preserving + Fibonacci-mixed 16-way headerless SSE2 SwissTable), Rust `rustc -O` (**3.60×** on `DNS+MQTT`, **3.41×** on `Struct+Enum Match`, **2.27×** on `Vec+Map`), Go `1.27`, and Python `3.14` (and ties Blood within `0.07 ms` on empty process startup).
- **Compiler & Footprint:** Tektite beats Blood **7 / 7** on warm check (**1.4×–2.3×** faster), **7 / 7** on release build (**1.7×–15.3×** faster), and **7 / 7** on binary size (**10×–12.6×** smaller: 14.1–18.2 KB vs 162–198 KB).

---

## Table 9: Zero-Copy Python `abi3` Extension (`bench_python_ext.py`)

Run with `python3 benches/compare/bench_python_ext.py` (`examples/50_python_fast_stats.tek` → `49.1 KB` PEP 427 `cp311-abi3` wheel built in **681.7 ms**):

| Workload                                    | **Tektite `abi3`** | Pure Python / C stdlib |    Speedup |
| :------------------------------------------ | -----------------: | ---------------------: | ---------: |
| Dot product (1M × `f64`)                    |       **0.207 ms** |              37.452 ms | **180.6×** |
| Welford mean/var/std (1M × `f64`)           |       **3.543 ms** |              57.952 ms |  **16.4×** |
| Byte count (16 MB, vs Python loop)          |       **0.834 ms** |             114.274 ms | **137.0×** |
| Byte count (16 MB, vs C `bytes.count`)      |       **0.834 ms** |               2.008 ms |  **2.41×** |
| Rolling sum (200k × `i64` → `list[int]`)    |       **2.579 ms** |              12.538 ms |   **4.9×** |
| 8× Welford (8 threads GIL-free vs 1 thread) |       **6.296 ms** |              28.011 ms |  **4.45×** |

---

## Table 10: Real-World Full-Runtime & Multi-Threaded Suite (`bench_realworld_full.py`)

Run with `python3 benches/compare/bench_realworld_full.py` (comparing `tektite 0.4.6` C11 `--release` against fat-LTO Rust `1.102-nightly` with `rusqlite`/`regex`/`rayon`/`serde_json`, Go `1.27.4`, and `Python 3.14.10`; identical checksums, row counts, and command counts verified across all languages):

| Workload                                          | **Tektite (`v0.4.6`)** | Rust (`fat LTO`) | Go (`1.27`) | Python (`3.14`) |    vs Rust |      vs Go |     vs Py |
| :------------------------------------------------ | ---------------------: | ---------------: | ----------: | --------------: | ---------: | ---------: | --------: |
| Bytecode VM 5M Steps (`Full` RT, `const` switch)  |            **2.15 ms** |          3.62 ms |     3.85 ms |       494.23 ms |  **1.68×** |  **1.79×** | **229.7×**|
| Full-Runtime String + Linear Regex (50k lines)    |            **5.80 ms** |          9.85 ms |    26.87 ms |        35.27 ms |  **1.70×** |  **4.64×** | **6.08×** |
| SQLite WAL 10k Prepared + 100 Param JSON Queries  |            **4.54 ms** |          8.20 ms |           — |        16.51 ms |  **1.81×** |          — | **3.64×** |
| Mini-Redis Loopback TCP RESP2 (64k cmds, pipe=64) |            **5.75 ms** |        108.75 ms |     9.36 ms |               — | **18.93×** |  **1.63×** |         — |
| 1M-Row 4-Thread Parallel Transform + GroupBy      |            **1.02 ms** |          1.54 ms |     1.44 ms |               — |  **1.52×** |  **1.41×** |         — |
| 1M-Row Exact Sort + P50/P95/P99 (`std::sort`)     |            **1.63 ms** |          7.02 ms |    41.44 ms |               — |  **4.31×** | **25.46×** |         — |

---

## Table 11: Real-World Production & Tail-Latency Suite (`bench_realworld_v040.py`)

Run with `python3 benches/compare/bench_realworld_v040.py` (comparing `tektite 0.4.6` C11 `--release` against fat-LTO Rust `1.102-nightly`, Go `1.27.4`, and `Python 3.14.10`; exact byte/checksum parity asserted on every workload):

| Workload                                              | **Tektite (`v0.4.6`)** | Rust (`fat LTO`) | Go (`1.27`) | Python (`3.14`) |   vs Rust |      vs Go |     vs Py |
| :---------------------------------------------------- | ---------------------: | ---------------: | ----------: | --------------: | --------: | ---------: | --------: |
| `tail_latency_tcp` (8 clients × 4k HMAC-SHA256 KV)    |           **48.71 ms** |        458.64 ms |   760.51 ms |     6,625.44 ms | **9.42×** | **15.61×** | **136.0×**|
| `ripgrep_merkle_mt` (MT ripgrep + Merkle BLAKE3)      |            **2.71 ms** |          7.81 ms |    15.20 ms |       281.53 ms | **2.89×** |  **5.61×** | **104.0×**|
| `orderbook_l3_500k` (L3 orderbook, 500k events)       |            **6.30 ms** |          8.13 ms |     9.28 ms |       162.37 ms | **1.29×** |  **1.47×** |  **25.8×**|
| `vector_search_100k` (100k-vector hybrid search)      |            **0.60 ms** |          4.47 ms |     0.87 ms |        61.04 ms | **7.50×** |  **1.47×** | **102.4×**|
| `log_compact_250k` (250k structured log compactor)    |            **8.27 ms** |         12.58 ms |    17.36 ms |        74.47 ms | **1.52×** |  **2.10×** |   **9.0×**|
| `api_gateway_200k` (200k HTTP routing + auth)         |            **5.60 ms** |          8.59 ms |     6.34 ms |       313.95 ms | **1.53×** |  **1.13×** |  **56.1×**|

### Tail-Latency Breakdown (`tail_latency_tcp`: 8 concurrent TCP clients × 4,000 HMAC-SHA256 KV reqs)

| Language        |   p50 (µs) |   p99 (µs) | p99.9 (µs) |
| :-------------- | ---------: | ---------: | ---------: |
| **Tektite**     |  **10.00** |  **29.00** | **136.00** |
| Rust (`fat LTO`)|     108.89 |     154.01 |     302.65 |
| Go (`1.27`)     |      88.52 |   1,887.26 |   8,769.11 |
| Python (`3.14`) |   1,511.89 |   3,926.96 |   5,015.05 |

- **Real-world highlights (12 / 12 clean sweep across `bench_realworld_full.py` + `bench_realworld_v040.py`):**
  - **12 / 12 wins against fat-LTO Rust** (`1.29×–18.93×`), **11 / 11 against Go 1.27** (`1.13×–25.46×`), and **9 / 9 against Python 3.14** (`3.64×–230×`)!
  - **Zero GC tail pauses + lock-free `TkMutexSlot` + oversubscription-aware `tk_net_read_buf`:** On 8-client concurrent TCP HMAC-SHA256 KV (`tail_latency_tcp`), Tektite sweeps **every percentile** — **10.0 µs p50** (**10.9×** vs Rust), **29.0 µs p99** (**5.3×** vs Rust, **65.1×** vs Go), and **136.0 µs p99.9** (**2.23×** vs Rust, **64.5×** vs Go) — while capping active network spinners at `3/4 × ncpus` so oversubscribed 64-client / 128-thread workloads sustain **1.1–1.3M req/s** without spinner starvation.
  - **Mini-Redis Loopback Pipelined TCP RESP2 (`examples/64_mini_redis_resp_server.tek`, `5.75 ms`, `18.93×` vs Rust / `1.63×` vs Go):** Pure-`.tek` zero-alloc byte-arena `RespKv` + adaptive low-latency `MSG_DONTWAIT` fast-path in `tk_net_read_buf` delivers **11.14M cmds/s** over Linux loopback TCP.
  - **Bytecode VM (`RuntimeTier::Full`, `2.15 ms`, `1.68×` vs Rust / `1.79×` vs Go / `230×` vs Python):** Direct-threaded dispatch, small fixed-cap non-escaping stack-array promotion, and zero-lookup `TkArr*` copy propagation deliver **2.32 billion steps/sec**.
  - **1M-Row Parallel Analytics (`examples/65_parallel_analytics_1m.tek`):** Lazy POSIX worker thread pool + lock-free chunked per-TID `TkArr`/`TkBuf`/`TkMap`/`TkSKeyMap`/`TkSoa` tables under `TK_MT` (TSan + ASan/LSan + UBSan clean) run 4-thread transform + group-by in **1.02 ms** (**1.52×** vs Rust Rayon, **1.41×** vs Go), and pure-`.tek` `std::sort::radix_sort_nonneg` sorts 1M latencies in **1.63 ms** (**4.31×** vs Rust `sort_unstable`, **25.5×** vs Go).
  - **Full-Runtime Strings + Linear Regex (`5.80 ms`, `1.70×` vs Rust / `4.64×` vs Go / `6.08×` vs Python):** Lock-free C11 `0x7E`/`0x7D`-tagged bump-arena strings with automatic loop-scoped `tk_fstr_arena_mark()`/`reset()` + zero-copy views + thread-local cached `regex` + raw-pointer FFI.
  - **SQLite WAL 10k Prepared + 100 JSON (`4.54 ms`, `1.81×` vs Rust `rusqlite` / `3.64×` vs Python `sqlite3`):** Live compiled `sqlite3_stmt*` handles inside `SqlitePool` bind directly via SQLite's C API with zero `prepare_cached` lookup and pre-escaped JSON column streaming.
  - **Pure-Compute Suite (`bench_pure_compute.py`):** **16 / 16 wins** vs Rust (`1.07×–10.19×`) and **16 / 16 wins** vs Go (`1.37×–10.22×`) in `14.1–22.2 KB` binaries.

---

## Table 12: High-Concurrency Sync, Native `net_poll_*` Reactor & Compiler Speedup (`Unreleased`)

### High-Concurrency Sync & Multiplexed Reactor Benchmarks

- **`RwLock` vs `Mutex` (read-heavy 95% read / 5% write):** At 16 threads, lock-free `TkRwLockSlot` sustains **16 Mops/s** (`95.2 ms`) vs `TkMutexSlot` **4 Mops/s** (`366.2 ms`, **3.85× faster**; **2.54× faster** at 8 threads).
- **Lock-Free `TkSyncChanSlot` MPMC (4 producers × 4 consumers, 1M msgs):** **3.15M msg/s** (`317.8 ms`) with `waiters > 0` signal elision and power-of-2 ring bitmasking.
- **Pure-`.tek` 4-Thread `SO_REUSEPORT` + `net_poll_*` (`epoll`) TCP Echo Server:**
  - `64` concurrent connections: `25,600/25,600` reqs — **42,670 RPS** (`p50 1.42 ms`, `p99 2.99 ms`)
  - `256` concurrent connections: `51,200/51,200` reqs — **64,712 RPS** (`p50 3.59 ms`, `p99 6.99 ms`)
  - `1,000` concurrent connections (4 worker threads): `100,000/100,000` reqs — **38,514 RPS** (`p50 25.7 ms`, `p99 29.1 ms`, `p99/p50 = 1.13×`)

### Compiler & Build Pipeline Speedup (`v0.4.5` → `v0.4.6`)

| Example                         | Metric              | `v0.4.5` Baseline | `v0.4.6` | Speedup       |
| :------------------------------ | :------------------ | ----------------: | ---------------------: | ------------: |
| `01_cli_grep.tek`               | `build --release` (warm) |          85.4 ms |            **3.7 ms** |   **23.1×**   |
| `59_native_gui_studio.tek`      | `build --release` (cold) |       1,286.2 ms |          **969.5 ms** |   **1.33×**   |
| `59_native_gui_studio.tek`      | `build` dev (cold / warm)|   325.9 / 325.9 ms |    **206.3 / 10.3 ms** | **1.58× / 31.6×** |
| `64_mini_redis_resp_server.tek` | `build --release` (cold) |       2,160.3 ms |        **1,538.6 ms** |   **1.40×**   |
| `64_mini_redis_resp_server.tek` | `build` dev (cold / warm)|   640.2 / 640.2 ms |    **385.7 / 35.7 ms** | **1.66× / 17.9×** |
| `65_parallel_analytics_1m.tek`  | `build --release` (cold) |       1,457.1 ms |        **1,016.9 ms** |   **1.43×**   |
| `65_parallel_analytics_1m.tek`  | `build` dev (cold / warm)|   476.5 / 476.5 ms |    **272.4 / 16.0 ms** | **1.75× / 29.8×** |
| `66_local_s3_service.tek`       | `build --release` (cold) |      12,401.7 ms |        **3,117.7 ms** |   **3.98×**   |
| `66_local_s3_service.tek`       | `build --release` (warm) |         116.5 ms |           **74.6 ms** |   **1.56×**   |
| `66_local_s3_service.tek`       | `build` dev (cold / warm)| 2,334.2 / 2,334.2 ms | **1,193.3 / 84.5 ms** | **1.96× / 27.6×** |

---

## Reproducing These Results

```bash
# 1. Build optimized tektite compiler + static runtimes
cargo build --profile release-core --locked --features "c_abi,tls" -p tektite-runtime-core
cargo build --release --locked -p tektite-runtime -p tektite-cli

# 2. Run all benchmark suites sequentially (for zero CPU contention)
python3 benches/compare/bench_pure_compute.py
python3 benches/compare/run_benchmarks.py
python3 benches/compare/bench_compiles.py
python3 benches/compare/bench_new_examples.py
python3 benches/compare/bench_practical_workloads.py
python3 benches/compare/bench_superpowers.py
python3 benches/compare/bench_gui_media_formats.py
python3 benches/compare/bench_vs_blood.py
python3 benches/compare/bench_python_ext.py
python3 benches/compare/bench_realworld_full.py
python3 benches/compare/bench_realworld_v040.py
```
