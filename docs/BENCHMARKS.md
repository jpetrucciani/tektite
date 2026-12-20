# Tektite Performance Benchmarks (`v0.1.0`)

> **Measured:** 2026-12-19 on **AMD Ryzen Threadripper 9960X** (24 cores / 48 logical threads, Linux `x86_64`, `glibc 2.44`).
>
> **Toolchain Versions:**
>
> - **Tektite:** `tektite 0.1.0` (`cargo build --release --locked`, fat LTO, single codegen unit)
> - **Rust:** `rustc 1.102.0-nightly (995a63205 2026-12-14)` (`--release` / `-O` / `-O3`)
> - **Go:** `go 1.27.4 linux/amd64`
> - **Python:** `Python 3.14.10`, `Polars 1.42.1`, `NumPy 2.5.4`
> - **Model Checker:** `everystate 0.4.12`
>
> **Methodology:** Every benchmark asserts identical output/row counts/exit codes across all languages and reports median end-to-end wall-clock latency or steady-state throughput from fresh runs of the scripts under [`benches/compare/`](../benches/compare/).

---

## Executive Highlights

| Category           | Workload                                         |         Tektite (`v0.1.0`) | Rust (`-O` / `--release`) | Go (`1.27`) |      Python (`3.14`) | Tektite Advantage                                       |
| :----------------- | :----------------------------------------------- | -------------------------: | ------------------------: | ----------: | -------------------: | :------------------------------------------------------ |
| **Vector Search**  | Hybrid 50k × 128d (20q, `tag='code'`) — Exact    |                **6.11 ms** |                  13.86 ms |           — |   36.26 ms _(NumPy)_ | **2.27×** vs Rust, **5.93×** vs NumPy                   |
| **Vector Search**  | Hybrid 50k × 128d (20q, `tag='code'`) — IVF-Flat |                **0.72 ms** |                  13.86 ms |           — |   36.26 ms _(NumPy)_ | **19.3×** vs Rust, **50.4×** vs NumPy                   |
| **Plan 9 / Unix**  | Parallel SIMD Pipeline (1M lines / 52.8 MB)      | **11.46 ms** _(4.35 GB/s)_ |                         — |           — |            237.82 ms | **20.8×** vs Python                                     |
| **Data / ETL**     | Messy CSV → ZSTD Parquet (500k rows)             |               **40.81 ms** |                  87.08 ms |           — | 189.83 ms _(Polars)_ | **2.13×** vs Rust, **4.65×** vs Polars                  |
| **Data / Parquet** | Parquet Filter & Rewrite (500k rows)             |               **41.32 ms** |                  81.91 ms |           — | 175.60 ms _(Polars)_ | **1.98×** vs Rust, **4.25×** vs Polars                  |
| **Wire Protocol**  | SBE Wire Decode (2M binary frames)               |     **3.73 ms** _(536M/s)_ |                   9.77 ms |    25.40 ms |            261.96 ms | **2.62×** vs Rust, **6.81×** vs Go, **70.2×** vs Python |
| **Text / Search**  | Parallel Grep (16 MB corpus)                     |                **2.81 ms** |                   9.73 ms |     8.12 ms |             34.23 ms | **2.89×** vs Go, **3.46×** vs Rust, **12.2×** vs Python |
| **Security**       | Multi-Rule Secret Scanner (32 MB, 5 rules)       |               **10.90 ms** |                  30.15 ms |    17.77 ms |            135.54 ms | **1.63×** vs Go, **2.77×** vs Rust, **12.4×** vs Python |
| **Crypto / I/O**   | Parallel BLAKE3 Dedup (64 MB)                    |               **13.02 ms** |                  33.56 ms |    15.98 ms |            120.06 ms | **1.23×** vs Go, **2.58×** vs Rust, **9.22×** vs Python |
| **Storage**        | Framed WAL KV Store (50k ops)                    |               **13.89 ms** |                  15.33 ms |    18.00 ms |            152.05 ms | **1.10×** vs Rust, **1.30×** vs Go, **11.0×** vs Python |
| **Networking**     | Concurrent Reverse Proxy (16 clients)            |            **4,693 req/s** |               4,494 req/s | 4,301 req/s |                    — | **1.04×** vs Rust, **1.09×** vs Go                      |
| **Developer DX**   | Incremental Type/Effect Check                    |                **1.35 ms** |                  42.54 ms |           — |                    — | **31.5×** faster than `cargo check`                     |
| **Footprint**      | Minimal Standalone Native ELF Binary             |                **15.5 KB** |                4,407.1 KB |  1,995.6 KB |                    — | **128.7×** smaller than Go, **284×** smaller than Rust  |

---

## Table 1: Core Systems, Data & Network Suite (`run_benchmarks.py`)

Run with `python3 benches/compare/run_benchmarks.py`.

### Batch, Storage, Wire & Text Workloads (median wall-clock ms, lower is better)

|  #  | Workload                          | Verified Output  |  **Tektite** | Rust (`--release`) | Go (`1.27`) | Python (`3.14` / Polars) | Speedup vs Fastest Competitor           |
| :-: | :-------------------------------- | :--------------- | -----------: | -----------------: | ----------: | -----------------------: | :-------------------------------------- |
|  1  | Parquet Filter & Edit (500k rows) | 416,666 rows     | **41.32 ms** |           81.91 ms |           — |                175.60 ms | **1.98×** vs Rust / **4.25×** vs Polars |
|  2  | Parallel Grep (16 MB corpus)      | 16 matched files |  **2.81 ms** |            9.73 ms |     8.12 ms |                 34.23 ms | **2.89×** vs Go / **3.46×** vs Rust     |
|  4  | SBE Wire Decode (2M frames)       | 536.2 M frames/s |  **3.73 ms** |            9.77 ms |    25.40 ms |                261.96 ms | **2.62×** vs Rust / **6.81×** vs Go     |
|  5  | JSONL `.zst` Log ETL (200k lines) | 150,000 matched  | **17.98 ms** |           25.00 ms |           — |                173.88 ms | **1.39×** vs Rust / **9.67×** vs Polars |
|  7  | SQLite + Parquet Join (500k rows) | 4 sectors        | **20.42 ms** |           24.28 ms |           — |                175.99 ms | **1.19×** vs Rust / **8.62×** vs Polars |

### Network Services & Concurrency (higher req/s and lower p50 are better)

|  #  | Workload                                   | Endpoint / Metric         |               **Tektite** |            Rust (`--release`) |              Go (`1.27`) |
| :-: | :----------------------------------------- | :------------------------ | ------------------------: | ----------------------------: | -----------------------: |
|  3  | HTTP + SQLite WAL Server                   | `GET /healthz`            |             6,006.1 req/s |             **6,425.3 req/s** | 4,173.6 req/s _(in-mem)_ |
|  3  | HTTP + SQLite WAL Server                   | `POST /items` (WAL write) |         **4,545.2 req/s** |                 4,300.0 req/s | 3,987.6 req/s _(in-mem)_ |
|  3  | HTTP + SQLite WAL Server                   | `GET /stats` + `/readyz`  |         **5,725.1 req/s** |                 5,242.1 req/s | 4,197.3 req/s _(in-mem)_ |
|  6  | Concurrent Reverse Proxy (16c, 2,400 reqs) | Throughput                |         **4,693.1 req/s** |                 4,494.4 req/s |            4,300.8 req/s |
|  6  | Concurrent Reverse Proxy (16c, 2,400 reqs) | Latency p50 / p95 / p99   | **2.79** / 6.91 / 9.48 ms | 2.97 / **6.81** / **9.28 ms** |   2.97 / 8.14 / 11.51 ms |

### Developer DX, Startup & Binary Size (#8)

| Metric                                                    | **Tektite** |                       Rust |                    Go |   Python |
| :-------------------------------------------------------- | ----------: | -------------------------: | --------------------: | -------: |
| Warm single-file script (`#!/usr/bin/env -S tektite run`) | **1.60 ms** |                          — | 39.69 ms _(`go run`)_ | 10.39 ms |
| Native AOT process startup (empty `main`)                 | **0.46 ms** |                          — |               1.33 ms |        — |
| Incremental check latency                                 | **1.35 ms** | 42.54 ms _(`cargo check`)_ |                     — |        — |
| Minimal standalone native ELF binary                      | **15.5 KB** |  4,407.1 KB _(`rustc -O`)_ |            1,995.6 KB |        — |

---

## Table 2: Zero-Runtime Native Compute & Wire Examples (`bench_new_examples.py`)

Run with `python3 benches/compare/bench_new_examples.py`. Every workload compiles to a **15.5 KB** zero-runtime standalone ELF executable and asserts identical exit codes across all four languages.

| Example                        | Exit Code | **Tektite AOT** | Rust (`rustc -O`) | Go (`1.27`) | Python (`3.14`) | Compile (`tek` / `rustc` / `go`) | Binary (`tek` / `go` / `rust`) |
| :----------------------------- | :-------: | --------------: | ----------------: | ----------: | --------------: | :------------------------------- | :----------------------------- |
| `13_proto_order_router.tek`    |   `103`   |     **3.17 ms** |           3.50 ms |     3.81 ms |       221.86 ms | **62.0** / 64.3 / 98.4 ms        | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `14_flatbuf_tick_engine.tek`   |   `94`    |     **6.13 ms** |           6.33 ms |     7.72 ms |       355.23 ms | **57.5** / 67.3 / 95.0 ms        | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `15_network_packet_parser.tek` |    `8`    |     **2.19 ms** |           2.51 ms |     3.87 ms |       255.69 ms | **56.7** / 61.2 / 95.4 ms        | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `16_dst_consensus_sim.tek`     |   `10`    |     **1.61 ms** |           1.99 ms |     2.77 ms |       107.08 ms | **65.9** / 68.5 / 99.4 ms        | **15.5 KB** / 2.0 MB / 4.4 MB  |
| `17_mvs_matrix_ops.tek`        |   `107`   |     **4.68 ms** |           5.01 ms |     6.47 ms |       153.47 ms | **58.9** / 66.7 / 110.8 ms       | **15.5 KB** / 2.0 MB / 4.4 MB  |

Tektite wins **5 / 5** on runtime latency, **5 / 5** on release compile speed, and produces **128×–284× smaller** native binaries.

---

## Table 3: Practical Production Workloads (`bench_practical_workloads.py`)

Run with `python3 benches/compare/bench_practical_workloads.py`.

|  #  | Workload                                   | Verified Output    |         **Tektite AOT** | Rust (`--release`) |         Go (`1.27`) | Python (`3.14` / Polars) | Speedup vs Fastest Competitor           |
| :-: | :----------------------------------------- | :----------------- | ----------------------: | -----------------: | ------------------: | -----------------------: | :-------------------------------------- |
| 18  | Messy CSV → ZSTD Parquet (500k rows)       | 437,855 valid rows |            **40.81 ms** |           87.08 ms |                   — |                189.83 ms | **2.13×** vs Rust / **4.65×** vs Polars |
| 19  | Parallel BLAKE3 Dedup Hasher (64 MB)       | 16 duplicates      |            **13.02 ms** |           33.56 ms | 15.98 ms _(sha256)_ |    120.06 ms _(blake2b)_ | **1.23×** vs Go / **2.58×** vs Rust     |
| 20  | Multi-Rule Secret Scanner (32 MB, 5 rules) | 464 findings       |            **10.90 ms** |           30.15 ms |            17.77 ms |                135.54 ms | **1.63×** vs Go / **2.77×** vs Rust     |
| 21  | Framed WAL KV Store (50k ops)              | 22,500 live keys   |            **13.89 ms** |           15.33 ms |            18.00 ms |                152.05 ms | **1.10×** vs Rust / **1.30×** vs Go     |
| 22  | DNS + MQTT Wire Decode (5M frames)         | exit `219`         | **1.11 ms** _(15.6 KB)_ |            4.59 ms |             3.63 ms |                382.71 ms | **3.27×** vs Go / **4.13×** vs Rust     |

---

## Table 4: Superpowers — SIMD Vector Search, Plan 9 Pipelines, DST, WASM & Pure `.tek` Apps (`bench_superpowers.py`)

Run with `python3 benches/compare/bench_superpowers.py`.

### Hybrid SIMD Vector Search (50,000 × 128-dim `f32`, top-10, 20 queries, `tag='code'`, verified `top1 = 999999`)

| Engine                                                                  | Total (20 queries) | Per-Query Latency | Speedup vs Rust `-O3` | Speedup vs NumPy |
| :---------------------------------------------------------------------- | -----------------: | ----------------: | --------------------: | ---------------: |
| **Tektite IVF-Flat** (`64` lists, `nprobe=8`, dictionary-interned tags) |        **0.72 ms** |    **0.036 ms/q** |             **19.3×** |        **50.4×** |
| **Tektite Exact** (16-wide packed SIMD + bounded `TopK`)                |        **6.11 ms** |    **0.306 ms/q** |             **2.27×** |        **5.93×** |
| Rust idiomatic (`rustc -O3`)                                            |           13.86 ms |        0.693 ms/q |                 1.00× |            2.62× |
| Python (`NumPy 2.5.4`)                                                  |           36.26 ms |        1.813 ms/q |                 0.38× |            1.00× |

### Plan 9 / Unix Parallel SIMD Pipeline (1M lines / 52.8 MB, multi-literal grep + BLAKE3)

| Engine                             |  Median Time |    Throughput | Verified Matches |   Speedup |
| :--------------------------------- | -----------: | ------------: | ---------------: | --------: |
| **Tektite `UnixPipeline` (AOT)**   | **11.46 ms** | **4.35 GB/s** |          120,000 | **20.8×** |
| Python (`bytes.split` + `blake2b`) |    237.82 ms |     0.21 GB/s |          120,000 |      1.0× |

### Compiler, Simulation, Verification & Pure `.tek` AOT Highlights

| Capability                                                        | Measured Result                                | Notes                                                                                 |
| :---------------------------------------------------------------- | :--------------------------------------------- | :------------------------------------------------------------------------------------ |
| Pure `.tek` SQLite + 9P2000 App (`30_pure_tek_sqlite_9p_app.tek`) | **256.2 ms** build · **0.74 ms** exec (`rc=5`) | Standalone AOT ELF linking `libtektite_runtime.a`, zero C/Rust glue                   |
| Pure `.tek` Direct Stdlib App (`26_direct_stdlib_native.tek`)     | **252.1 ms** build · **1.28 ms** exec (`rc=5`) | Direct native MIR lowering (`Vec`, `Map`, `Str`, `Fs`, `SQLite`, `NS`)                |
| `wasm32-wasip2` Binary Emitter (`27_grpc_vec_cluster_verify.tek`) | **1.76 ms** emit · **479 bytes** `.wasm`       | Direct native binary WebAssembly encoder (`--target wasm32-wasip2`, post-MIR SSA/DCE) |
| Multi-Node Cluster DST (`tektite sim`)                            | **5.87 ms** (~852k steps/sec)                  | 5 nodes, 5,000 steps, 20,000 packets, 4,370 commits, `linearizable=true`              |
| Built-in Formal Verification (`tektite verify`)                   | **1.57 ms**                                    | TLA+ export + exhaustive BFS (`4` states, `3` invariants, `verified=true`)            |

---

## Table 5: Compile Latency & Binary Size Across Examples (`bench_compiles.py`)

Run with `python3 benches/compare/bench_compiles.py`. Tektite's BLAKE3 content-addressed checking stays **1.2–2.4 ms** across the 29 core single-file examples (`01`–`30`, and **2.9–4.2 ms** even on 700–1,625-line apps like `42`–`45`), and release AOT builds stay under **470 ms** even when statically linking the full Arrow/Parquet/SQLite/Crypto/9P2000 runtime.

### Tektite vs Rust (`cargo`) vs Go (`go build`) on Matched Workloads

| Workload              | **Tektite Check (Warm)** | Rust `cargo check` (Incr) | **Tektite Release Build** |       Go Build (Cold / Warm) | Rust `cargo build --release` (Incr) |
| :-------------------- | -----------------------: | ------------------------: | ------------------------: | ---------------------------: | ----------------------------------: |
| Parallel Grep         |              **1.45 ms** |                  76.05 ms |   **73.4 ms** _(17.0 KB)_ | 2,147.6 / 40.3 ms _(2.6 MB)_ |               2,686.6 ms _(555 KB)_ |
| SBE Wire Decode       |              **1.39 ms** |                  65.50 ms |  **110.4 ms** _(20.6 KB)_ | 2,049.4 / 40.7 ms _(2.5 MB)_ |               2,219.2 ms _(524 KB)_ |
| Minimal Startup       |              **1.65 ms** |                         — |   **51.0 ms** _(15.5 KB)_ | 1,874.0 / 37.1 ms _(2.0 MB)_ |      67.3 ms _(`rustc -O`, 4.4 MB)_ |
| SQLite Webserver      |              **1.17 ms** |                  80.19 ms |              **454.0 ms** | 4,129.7 / 69.5 ms _(9.7 MB)_ |               3,155.0 ms _(2.7 MB)_ |
| Reverse Proxy         |              **1.32 ms** |                  75.60 ms |              **429.4 ms** | 3,955.3 / 59.4 ms _(9.3 MB)_ |               2,184.3 ms _(432 KB)_ |
| Parquet Edit          |              **1.42 ms** |                  75.44 ms |              **418.9 ms** |                            — |              34,643.6 ms _(9.6 MB)_ |
| JSONL `.zst` Log ETL  |              **1.32 ms** |                  78.20 ms |              **435.9 ms** |                            — |              26,318.7 ms _(8.0 MB)_ |
| SQLite + Parquet Join |              **1.77 ms** |                  76.63 ms |              **429.7 ms** |                            — |             34,830.8 ms _(11.6 MB)_ |

> **Incremental `check` speedup:** **36×–68× faster** than `cargo check`.  
> **Release build speedup on data workloads:** **60×–82× faster** than `cargo build --release` (419–436 ms vs 26–35 seconds).

### Summary Across Core `.tek` Examples (`01`–`30`)

| Tier                                                               | Example Count | `check` (Cold) | `check` (Warm CAS) | `build --release` |      Artifact Size |
| :----------------------------------------------------------------- | :-----------: | -------------: | -----------------: | ----------------: | -----------------: |
| Zero-runtime pure compute / wire ELF                               |       9       | 1.88 – 3.43 ms |     1.39 – 2.40 ms |   48.4 – 110.4 ms | **15.5 – 20.6 KB** |
| Library / static archive (`.a`)                                    |       2       | 1.49 – 2.08 ms |     1.28 – 1.33 ms |      8.2 – 8.5 ms |   **0.9 – 1.0 KB** |
| Pure `.tek` direct-runtime ELF (`26`, `30`)                        |       2       | 2.45 – 2.70 ms |     1.61 – 1.65 ms |  275.2 – 275.5 ms |   **8.7 – 9.0 MB** |
| Full batteries-included runtime ELF (Parquet/Arrow/SQLite/HTTP/9P) |      16       | 1.34 – 3.38 ms |     1.17 – 1.96 ms |  418.9 – 468.9 ms |        **27.0 MB** |

---

## Table 6: Pure-Compute & Zero-Runtime Systems Sweep (`bench_pure_compute.py`)

Run with `python3 benches/compare/bench_pure_compute.py`. Head-to-head median wall-clock latency across 16 standalone native workloads (`tektite build --release` vs `rustc -O` vs `go build`), asserting identical output on every benchmark:

| Workload                             | **Tektite (`v0.1.0`)** | Rust (`rustc -O`) | Go (`1.27`) |   vs Rust |      vs Go | Tek Binary |
| :----------------------------------- | ---------------------: | ----------------: | ----------: | --------: | ---------: | ---------: |
| Startup (hello world)                |            **0.52 ms** |           0.60 ms |     1.35 ms | **1.16×** |  **2.62×** |    15.6 KB |
| DNS+MQTT Wire (5M pkts)              |            **1.33 ms** |           4.38 ms |     4.06 ms | **3.29×** |  **3.05×** |    15.6 KB |
| SROA struct+enum (2M)                |            **2.14 ms** |           2.39 ms |     4.77 ms | **1.12×** |  **2.23×** |    15.6 KB |
| BitStruct+Slice (20M)                |            **1.43 ms** |           7.08 ms |    28.43 ms | **4.93×** | **19.82×** |    16.9 KB |
| Scoped Str f-str (200K)              |            **3.27 ms** |           6.80 ms |     9.97 ms | **2.08×** |  **3.05×** |    16.2 KB |
| Vec(2M)+Map(200K+1M)                 |           **14.50 ms** |          19.02 ms |    41.65 ms | **1.31×** |  **2.87×** |    21.4 KB |
| ByteBuf CRC32 (16MB)                 |           **27.09 ms** |          29.98 ms |    37.00 ms | **1.11×** |  **1.37×** |    17.0 KB |
| Recursive fib(38)                    |           **24.21 ms** |          64.09 ms |   111.62 ms | **2.65×** |  **4.61×** |    15.6 KB |
| Prime Sieve (2M)                     |            **2.45 ms** |           2.83 ms |     3.85 ms | **1.16×** |  **1.57×** |    20.9 KB |
| Vec\<Pt\> SoA (2M)                   |            **5.10 ms** |           9.44 ms |    13.82 ms | **1.85×** |  **2.71×** |    16.8 KB |
| Vec+Map `with_capacity`              |            **8.17 ms** |          21.11 ms |    28.13 ms | **2.58×** |  **3.44×** |    21.3 KB |
| Fast CRC32 (16MB, `PCLMULQDQ`)       |            **3.28 ms** |          29.61 ms |    12.15 ms | **9.03×** |  **3.70×** |    21.1 KB |
| `StrView` parse (1M)                 |            **7.11 ms** |           8.70 ms |    11.57 ms | **1.22×** |  **1.63×** |    25.2 KB |
| `Buf.count_byte` (64MB, `AVX-512BW`) |            **9.75 ms** |          28.17 ms |    36.58 ms | **2.89×** |  **3.75×** |    20.9 KB |
| `Buf.find_sub` (64MB, `AVX-512BW`)   |            **8.32 ms** |          24.89 ms |    20.70 ms | **2.99×** |  **2.49×** |    21.4 KB |
| JSON delim scan (64MB, `AVX-512BW`)  |            **8.59 ms** |          37.62 ms |    33.99 ms | **4.38×** |  **3.95×** |    21.0 KB |

Tektite wins **16 / 16** against both `rustc -O` and `go 1.27` with **15.6–25.2 KB** standalone zero-runtime binaries (vs **4.4 MB** Rust and **2.3 MB** Go).

---

## Reproducing These Results

```bash
# 1. Build optimized tektite compiler + static runtime
cargo build --release --locked -p tektite-runtime -p tektite-cli

# 2. Run all six benchmark suites sequentially (for zero CPU contention)
python3 benches/compare/bench_pure_compute.py
python3 benches/compare/run_benchmarks.py
python3 benches/compare/bench_compiles.py
python3 benches/compare/bench_new_examples.py
python3 benches/compare/bench_practical_workloads.py
python3 benches/compare/bench_superpowers.py
```
