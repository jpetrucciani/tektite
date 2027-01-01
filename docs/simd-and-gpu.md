# SIMD & GPU Compute (`std::simd` & `std::gpu`)

Tektite v0.5.0 includes two complementary, zero-dependency data-parallel compute modules:

- **`std::simd`** — Zero-header portable CPU SIMD kernels compiled directly to **AVX-512**, **AVX2**, **SSE2**, **Apple Silicon NEON**, and **WASM SIMD128 (`-msimd128`)** in C11 `--release` and `--target=wasm32-c11`, with **zero-IFUNC runtime CPUID + XGETBV AVX-512/AVX2+FMA dispatch** automatically enabled in portable `--static` binaries and full Cranelift JIT parity. Zero runtime overhead (~47 KB standalone binaries).
- **`std::gpu`** — Backend-agnostic GPU compute adapter with **zero Cargo crate dependencies**:
  - **Native Vulkan 1.1+:** Dynamically loads `libvulkan.so.1` / `libvulkan.1.dylib` / `libMoltenVK.dylib` via `dlopen` at runtime (including automatic NixOS `/nix/store/*vulkan-loader*` discovery) and compiles built-in kernels + custom **WGSL `@compute` shaders** straight to **SPIR-V 1.3** in pure Rust.
  - **Headless / CPU-Only Servers:** Transparently executes the exact same API across all CPU cores via **Rayon + SIMD** (`cpu_simd`) when no hardware GPU is attached (override via `TEKTITE_GPU_BACKEND=vulkan|cpu`).
  - **Browser WASM:** Built-in **WASM SIMD128 (`wasm-simd128`) linear-memory compute engine** inside `--target=wasm32-c11` (executing `matmul_f32`, `gemm_{f32,f64}`, `dot_batch_f32`, `axpy_f32`, `elementwise_f32`, `ewise_f64`, `reduce_f64`, `fft_f64`, and `radix_sort_u64` directly in V8/Browser WASM), plus `window.TektiteGPU` in `boot.js` for WebGPU WGSL shaders.

---

## Choosing Between `std::simd` and `std::gpu`

| Workload | Recommended Module | Why |
|---|---|---|
| Byte scanning, CSV/TSV splitting, UTF-8/ASCII validation, WebSocket XOR masking, HTTP case-folding | **`std::simd`** | Zero launch latency (nanoseconds–microseconds), saturates L1/L2/RAM bandwidth (`48–154 GB/s`) |
| Numeric arrays `< 64K` elements, per-request math, small/medium matrices | **`std::simd`** | No device transfer or thread-pool wake overhead |
| Large dense GEMM (`>= 256×256`), batch vector similarity search (`dot_batch`), ML/RAG scoring | **`std::gpu`** | Scales across all CPU cores today and 20×–500× on discrete Vulkan/Metal/WebGPU hardware |
| FFT, large `u64` radix sorts (`groupby` / `merge_asof` / orderbooks), custom Monte Carlo / quant parameter sweeps | **`std::gpu`** | Keeps buffers resident in VRAM across chained ops; custom WGSL loops/branches run natively as SPIR-V 1.3 |

---

## 1. Portable CPU SIMD (`std::simd`)

```tek
import std::simd

fn main() -> i64 {
    // Bulk ASCII case-folding, UTF-8 validation, and SIMD memchr_all delimiter indexing
    let buf = buf_new(1024)
    let _ = buf_push_str(buf, "Alice,42.5\nBob,99.1\nCharlie,18.75\n")
    let n = buf_len(buf)

    let ok_utf8 = simd::is_utf8(buf, 0, n)       // 1 (SIMD ASCII fast-path + RFC 3629)
    let _ = simd::buf_lower(buf, 0, n)           // in-place AVX-512/AVX2/NEON/WASM128

    let nl_offsets = arr_new(64)
    let n_lines = simd::find_all_byte(nl_offsets, buf, 0, n, 10) // finds all '\n' in 1 pass

    // Bulk f64 vector math & BLAS DGEMM
    let x = arr_new(1024)
    let y = arr_new(1024)
    let mask = buf_new(1024)
    var i = 0
    while i < 1024 {
        let _ = arr_push(x, f64_to_bits(f64(i) * 0.25))
        let _ = arr_push(y, f64_to_bits(1.0))
        i = i + 1
    }
    let _ = simd::axpy_f64(y, 0, 2.5, x, 0, 1024)                // y[i] += 2.5 * x[i]
    let total = simd::sum_f64(y, 0, 1024)
    let hits = simd::filter_mask_f64(mask, y, 0, 1024, simd::CMP_GT, 100.0)
    let _ = stdout_write(f"utf8={ok_utf8} lines={n_lines} sum={total:.2f} gt100={hits}\n")
    return 0
}
```

### `std::simd` API Reference

#### Byte Buffer Kernels (`ByteBuf`)
- `simd::buf_lower(buf, off, len) -> i64` — In-place ASCII `A..Z` → `a..z` (returns bytes transformed).
- `simd::buf_upper(buf, off, len) -> i64` — In-place ASCII `a..z` → `A..Z`.
- `simd::buf_xor(buf, off, len, mask_u32) -> i64` — In-place 4-byte repeating XOR mask (RFC 6455 WebSocket masking / stream XOR).
- `simd::is_ascii(buf, off, len) -> i64` — Returns `1` if every byte is 7-bit ASCII, else `0`.
- `simd::is_utf8(buf, off, len) -> i64` — RFC 3629 UTF-8 validator with 64-byte SIMD ASCII skip.
- `simd::find_all_byte(out_arr, buf, off, len, needle) -> i64` — Clears `out_arr` and writes every byte offset equal to `needle` using SIMD bitmasks (`__builtin_ctz`); returns match count.

#### Numeric Array Kernels (`IntArr` storing `i64` or IEEE-754 `f64_to_bits`)
- `simd::sum_i64(arr, off, len) -> i64`, `simd::min_i64(arr, off, len) -> i64`, `simd::max_i64(arr, off, len) -> i64`
- `simd::sum_f64(arr, off, len) -> f64`, `simd::min_f64(arr, off, len) -> f64`, `simd::max_f64(arr, off, len) -> f64`, `simd::dot_f64(a, aoff, b, boff, len) -> f64`
- `simd::add_f64`, `simd::sub_f64`, `simd::mul_f64`, `simd::div_f64` — `(dst, doff, a, aoff, b, boff, len) -> i64`
- `simd::fma_f64(dst, doff, a, aoff, b, boff, c, coff, len) -> i64` — `dst[i] = a[i] * b[i] + c[i]`
- `simd::axpy_f64(y, yoff, alpha, x, xoff, len) -> i64` — `y[i] += alpha * x[i]`
- `simd::scale_f64(dst, doff, a, aoff, s, len) -> i64`, `simd::add_scalar_f64(dst, doff, a, aoff, s, len) -> i64`
- `simd::unary_f64(dst, doff, a, aoff, len, op) -> i64` — `UNARY_SQRT (0)`, `UNARY_ABS (1)`, `UNARY_EXP (2)`, `UNARY_LOG (3)`, `UNARY_SIN (4)`, `UNARY_COS (5)`, `UNARY_NEG (6)`
- `simd::filter_mask_f64(mask_buf, arr, off, len, cmp_op, thresh) -> i64` — Writes `0`/`1` bytes into `mask_buf` for `CMP_EQ (0)`..`CMP_GE (5)`; returns match count.
- `simd::matmul_f64(c, a, b, m, k, n) -> i64` — Cache-blocked `C = A * B`.
- `simd::gemm_f64(c, a, b, m, k, n, alpha, beta) -> i64` — Cache-blocked BLAS DGEMM `C = alpha * A * B + beta * C`.
- `simd::sort_f64(arr, off, len, asc) -> i64` — In-place O(N) IEEE-754 order-preserving 8-pass LSD radix sort (`asc != 0` ascending, `asc == 0` descending).
- `simd::argsort_f64(out_idx, arr, off, len, asc) -> i64` — O(N) IEEE-754 radix argsort writing sorted `0..n-1` indices into `out_idx`.
- `simd::take_f64(dst, src, idx_arr, len) -> i64` — Unrolled vectorized gather `dst[i] = src[idx_arr[i]]` (for DataFrame masks / `iloc`).
- `simd::cmp_f64(dst, a, b, len, cmp_op) -> i64` & `simd::cmp_scalar_f64(dst, a, scalar, len, cmp_op) -> i64` — Elementwise/scalar comparisons writing `1.0`/`0.0` `f64` bits into `dst` and returning match count.

---

## 2. Generic GPU Compute Adapter (`std::gpu`)

`std::gpu` keeps buffers resident on the compute device (`GpuBuf`) so multi-step numerical, ML, columnar, and parameter-sweep pipelines run without host/device copies between steps.

```tek
import std::gpu

fn main() -> i64 {
    let dev = gpu::init()
    let _ = stdout_write(f"backend={gpu::backend_name(dev)} device={gpu::device_name(dev)}\n")

    // Custom WGSL @compute shader with loops, branches, and uniform parameters:
    // compiles directly to SPIR-V 1.3 on Vulkan or runs parallel on Rayon CPU SIMD!
    let wgsl = """
@group(0) @binding(0) var<storage, read_write> out: array<f32>;
@group(0) @binding(1) var<storage, read> prices: array<f32>;
@group(0) @binding(2) var<storage, read> thresh: array<f32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let idx = gid.x;
    let n_ticks = u[0];
    let n_cfg = u[1];
    let step = u[2];
    if (idx >= n_cfg) { return; }
    var equity = 1.0;
    let th = thresh[idx];
    for (var t = 0; t < n_ticks; t = t + 1) {
        if (prices[t] > th) {
            equity = equity + step;
        } else {
            equity = equity - step * 0.5;
        }
    }
    out[idx] = max(equity, 0.0);
}
"""
    let kern = gpu::kernel_wgsl(dev, wgsl, "main")
    // Bind up to 8 storage buffers + 128-byte uniform buffer and launch a 3D grid:
    // gpu::dispatch(dev, kern, bindings_arr, uniform_buf, gx, gy, gz)
    let _ = gpu::free_kernel(kern)
    let _ = gpu::free_device(dev)
    return 0
}
```

### `std::gpu` API Reference

#### Device Lifecycle & Buffer Residency
- `gpu::available() -> i64`, `gpu::init() -> dev`, `gpu::sync(dev) -> i64`, `gpu::free_device(dev) -> i64`
- `gpu::device_name(dev) -> Str`, `gpu::backend_name(dev) -> Str` (`"vulkan"` or `"cpu_simd"`), `gpu::is_hardware(dev) -> i64`
- `gpu::alloc(dev, byte_len) -> gbuf`, `gpu::free_buf(gbuf) -> i64`
- `gpu::upload_arr_f32(dev, arr, off, len) -> gbuf`, `gpu::download_arr_f32(dev, gbuf, dst_arr, off, len) -> i64`
- `gpu::upload_arr_f64(dev, arr, off, len) -> gbuf`, `gpu::download_arr_f64(dev, gbuf, dst_arr, off, len) -> i64` — Zero-copy direct `IntArr <-> GpuBuf` `f64` transfer (single `memcpy`, zero `ByteBuf` loop).
- `gpu::upload_arr_u64(dev, arr, off, len) -> gbuf`, `gpu::download_arr_u64(dev, gbuf, dst_arr, off, len) -> i64` — Zero-copy direct `IntArr <-> GpuBuf` `u64`/`i64` transfer.
- `gpu::upload_buf(dev, buf, off, len) -> gbuf`, `gpu::download_buf(dev, gbuf, dst_buf) -> i64`
- `gpu::upload_into(dev, gbuf, host_buf, host_off, nbytes) -> i64` — Zero-realloc in-place upload.
- `gpu::download_into(dev, host_buf, host_off, gbuf, nbytes) -> i64` — Zero-realloc in-place download.

#### Built-In High-Throughput Kernels
- **Linear Algebra & Vector Search:**
  - `gpu::matmul_f32(dev, c, a, b, m, k, n) -> i64`
  - `gpu::gemm_f32(dev, c, a, b, m, n, k, alpha, beta) -> i64`
  - `gpu::gemm_f64(dev, c, a, b, m, n, k, alpha, beta) -> i64`
  - `gpu::dot_batch_f32(dev, out, queries, db, n_q, n_v, dim) -> i64`
  - `gpu::axpy_f32(dev, y, alpha, x, n) -> i64`
- **Elementwise & Reductions:**
  - `gpu::elementwise_f32(dev, out, a, b, op, n) -> i64` (`0=add, 1=sub, 2=mul, 3=relu, 4=fma, 5=div, 6=exp, 7=log, 8=sin, 9=cos, 10=sqrt`)
  - `gpu::ewise_f64(dev, out, a, b, n, op) -> i64` (`EWISE_ADD (0)` .. `EWISE_FMA (10)`)
  - `gpu::reduce_sum_f32(dev, gbuf, n) -> f64`
  - `gpu::reduce_f64(dev, a, b, n, op) -> f64` (`REDUCE_SUM (0)`, `REDUCE_MIN (1)`, `REDUCE_MAX (2)`, `REDUCE_DOT (3)`)
- **Signal Processing & Columnar Sorting:**
  - `gpu::fft_f64(dev, out, in_buf, n, inverse) -> i64` — Parallel Cooley-Tukey radix-2 FFT / IFFT on `n` interleaved `(re, im)` `f64` complex pairs.
  - `gpu::radix_sort_u64(dev, keys, vals, n) -> i64` — 8-pass LSD radix sort on `u64` keys with optional co-sorted payload buffer (`vals > 0`).

#### Custom WGSL Compute Shaders
- `gpu::kernel_wgsl(dev, wgsl_src, entry) -> kernel`
- `gpu::dispatch3(dev, kernel, b0, b1, b2, n_elems) -> i64` — Shorthand 1D dispatch with automatic `gid.x < n_elems` guard.
- `gpu::dispatch(dev, kernel, bindings_arr, uniform_buf, gx, gy, gz) -> i64` — General N-buffer (`@binding(0..7)`), 128-byte uniform (`u[k]` as `f32` / `ui[k]` as `u32`), 3D `(gx, gy, gz)` workgroup dispatch.
- `gpu::free_kernel(kernel) -> i64`

Supported WGSL subset (compiled directly to SPIR-V 1.3 + Rayon CPU):
- `@workgroup_size(wx[, wy[, wz]])`, up to 8 `@binding(0..7) var<storage, ...> name: array<f32>` buffers
- `let`, `var`, assignments (`=`, `+=`, `-=`, `*=`, `/=`, `++`), arbitrary indexed `buf[expr]` loads & stores
- Structured control flow: `if` / `else if` / `else`, `for`, `while`, `break`, `continue`, `return`
- Expressions & math: `+`, `-`, `*`, `/`, `%`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `gid.{x,y,z}`, `u[k]`/`ui[k]`, `abs`, `sqrt`, `exp`, `log`, `sin`, `cos`, `floor`, `relu`, `max`, `min`, `clamp`, `fma`, `select`, `f32`/`u32`/`i32` casts

### Environment Overrides
- `TEKTITE_GPU_BACKEND=vulkan` — Force Vulkan compute (including software ICDs such as Mesa Lavapipe for CI/testing).
- `TEKTITE_GPU_BACKEND=cpu` — Force multi-threaded Rayon CPU SIMD backend.
- `TEKTITE_VULKAN_LIB=/path/to/libvulkan.so.1` — Explicit Vulkan loader path.

---

## 3. Measured Benchmarks (`v0.5.0`, C11 `--release`, x86_64 Linux)

### `std::simd` vs Scalar `.tek` Loops (Zero-Runtime 39–47 KB Binaries)

| Benchmark | Scalar `.tek` | `std::simd` | Speedup | Throughput |
|---|---:|---:|---:|---:|
| `buf_to_lower` (16 MiB) | `6,102 µs` | **`348 µs`** | **17.5×** | `48.2 GB/s` |
| `buf_is_ascii` (16 MiB) | `2,358 µs` | **`152 µs`** | **15.5×** | `110.4 GB/s` |
| `buf_utf8_validate` (16 MiB) | `2,358 µs` (ASCII-only) | **`162 µs`** (full UTF-8) | **14.6×** | `103.6 GB/s` |
| `buf_xor_mask` (16 MiB) | `2,516 µs` | **`281 µs`** | **8.95×** | `59.7 GB/s` |
| `buf_find_all_byte` (16 MiB CSV, 1.05M hits) | `2,728 µs` | **`617 µs`** | **4.42×** | `27.2 GB/s` |
| `arr_sum_i64` (2M × 5) | `1,754 µs` | **`520 µs`** | **3.37×** | `153.8 GB/s` |
| `arr_sum_f64` (2M × 5) | `4,978 µs` | **`582 µs`** | **8.55×** | `137.5 GB/s` |
| `arr_filter_mask_f64` (2M `f64` → `u8` mask) | `1,039 µs` | **`340 µs`** | **3.06×** | `52.9 GB/s` |
| `arr_axpy_f64` (2M × 5) | `4,726 µs` | **`2,094 µs`** | **2.26×** | `114.6 GB/s` |
| `arr_fma_f64` (2M × 5) | `8,535 µs` | **`5,279 µs`** | **1.62×** | RAM-saturated |
| `arr_matmul_f64` (`256×256`) | `15,280 µs` | **`1,028 µs`** | **14.86×** | `32.6 GFLOP/s` |

### `std::gpu` Compute Adapter & Custom WGSL Shaders

| Workload | Baseline | `std::gpu` (`cpu_simd`, Rayon) | `std::gpu` (`vulkan`, Lavapipe SPIR-V 1.3) | Best Speedup |
|---|---:|---:|---:|---:|
| Dense MatMul `512×512` `f32` (`268.4M` FLOPs) | `8.43 ms` (1T SIMD) | **`2.60 ms`** (`103.2 GFLOP/s`) | `9.70 ms` (`27.7 GFLOP/s`) | **3.24×** over 1T SIMD |
| Dense DGEMM `512×512` `f64` (`268.4M` FLOPs) | `8.19 ms` (1T SIMD) | `4.55 ms` (`59.0 GFLOP/s`) | **`3.87 ms`** (`69.3 GFLOP/s`) | **2.12×** over 1T SIMD |
| Batch Vector Dot `32 × 50k × 128d` (`409.6M` FLOPs) | `37.97 ms` (1T SIMD) | **`9.91 ms`** (`41.3 GFLOP/s`) | `13.64 ms` (`30.0 GFLOP/s`) | **3.83×** over 1T SIMD |
| Custom WGSL `@compute` Elementwise (`4M` `f32`s) | `18.29 ms` (CPU eval) | `18.29 ms` | **`1.51 ms`** (`31.8 GB/s`) | **12.1×** (SPIR-V JIT) |
| Custom WGSL Quant Sweep (`4,096` cfgs × `1,000` ticks, `for`+`if/else`+uniforms) | `1.65 ms` (GCC `-O3` scalar `.tek`) | `14.85 ms` | **`0.91 ms`** | **1.81×** over native `-O3` C11! |
| `gpu::radix_sort_u64` (`1M` `u64` keys + `1M` values) | — | `43.1 ms` | **`42.3 ms`** | `23.6M kv/s` |
| `gpu::fft_f64` (`65,536`-pt complex `f64` FFT) | — | `52.1 ms` | **`43.0 ms`** | Radix-2 parallel FFT |

### 5-Way Large-Dataset Comparison (`benches/compare/bench_simd_gpu_large.py`)

Run with `python3 benches/compare/bench_simd_gpu_large.py` (`rustc -C opt-level=3 -C target-cpu=native` vs `go build` vs `tektite build --release` across Scalar, `std::simd`, `std::gpu cpu_simd`, and `std::gpu vulkan` SPIR-V 1.3):

| Large-Dataset Workload | Rust (`-O3 native`) | Go (`1.27`) | Tek Scalar | Tek + `std::simd` (1T) | Tek + `std::gpu` (`cpu_simd`) | Tek + `std::gpu` (`vulkan` SPIR-V) | Best vs Rust / Go |
|---|---:|---:|---:|---:|---:|---:|---|
| Dense MatMul `512×512` (`f32` GPU) | `9.36 ms` | `32.27 ms` | `16.67 ms` | `8.38 ms` (`f64`) | **`2.47 ms`** | `9.52 ms` | **3.79×** / **13.1×** |
| Dense DGEMM `512×512` (`f64`) | `9.36 ms` | `32.27 ms` | `16.67 ms` | `8.38 ms` | `4.37 ms` | **`3.74 ms`** | **2.50×** / **8.63×** |
| RAG Vector Search (`32 × 50k × 128d`) | `49.76 ms` | `67.98 ms` | `124.90 ms` | `27.48 ms` | **`3.47 ms`** | `13.95 ms` | **14.3×** / **19.6×** |
| Quant Sweep (`8,192 × 2,000`, WGSL `for`+`if/else`+uniforms) | `6.07 ms` | `6.77 ms` | `6.71 ms` | — | `48.16 ms` *(AST eval)* | **`1.33 ms`** *(SPIR-V JIT!)* | **4.55×** / **5.07×** |
| CSV Delimiter Index (`32 MiB`, `2.1M` commas) | `15.88 ms` | `8.13 ms` | `7.26 ms` | **`1.25 ms`** (`find_all_byte`) | — | — | **12.7×** / **6.49×** |
| 8M Array Activation (`max(a*2 + b - 1.5, 0)`) | `10.19 ms` | `9.98 ms` | `5.27 ms` *(fused)* | `8.41 ms` *(3 passes)* | `49.21 ms` *(AST eval)* | **`2.39 ms`** *(fused WGSL!)* | **4.27×** / **4.18×** |

### General Benchmarks Benefiting from Automatic SIMD (`bench_pure_compute.py`)

| General Workload | Tektite `v0.5.0` | Rust | Go | vs Rust | vs Go | Tektite ELF |
|---|---:|---:|---:|---:|---:|---:|
| `JSON delim scan (64MB)` | **`7.65 ms`** | `35.27 ms` | `30.58 ms` | **4.61×** | **4.00×** | `18.2 KB` |
| `Buf find_sub (64MB)` | **`7.03 ms`** | `22.03 ms` | `17.69 ms` | **3.13×** | **2.52×** | `18.2 KB` |
| `Buf count_byte (64MB)` | **`9.48 ms`** | `26.39 ms` | `34.18 ms` | **2.78×** | **3.60×** | `18.2 KB` |
| `Fast CRC32 (16MB)` | **`2.80 ms`** | `29.52 ms` | `11.98 ms` | **10.55×** | **4.28×** | `18.2 KB` |
| `df_filter_cmp` (1M rows × 4 cols, `i64 < 25`) | **`5.49 ms`** (`182M rows/s`) | — | — | — | — | — |

