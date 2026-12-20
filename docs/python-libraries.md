# Building Fast Python Libraries with Tektite

Tektite compiles `.tek` modules directly into **CPython Stable ABI (`abi3`) native extensions** and **PEP 427 `.whl` packages** — complete with zero-copy buffer protocol (`Py_buffer`) support, automatic effect-proven GIL release, PEP 484 `.pyi` type stubs, and `py.typed` markers — with no Cython, PyO3, maturin, or hand-written C glue.

In `--release` mode, Tektite embeds your `.tek` kernels and the CPython `abi3` wrapper into a **single C11 translation unit** compiled with `-O3 -fPIC -fwrapv` so the C compiler inlines hot kernels straight into the Python entry points and auto-vectorizes `Slice<T>` loops (AVX2 / AVX-512 / NEON).

---

## Quick Start

### 1. Project Layout

Create a library project with a `tektite.toml` manifest and `src/lib.tek`:

```text
fast_stats/
├── tektite.toml
├── src/
│   └── lib.tek
└── python/
    ├── test_fast_stats.py
    └── bench_fast_stats.py
```

`tektite.toml`:

```toml
[package]
name = "fast_stats"
version = "0.1.0"
```

`src/lib.tek`:

```tek
repr(C)
pub struct WelfordStats {
    pub mean: f64,
    pub variance: f64,
    pub std_dev: f64,
    pub count: u64,
}

export(python)
pub fn dot_f64(a: Slice<f64>, b: Slice<f64>) -> f64
    where a.len == b.len
{
    var acc = 0.0
    var i: usize = 0
    while i < a.len {
        acc = acc + a[i] * b[i]
        i = i + 1
    }
    return acc
}

export(python)
pub fn welford_stats(xs: Slice<f64>) -> WelfordStats
    where xs.len > 1
{
    var mean = 0.0
    var m2 = 0.0
    var i: usize = 0
    while i < xs.len {
        let x = xs[i]
        let k = f64(i + 1)
        let delta = x - mean
        mean = mean + delta / k
        m2 = m2 + delta * (x - mean)
        i = i + 1
    }
    let variance = m2 / f64(xs.len - 1)
    return WelfordStats {
        mean: mean,
        variance: variance,
        std_dev: variance.sqrt(),
        count: u64(xs.len),
    }
}

export(python)
pub fn safe_sharpe(xs: Slice<f64>, risk_free: f64) -> Result<f64, Str>
    where xs.len > 1
{
    let st = welford_stats(xs)
    if st.std_dev == 0.0 {
        return Err("zero volatility: standard deviation must be > 0")
    }
    return Ok((st.mean - risk_free) / st.std_dev)
}

test "unit_welford_sanity" {
    assert(true)
}
```

### 2. Check, Build & Install

```bash
# 1. Sub-5ms type, effect & refinement check
tektite check .

# 2. Build an optimized abi3 extension + PEP 427 wheel in dist/
tektite build --release --target=python --wheel . -o dist
```

This emits:

- `dist/fast_stats.abi3.so` (or `fast_stats.pyd` on Windows) — directly importable via `PYTHONPATH=dist`
- `dist/fast_stats.pyi` — PEP 484 type stubs
- `dist/_fast_stats_abi3.c` — generated C11 + `abi3` source (auditable)
- `dist/fast_stats-0.1.0-cp311-abi3-<platform>.whl` — ready for `pip install` or `uv pip install`

Use it immediately from Python 3.11+:

```bash
# Option A: install the wheel
pip install --force-reinstall dist/fast_stats-0.1.0-cp311-abi3-*.whl

# Option B: zero-install dev loop directly from dist/
PYTHONPATH=dist python3 -c "
import array, fast_stats
a = array.array('d', [1.0, 2.0, 3.0])
b = array.array('d', [4.0, 5.0, 6.0])
print('dot =', fast_stats.dot_f64(a, b))
print('stats =', fast_stats.welford_stats(a))
"
```

See [`examples/50_python_fast_stats.tek`](../examples/50_python_fast_stats.tek) for a complete runnable library example.

---

## Type Mapping & Zero-Copy Marshaling

Every `export(python)` (and compatible `export(c)`) function is wrapped automatically according to its Tektite signature:

| Tektite Type                                                             | Python Input                                            | Python Return                | `.pyi` Stub  | Marshaling / Notes                                                 |
| :----------------------------------------------------------------------- | :------------------------------------------------------ | :--------------------------- | :----------- | :----------------------------------------------------------------- |
| `()`                                                                     | —                                                       | `None`                       | `None`       | Void return                                                        |
| `bool`                                                                   | `bool` (truthy)                                         | `bool`                       | `bool`       | Immediate scalar                                                   |
| `i8`..`i64`, `isize`                                                     | `int`                                                   | `int`                        | `int`        | Signed 64-bit integer                                              |
| `u8`..`u64`, `usize`                                                     | `int` (`>= 0`)                                          | `int`                        | `int`        | Unsigned 64-bit integer                                            |
| `f32`, `f64`                                                             | `float` / `int`                                         | `float`                      | `float`      | IEEE-754 double                                                    |
| `Slice<f64>` / `Slice<f32>`                                              | `memoryview`, `array('d'/'f')`, contiguous `np.ndarray` | —                            | `_Buffer`    | **Zero-copy `Py_buffer`** (contiguity + alignment checked)         |
| `Slice<i64>` / `Slice<u64>` / `Slice<i32>` / `Slice<u32>` / `Slice<u16>` | `memoryview`, `array`, contiguous `np.ndarray`          | —                            | `_Buffer`    | **Zero-copy `Py_buffer`**                                          |
| `Slice<u8>` / `Slice<i8>`                                                | `bytes`, `bytearray`, `memoryview`, `np.uint8`          | —                            | `_Buffer`    | **Zero-copy `Py_buffer`**                                          |
| `Str`                                                                    | `str` (UTF-8)                                           | `str`                        | `str`        | Thread-local arena interned; reset in O(1) after call (zero leaks) |
| `repr(C) struct`                                                         | `tuple` or `dict[str, Any]`                             | `tuple[...]`                 | `tuple[...]` | Passed & returned by value in C registers                          |
| `Option<T>`                                                              | —                                                       | `T \| None`                  | `T \| None`  | `Some(v)` → `v`, `None` → `None`                                   |
| `Result<T, Str>` / `Result<T, i64>`                                      | —                                                       | `T` (or raises `ValueError`) | `T`          | `Ok(v)` → `v`, `Err(msg)` → `ValueError(msg)`                      |
| `Vec<T>` / `IntArr`                                                      | —                                                       | `list[T]`                    | `list[T]`    | Copies elements into Python `list` and frees native handle         |
| `ByteBuf`                                                                | —                                                       | `bytes`                      | `bytes`      | Copies bytes into Python `bytes` and frees native handle           |
| `Table<...>` / `DynTable`                                                | Arrow PyCapsule or columnar `dict`                      | Arrow PyCapsule or `dict`    | `Any`        | Zero-copy `__arrow_c_stream__` / `__arrow_c_array__` handoff       |

> **Tip (`_Buffer` in `.pyi`):** Generated `.pyi` stubs alias `_Buffer` to `collections.abc.Buffer` on Python 3.12+ (PEP 688) and `typing.Any` on Python 3.11, so `mypy` and `pyright` accept `bytes`, `bytearray`, `memoryview`, `array.array`, and `numpy.ndarray` cleanly.

---

## Designing for Maximum Speed

### 1. Pass Contiguous Buffers (`Slice<T>`), Not Python Lists

Iterating a Python `list[float]` requires unboxing every `PyObject*` while holding the GIL. Accepting `Slice<f64>`, `Slice<i64>`, or `Slice<u8>` lets Python pass a `numpy.ndarray`, `array.array`, `memoryview`, or `bytes` object with **zero copies** (`Py_buffer`):

```python
import array, fast_stats
# Or: import numpy as np; xs = np.ascontiguousarray(xs, dtype=np.float64)
xs = array.array("d", [1.0, 2.0, 3.0, 4.0])
mean, var, sd, n = fast_stats.welford_stats(xs)
```

### 2. Use `where` Clauses for Bounds-Check Elision + Safe Python Errors

Writing a `where` precondition gives you **both** peak SIMD speed and Python-level memory safety:

```tek
export(python)
pub fn dot_f64(a: Slice<f64>, b: Slice<f64>) -> f64
    where a.len == b.len
{
    var acc = 0.0
    var i: usize = 0
    while i < a.len {
        acc = acc + a[i] * b[i]
        i = i + 1
    }
    return acc
}
```

1. **Inside the hot loop:** Tektite's decidable refinement solver proves `i < a.len` and `i < b.len`, eliding 100% of bounds checks so GCC/Clang emits tight `restrict` AVX2/AVX-512/NEON vector loops.
2. **At the Python boundary:** Tektite generates a runtime check (`if (!(a.len == b.len))`) _before_ calling the kernel, raising `ValueError("refinement failed: a.len == b.len")` if Python passes mismatched buffers.

Verify 100% bounds-check elision and GIL safety with `tektite inspect`:

```bash
tektite inspect dot_f64 examples/50_python_fast_stats.tek --json
```

Look for:

```json
{
  "bounds_checks_elided": 2,
  "bounds_checks_total": 2,
  "gil_safe_for_python": true,
  "pure": true
}
```

### 3. Free Multi-Core Scaling via Automatic GIL Release

Any exported function that does **not** declare `needs { Py }` is statically proven GIL-safe. Tektite automatically wraps the native call in `Py_BEGIN_ALLOW_THREADS` / `Py_END_ALLOW_THREADS` and isolates all internal string/buffer/vector tables in thread-local storage (`_Thread_local`).

Python callers get true multi-core scaling with standard `ThreadPoolExecutor` — no `multiprocessing` pickling overhead:

```python
import concurrent.futures, fast_stats

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(fast_stats.welford_stats, chunks))
```

### 4. Portable Wheels vs Native CPU Tuning

By default, `tektite build --release --target=python` compiles with `-O3 -march=native` for maximum local throughput (AVX-512 / Apple Silicon NEON). When building wheels to distribute to other machines (e.g. PyPI / CI), set `TEKTITE_CPU=generic`:

```bash
# Local maximum performance (uses host SIMD ISA)
tektite build --release --target=python --wheel . -o dist

# Portable wheel for distribution across CPUs of the same arch
TEKTITE_CPU=generic tektite build --release --target=python --wheel . -o dist
```

> **Note:** Inside Nix builds (`NIX_BUILD_TOP` set), `-march=native` is automatically disabled for reproducibility.

### 5. Alternative: C Shared Library (`--emit=cdylib`) for `ctypes` / `cffi`

If you only need a plain C shared library without linking `Python.h` (for `ctypes`, `cffi`, or embedding in C/C++/Go/Rust):

```bash
tektite build --release --emit=cdylib --header include/mylib.h src/lib.tek -o dist/libmylib.so
```

---

## Testing Your Python Library

Use a fast three-layer test loop so logic bugs are caught in milliseconds before even launching Python:

### Layer 1: Native `.tek` Unit Tests & Static Gates (`< 50 ms`)

Put inline `test "..."` blocks right beside your exported kernels (or in `tests/*.tek`):

```bash
# 1. Incremental type, MVS & refinement check (~1–3 ms warm)
tektite check .

# 2. Strict static lint (flags unelided bounds checks W003, unused code, etc.)
tektite lint --deny-warnings .

# 3. Run all .tek unit tests (supports --json, --changed, --filter, --fuzz N)
tektite test .
```

### Layer 2: Python Functional, Error, Threading & Wheel Tests

Test the actual compiled wheel (not just raw `.so` files) using `unittest` or `pytest`:

```python
# python/test_fast_stats.py
import array
import concurrent.futures
import math
import unittest

import fast_stats


class TestFastStats(unittest.TestCase):
    def test_dot_f64_and_refinement_guard(self):
        a = array.array("d", [1.0, 2.0, 3.0, 4.0])
        b = array.array("d", [10.0, 20.0, 30.0, 40.0])
        self.assertAlmostEqual(fast_stats.dot_f64(a, b), 300.0, places=12)

        with self.assertRaisesRegex(ValueError, "refinement failed"):
            fast_stats.dot_f64(a, array.array("d", [1.0]))

    def test_welford_and_safe_sharpe(self):
        xs = array.array("d", [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0])
        mean, var, sd, n = fast_stats.welford_stats(xs)
        self.assertEqual(n, 8)
        self.assertAlmostEqual(mean, 5.0, places=12)
        self.assertAlmostEqual(var, 32.0 / 7.0, places=12)
        self.assertAlmostEqual(sd, math.sqrt(32.0 / 7.0), places=12)

        with self.assertRaisesRegex(ValueError, "zero volatility"):
            fast_stats.safe_sharpe(array.array("d", [5.0, 5.0, 5.0]), 0.0)

    def test_gil_released_multithreading(self):
        xs = array.array("d", [float(i % 100) for i in range(50_000)])
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(fast_stats.welford_stats, xs) for _ in range(16)]
            results = [f.result() for f in futs]
        for mean, _, _, n in results:
            self.assertEqual(n, 50_000)
            self.assertAlmostEqual(mean, 49.5, places=9)


if __name__ == "__main__":
    unittest.main()
```

Run it against a freshly built extension:

```bash
tektite build --release --target=python --wheel . -o dist
PYTHONPATH=dist python3 -m unittest discover -s python -v
# Or with pytest:
# PYTHONPATH=dist pytest python/
```

### Layer 3: Type-Checking `.pyi` Stubs

Because `tektite build --target=python --wheel` bundles both `<pkg>/__init__.pyi` and `<pkg>/py.typed` (PEP 561), downstream Python code gets full IDE autocomplete and static checking automatically:

```bash
mypy python/      # or: pyright python/
```

---

## Benchmarking Your Python Library

### Layer 1: Pure-Native Microbenchmarks (`tektite bench`)

Add `bench "..."` blocks in your `.tek` source to measure pure kernel speed without Python call overhead:

```tek
bench "fib_iter_80" {
    var acc: i64 = 0
    var i: i64 = 0
    while i < 1000 {
        acc = acc + fib_iter(80)
        i = i + 1
    }
    assert(acc > 0)
}
```

```bash
tektite bench examples/50_python_fast_stats.tek --json --iterations 15
```

### Layer 2: End-to-End Python Benchmarks

Always benchmark across the real Python FFI boundary (including `Py_buffer` acquisition and return marshaling), assert numerical equality with a Python reference implementation, warm up first, and report median latency:

```bash
python3 benches/compare/bench_python_ext.py
```

### Measured Results (`examples/50_python_fast_stats.tek`)

Measured on `x86_64-linux` (AMD Ryzen Threadripper 9960X, Python 3.14.10, `gcc 16.2`, `tektite build --release --target=python --wheel` producing a **48.9 KB** `cp311-abi3` wheel):

| Workload                                                     |         **Tektite `abi3`** |   Pure Python (`3.14`) |            Speedup |
| :----------------------------------------------------------- | -------------------------: | ---------------------: | -----------------: |
| Dot product (1M × `f64`, zero-copy `Py_buffer`)              |               **0.212 ms** |              39.749 ms |         **187.2×** |
| Byte count (16 MB `bytes`, vs Python loop)                   | **0.855 ms** _(18.7 GB/s)_ |             120.714 ms |         **141.2×** |
| Byte count (16 MB `bytes`, vs CPython C `bytes.count`)       |               **0.855 ms** |               2.078 ms |          **2.43×** |
| Welford mean / var / stddev (1M × `f64`)                     |               **3.683 ms** |              58.178 ms |          **15.8×** |
| Rolling sum (200k × `i64` → Python `list[int]`)              |               **2.804 ms** |              13.415 ms |           **4.8×** |
| 8× Welford across 8 threads (`ThreadPoolExecutor`, GIL-free) |               **6.333 ms** | 29.477 ms _(1 thread)_ | **4.65× parallel** |

---

## See Also

- [`examples/50_python_fast_stats.tek`](../examples/50_python_fast_stats.tek) — full Python `abi3` library example with inline `test` & `bench` blocks
- [`examples/03_ffi_and_python.tek`](../examples/03_ffi_and_python.tek) — C-ABI + Arrow PyCapsule example
- [`benches/compare/bench_python_ext.py`](../benches/compare/bench_python_ext.py) — reproducible build, verification & benchmark harness
- [04 · FFI & Python PyCapsule Spec](/04-ffi-and-python) — architecture specification
- [Unit & E2E Testing](/testing) — `tektite test` assertions, snapshots, fuzzing & coverage
- [Benchmarks](/BENCHMARKS) — full 6-suite cross-language benchmark report
