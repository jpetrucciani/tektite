# 04. Embeddable Native Libraries (`libghostty` Model) & Python Interop

## 1. Linkable C-ABI Libraries

- `tektite build --emit=staticlib --header=include/mylib.h` (`.a`/`.lib`) and `--emit=cdylib` (`.so`/`.dylib`/`.dll`).
- Zero-runtime-init core, explicit host context (`tk_ctx_t*`) when needed, no unwinding across FFI (`tk_status_t` + out-params), linear types lowered to opaque handles (`create`/`destroy`), `repr(C)` by-value structs, `-fvisibility=hidden` by default.

## 2. First-Class Zero-Copy Python Extensions (`--target=python`)

- CPython Stable ABI (`abi3`, Python 3.11+) so one wheel works across Python minor versions.
- **Single-TU C11 `-O3` Codegen:** Embeds zero-runtime Tektite kernels directly alongside CPython `abi3` wrappers (with automatic Cranelift fallback) for full kernel inlining and SIMD auto-vectorization.
- **Automatic GIL Release:** Absence of `needs { Py }` statically proves GIL-safe execution and wraps calls in `Py_BEGIN_ALLOW_THREADS` / `Py_END_ALLOW_THREADS` with thread-local internal arenas (`_Thread_local`).
- **Zero-Copy Numeric & Byte Slices:** `Slice<T>` maps to CPython `Py_buffer` (`memoryview`, `array.array`, `bytes`, `bytearray`, contiguous `numpy.ndarray`) with automatic `where` precondition guards raising `ValueError`.
- **Zero-Copy DataFrames:** `Table<S>` and `DynTable` implement Arrow PyCapsule (`__arrow_c_array__` / `__arrow_c_stream__`) for O(1) zero-copy handoff with Polars, PyArrow, and DuckDB.
- **Auto-Generated `.pyi` Type Stubs**, `py.typed` markers, and PEP 427 `--wheel` packaging with SHA-256 `RECORD` hashes.

For a complete step-by-step authoring, building, testing, and benchmarking guide, see [Building Fast Python Libraries with Tektite](/python-libraries).
