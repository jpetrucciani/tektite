# 04. Embeddable Native Libraries (`libghostty` Model) & Python Interop

## 1. Linkable C-ABI Libraries
- `tektite build --emit=staticlib --header=include/mylib.h` (`.a`/`.lib`) and `--emit=cdylib` (`.so`/`.dylib`/`.dll`).
- Zero-runtime-init core, explicit host context (`tk_ctx_t*`) when needed, no unwinding across FFI (`tk_status_t` + out-params), linear types lowered to opaque handles (`create`/`destroy`), `repr(C)` by-value structs, `-fvisibility=hidden` by default.

## 2. First-Class Zero-Copy Python Extensions (`--target=python`)
- CPython Stable ABI (`abi3`, Python 3.10+) so one wheel works across Python minor versions.
- **Automatic GIL Release:** Absence of `needs { Py }` statically proves GIL-safe execution and wraps calls in `Py_BEGIN_ALLOW_THREADS` / `Py_END_ALLOW_THREADS`.
- **Zero-Copy DataFrames:** `Table<S>` and `DynTable` implement Arrow PyCapsule (`__arrow_c_array__` / `__arrow_c_stream__`) for O(1) zero-copy handoff with Polars, PyArrow, and DuckDB.
- **Zero-Copy Numeric Slices:** `Py_buffer` / DLPack for NumPy and PyTorch.
- **Auto-Generated `.pyi` Type Stubs** and `--wheel` packaging.
