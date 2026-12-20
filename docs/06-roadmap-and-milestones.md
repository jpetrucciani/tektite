# 06. Execution Roadmap & Milestones (M0–M6 — Shipped in `v0.1.0`)

All core milestones M0–M6 below are implemented and verified in `v0.1.0`:

- **M0 (Bootstrap, Syntax & AI Diagnostics — Done):** Rust workspace, `tektite-span`, `tektite-diag` (JSON schema), `tektite-syntax` (Pratt parser + `tektite fmt`). All 49 examples parse and round-trip.
- **M1 (Typechecker, MVS, Linearity, Effects, `SysRaw` & Cranelift — Done):** `tektite-hir` (BLAKE3 CAS), `tektite-types` (inference, MVS, linearity, effects, `SysRaw`/`trusted` gating, `bitstruct`, built-in `derive`), `tektite-mir`, `tektite-codegen-clif` (Cranelift + pure-Rust `--standalone` ELF64 linker + shebang cache), `tektite-pkg` (`tektite.toml`/`tektite.lock`). Incremental `tektite check` ~1.4 ms, `tektite test` < 50 ms.
- **M2 (Decidable Refinement Solver, Release AOT/LLVM Backend & DST/Trace — Done):** Interval/difference-constraint solver with counterexamples, optimizing C11 release backend + `tektite-codegen-llvm` (`--emit=llvm-ir`), `tektite bench --json`, `tektite inspect --json`, `std::sim` DST, `std::trace`, and 9 `everystate`-verified TLA+ models.
- **M3 (Static Cross-Compilation, Toolbox Stdlib, `[codegen]` & `buildTek` — Done):** 5-target cross-compilation (Linux musl `x86_64`/`aarch64`, Apple Silicon macOS `arm64` with pure-Rust `LC_CODE_SIGNATURE` signer, Windows `x86_64`/`arm64`, standalone AND `buildTek`), `std::cli` (`derive(Cli, Mcp)`), `embed_str`/`embed_asset`, `std::tui`, `std::web*`, `std::http` + native `rustls` TLS, `std::fs`, `std::regex`, `std::json`, `std::compress`, and declarative `[codegen]` hooks (Protobuf/SBE/FlatBuffers/OpenAPI).
- **M4 (Columnar DataFrames & Native Parquet — Done):** Arrow/`Utf8View` + 2,048-row morsel/selection-vector runtime, compile-time pipeline fusion + row-group min/max pushdown, native `std::parquet`.
- **M5 (Embeddable C-ABI Libraries — Done):** `export(c)`, `repr(C)`, `--emit=staticlib`/`cdylib`, auto `.h` headers.
- **M6 (Zero-Copy Python Extensions — Done):** `export(python)`, `abi3`, effect-proven GIL release, Arrow PyCapsule, `Py_buffer`, `.pyi` stubs, `.whl` packaging.
