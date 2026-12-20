#!/usr/bin/env python3
"""
Per-example compile-time & binary-size benchmark: Tektite vs Go vs Rust.

Measures across every example in `examples/`:
  - Tektite `tektite check` (cold & warm BLAKE3 CAS)
  - Tektite `tektite build` (Cranelift dev) & `tektite build --release`
  - Equivalent Go `go build` (for Go counterparts)
  - Equivalent Rust `cargo check` (warm) & `cargo build --release` (cold clean build)
  - Minimal single-file `rustc -O` vs `go build` vs `tektite build --release`
"""

from __future__ import annotations

import json
import pathlib
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEKTITE_BIN = ROOT / "target/release/tektite"


def timed_median_ms(
    cmd: list[str], runs: int = 3, cwd: pathlib.Path | None = None
) -> float:
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        dt = (time.perf_counter() - t0) * 1000.0
        assert r.returncode == 0, f"cmd {cmd} failed ({r.returncode}): {r.stderr}"
        times.append(dt)
    return round(statistics.median(times), 2)


def main() -> None:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="tektite_compile_bench_"))
    try:
        examples = sorted((ROOT / "examples").glob("*.tek"))
        per_example = []

        for ex in examples:
            cas = tmp / f"{ex.stem}.cas"
            if cas.exists():
                cas.unlink()
            # Cold check
            t0 = time.perf_counter()
            r = subprocess.run(
                [str(TEKTITE_BIN), "check", str(ex), f"--cache={cas}"],
                capture_output=True,
                text=True,
            )
            cold_check_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            assert r.returncode == 0, f"check failed on {ex.name}: {r.stderr}"

            # Warm CAS check (median of 5)
            warm_check_ms = timed_median_ms(
                [str(TEKTITE_BIN), "check", str(ex), f"--cache={cas}"], runs=5
            )

            # Dev build (Cranelift)
            dev_out = tmp / f"{ex.stem}_dev"
            dev_build_ms = timed_median_ms(
                [str(TEKTITE_BIN), "build", str(ex), "-o", str(dev_out)], runs=3
            )

            # Release build (Cranelift opt + LLVM IR emit)
            rel_out = tmp / f"{ex.stem}_rel"
            rel_build_ms = timed_median_ms(
                [str(TEKTITE_BIN), "build", "--release", str(ex), "-o", str(rel_out)],
                runs=3,
            )

            artifact = rel_out if rel_out.exists() else rel_out.with_suffix(".a")
            size_kb = (
                round(artifact.stat().st_size / 1024.0, 1) if artifact.exists() else 0.0
            )

            per_example.append(
                {
                    "example": ex.name,
                    "lines": len(ex.read_text().splitlines()),
                    "check_cold_ms": cold_check_ms,
                    "check_warm_cas_ms": warm_check_ms,
                    "build_dev_ms": dev_build_ms,
                    "build_release_ms": rel_build_ms,
                    "artifact_kb": size_kb,
                }
            )

        # Go per-example builds (cold GOCACHE + warm GOCACHE)
        go_files = [
            ("grep.go", ROOT / "benches/compare/go/grep.go"),
            ("server.go", ROOT / "benches/compare/go/server.go"),
            ("sbe_decode.go", ROOT / "benches/compare/go/sbe_decode.go"),
            ("proxy.go", ROOT / "benches/compare/go/proxy.go"),
            ("startup.go", ROOT / "benches/compare/go/startup.go"),
        ]
        go_results = []
        for name, path in go_files:
            out_bin = tmp / f"go_{name}.bin"
            # Warm GOCACHE build
            build_ms = timed_median_ms(
                ["go", "build", "-o", str(out_bin), str(path)], runs=3
            )
            # Cold GOCACHE build (single file with fresh cache)
            cold_cache = tmp / f"gocache_{name}"
            t0 = time.perf_counter()
            r = subprocess.run(
                ["go", "build", "-o", str(out_bin), str(path)],
                env={**dict(__import__("os").environ), "GOCACHE": str(cold_cache)},
                capture_output=True,
                text=True,
            )
            assert r.returncode == 0, r.stderr
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            go_results.append(
                {
                    "file": name,
                    "lines": len(path.read_text().splitlines()),
                    "build_cold_ms": cold_ms,
                    "build_warm_ms": build_ms,
                    "binary_kb": round(out_bin.stat().st_size / 1024.0, 1),
                }
            )

        # Rust single-file `rustc` (zero deps) vs Cargo crate (with Arrow/Parquet/SQLite deps)
        rs_startup = tmp / "startup.rs"
        rs_startup.write_text(
            "fn sum_squares(n: i64) -> i64 { (1..=n).map(|i| i * i).sum() }\n"
            "fn main() { std::process::exit((sum_squares(10) % 256) as i32); }\n"
        )
        rs_dev_bin = tmp / "rs_startup_dev"
        rs_rel_bin = tmp / "rs_startup_rel"
        rustc_dev_ms = timed_median_ms(
            ["rustc", str(rs_startup), "-o", str(rs_dev_bin)], runs=3
        )
        rustc_rel_ms = timed_median_ms(
            ["rustc", "-O", str(rs_startup), "-o", str(rs_rel_bin)], runs=3
        )

        # Cargo per-binary incremental recompile (touch single .rs file -> cargo build --release --bin ...)
        rust_manifest = ROOT / "benches/compare/rust/Cargo.toml"
        subprocess.run(
            ["cargo", "build", "--release", "--manifest-path", str(rust_manifest)],
            check=True,
            capture_output=True,
        )
        rust_bins = [
            "rust_grep",
            "rust_server",
            "rust_parquet_edit",
            "rust_sbe_decode",
            "rust_log_etl",
            "rust_proxy",
            "rust_join_sync",
        ]
        rust_results = []
        for bname in rust_bins:
            src_f = ROOT / f"benches/compare/rust/src/bin/{bname}.rs"
            # Incremental cargo check (after touching src file)
            src_f.touch()
            t0 = time.perf_counter()
            subprocess.run(
                [
                    "cargo",
                    "check",
                    "--manifest-path",
                    str(rust_manifest),
                    "--bin",
                    bname,
                ],
                check=True,
                capture_output=True,
            )
            chk_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            # Incremental cargo build (dev)
            src_f.touch()
            t0 = time.perf_counter()
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--manifest-path",
                    str(rust_manifest),
                    "--bin",
                    bname,
                ],
                check=True,
                capture_output=True,
            )
            dev_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            # Incremental cargo build --release
            src_f.touch()
            t0 = time.perf_counter()
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--manifest-path",
                    str(rust_manifest),
                    "--bin",
                    bname,
                ],
                check=True,
                capture_output=True,
            )
            rel_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            bin_path = ROOT / f"benches/compare/rust/target/release/{bname}"
            rust_results.append(
                {
                    "bin": bname,
                    "lines": len(src_f.read_text().splitlines()),
                    "check_incr_ms": chk_ms,
                    "build_dev_incr_ms": dev_ms,
                    "build_release_incr_ms": rel_ms,
                    "binary_kb": round(bin_path.stat().st_size / 1024.0, 1),
                }
            )

        out = {
            "tektite_examples": per_example,
            "go_examples": go_results,
            "rust_single_file_startup": {
                "rustc_dev_ms": rustc_dev_ms,
                "rustc_opt_ms": rustc_rel_ms,
                "binary_kb": round(rs_rel_bin.stat().st_size / 1024.0, 1),
            },
            "rust_cargo_examples_incremental": rust_results,
        }
        print(json.dumps(out, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
