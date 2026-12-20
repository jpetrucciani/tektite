#!/usr/bin/env python3
"""Build, verify, and benchmark a Tektite Python abi3 extension (`examples/50_python_fast_stats.tek`).

Usage:
    python3 benches/compare/bench_python_ext.py
"""

from __future__ import annotations

import array
import concurrent.futures
import math
import os
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "50_python_fast_stats.tek"


def find_tektite_bin() -> Path:
    if env_bin := os.environ.get("TEKTITE_BIN"):
        p = Path(env_bin)
        if p.is_file():
            return p
    cands = [ROOT / rel for rel in ("target/release/tektite", "target/debug/tektite")]
    existing = [p for p in cands if p.is_file()]
    if existing:
        return max(existing, key=lambda p: p.stat().st_mtime)
    raise FileNotFoundError(
        "tektite binary not found; build with `cargo build --release --locked -p tektite-cli`"
    )


def bench_ms(fn, warmup: int = 2, iters: int = 9) -> tuple[float, object]:
    res = None
    for _ in range(warmup):
        res = fn()
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter()
        res = fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples), res


def py_dot(a: array.array, b: array.array) -> float:
    return math.fsum(x * y for x, y in zip(a, b))


def py_welford(xs: array.array) -> tuple[float, float, float, int]:
    mean = 0.0
    m2 = 0.0
    for idx, x in enumerate(xs, 1):
        delta = x - mean
        mean += delta / idx
        m2 += delta * (x - mean)
    var = m2 / (len(xs) - 1)
    return mean, var, math.sqrt(var), len(xs)


def py_rolling_sum(xs: array.array, window: int) -> list[int]:
    n = len(xs)
    if n < window:
        return []
    acc = sum(xs[:window])
    out = [acc]
    for i in range(window, n):
        acc += xs[i] - xs[i - window]
        out.append(acc)
    return out


def main() -> None:
    tektite = find_tektite_bin()
    with tempfile.TemporaryDirectory(prefix="tektite_py_bench_") as tmp:
        tmp_dir = Path(tmp)
        dist_dir = tmp_dir / "dist"
        site_dir = tmp_dir / "site"
        site_dir.mkdir()

        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                str(tektite),
                "build",
                "--release",
                "--target=python",
                "--wheel",
                "-o",
                str(dist_dir),
                str(EXAMPLE),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        build_ms = (time.perf_counter() - t0) * 1000.0
        wheels = sorted(dist_dir.glob("*.whl"))
        assert len(wheels) == 1, f"expected 1 wheel in {dist_dir}, got {wheels}"
        whl = wheels[0]

        with zipfile.ZipFile(whl) as zf:
            zf.extractall(site_dir)
        sys.path.insert(0, str(site_dir))

        import tk_50_python_fast_stats as ext  # type: ignore[import-not-found]

        print(
            f"Built wheel: {whl.name} ({whl.stat().st_size / 1024:.1f} KB) in {build_ms:.1f} ms"
        )
        print(f"CLI output:  {proc.stdout.strip()}")
        print()

        # Prepare realistic zero-copy buffers
        n_f64 = 1_000_000
        a = array.array("d", ((i % 97) * 0.01 - 0.5 for i in range(n_f64)))
        b = array.array("d", (((i * 7) % 89) * 0.01 + 0.25 for i in range(n_f64)))
        raw_bytes = (b"INFO ok 200\nERROR timeout 504\nWARN retry 429\n" * 370_000)[
            : 16 * 1024 * 1024
        ]
        n_i64 = 200_000
        xs_i64 = array.array("q", ((i * 13) % 1000 - 500 for i in range(n_i64)))

        # 1. Dot product (1M x f64)
        tek_dot_ms, tek_dot = bench_ms(lambda: ext.dot_f64(a, b))
        py_dot_ms, py_dot_val = bench_ms(lambda: py_dot(a, b), warmup=1, iters=5)
        assert math.isclose(tek_dot, py_dot_val, rel_tol=1e-9), (tek_dot, py_dot_val)

        # 2. Welford mean / variance / stddev (1M x f64)
        tek_w_ms, tek_w = bench_ms(lambda: ext.welford_stats(a))
        py_w_ms, py_w = bench_ms(lambda: py_welford(a), warmup=1, iters=5)
        assert tek_w[3] == py_w[3]
        assert math.isclose(tek_w[0], py_w[0], rel_tol=1e-9)
        assert math.isclose(tek_w[2], py_w[2], rel_tol=1e-9)

        # 3. Byte scan (16 MB bytes)
        tek_b_ms, tek_b = bench_ms(lambda: ext.count_byte(raw_bytes, 10))
        py_b_ms, py_b = bench_ms(
            lambda: sum(1 for ch in raw_bytes if ch == 10), warmup=1, iters=3
        )
        c_b_ms, c_b = bench_ms(lambda: raw_bytes.count(b"\n"))
        assert tek_b == py_b == c_b, (tek_b, py_b, c_b)

        # 4. Rolling window sum (200k x i64, window=64)
        tek_r_ms, tek_r = bench_ms(lambda: ext.rolling_sum_i64(xs_i64, 64))
        py_r_ms, py_r = bench_ms(lambda: py_rolling_sum(xs_i64, 64), warmup=1, iters=5)
        assert tek_r == py_r

        # 5. GIL-released 8-thread parallel scaling (8 x 1M Welford stats)
        def run_seq() -> float:
            return sum(ext.welford_stats(a)[2] for _ in range(8))

        def run_mt() -> float:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(ext.welford_stats, a) for _ in range(8)]
                return sum(f.result()[2] for f in futs)

        seq_8_ms, seq_sum = bench_ms(run_seq, warmup=1, iters=5)
        mt_8_ms, mt_sum = bench_ms(run_mt, warmup=1, iters=5)
        assert math.isclose(seq_sum, mt_sum, rel_tol=1e-12)

        # 6. Verify error + refinement + string paths
        assert ext.format_summary("bench", 42) == "bench (n=42)"
        sharpe = ext.safe_sharpe(a, 0.0)
        assert math.isclose(sharpe, tek_w[0] / tek_w[2], rel_tol=1e-9)
        try:
            ext.safe_sharpe(array.array("d", [5.0, 5.0, 5.0]), 0.0)
            raise AssertionError("expected ValueError for zero volatility")
        except ValueError as exc:
            assert "zero volatility" in str(exc)

        print(
            f"{'Workload':<42} {'Tektite abi3':>14} {'Pure Python':>14} {'Speedup':>10}"
        )
        print("-" * 84)
        print(
            f"{'Dot product (1M x f64)':<42} {tek_dot_ms:>11.3f} ms {py_dot_ms:>11.3f} ms {py_dot_ms / tek_dot_ms:>9.1f}x"
        )
        print(
            f"{'Welford mean/var/std (1M x f64)':<42} {tek_w_ms:>11.3f} ms {py_w_ms:>11.3f} ms {py_w_ms / tek_w_ms:>9.1f}x"
        )
        print(
            f"{'Byte count (16 MB, loop vs Tektite)':<42} {tek_b_ms:>11.3f} ms {py_b_ms:>11.3f} ms {py_b_ms / tek_b_ms:>9.1f}x"
        )
        print(
            f"{'Byte count (16 MB, vs C bytes.count)':<42} {tek_b_ms:>11.3f} ms {c_b_ms:>11.3f} ms {c_b_ms / tek_b_ms:>9.2f}x"
        )
        print(
            f"{'Rolling sum (200k x i64 -> list[int])':<42} {tek_r_ms:>11.3f} ms {py_r_ms:>11.3f} ms {py_r_ms / tek_r_ms:>9.1f}x"
        )
        print(
            f"{'8x Welford (1 thread vs 8 threads, GIL-free)':<42} {mt_8_ms:>11.3f} ms {seq_8_ms:>11.3f} ms {seq_8_ms / mt_8_ms:>9.2f}x"
        )


if __name__ == "__main__":
    main()
