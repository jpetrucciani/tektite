#!/usr/bin/env python3
"""8-workload head-to-head benchmark suite: Tektite vs Rust vs Go vs Python (Polars + stdlib)."""

import concurrent.futures
import http.client
import json
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parents[2]
TEKTITE_BIN = ROOT / "target" / "release" / "tektite"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(port: int, path: str = "/readyz", timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
            conn.request("GET", path)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"server on port {port} ({path}) did not become ready")


def bench_cmd(cmd: list[str], runs: int = 3, expected_rc: int = 0) -> tuple[float, str]:
    times = []
    last_out = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True)
        assert (
            r.returncode == expected_rc
        ), f"cmd {cmd} exited {r.returncode} (expected {expected_rc}): {r.stderr}"
        times.append((time.perf_counter() - t0) * 1000.0)
        last_out = r.stdout
    return statistics.median(times), last_out


def bench_http_server(
    name: str,
    cmd: list[str],
    port: int,
    n_health: int = 1000,
    n_writes: int = 200,
    n_reads: int = 500,
) -> dict:
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_ready(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)

        t0 = time.perf_counter()
        for _ in range(n_health):
            conn.request("GET", "/healthz")
            r = conn.getresponse()
            assert r.status == 200
            r.read()
        health_rps = n_health / (time.perf_counter() - t0)

        payload = json.dumps({"name": "bench-item", "qty": 4, "price": 19.95}).encode()
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(payload)),
        }
        t0 = time.perf_counter()
        for _ in range(n_writes):
            conn.request("POST", "/api/v1/items", body=payload, headers=headers)
            r = conn.getresponse()
            assert r.status == 201
            r.read()
        write_rps = n_writes / (time.perf_counter() - t0)

        t0 = time.perf_counter()
        for i in range(n_reads):
            ep = "/api/v1/stats" if (i % 2 == 0) else "/readyz"
            conn.request("GET", ep)
            r = conn.getresponse()
            assert r.status == 200
            r.read()
        read_rps = n_reads / (time.perf_counter() - t0)

        conn.close()
        return {
            "lang": name,
            "healthz_rps": round(health_rps, 1),
            "post_items_rps": round(write_rps, 1),
            "get_stats_readyz_rps": round(read_rps, 1),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()


def bench_proxy_concurrent(
    name: str,
    up_cmd: list[str],
    up_port: int,
    px_cmd: list[str],
    px_port: int,
    workers: int = 16,
    reqs_per_worker: int = 150,
) -> dict:
    up_proc = subprocess.Popen(
        up_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    px_proc = None
    try:
        wait_ready(up_port, "/healthz")
        px_proc = subprocess.Popen(
            px_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        wait_ready(px_port, "/healthz")

        def worker_fn() -> list[float]:
            lats_us = []
            c = http.client.HTTPConnection("127.0.0.1", px_port, timeout=5.0)
            for _ in range(reqs_per_worker):
                t0 = time.perf_counter()
                c.request("GET", "/healthz")
                r = c.getresponse()
                assert r.status == 200
                r.read()
                lats_us.append((time.perf_counter() - t0) * 1_000_000.0)
            c.close()
            return lats_us

        t_start = time.perf_counter()
        all_lats = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(worker_fn) for _ in range(workers)]
            for f in futs:
                all_lats.extend(f.result())
        total_dt = time.perf_counter() - t_start
        all_lats.sort()
        n = len(all_lats)
        return {
            "lang": name,
            "concurrency": workers,
            "total_reqs": n,
            "rps": round(n / total_dt, 1),
            "p50_us": round(all_lats[n // 2], 1),
            "p95_us": round(all_lats[int(n * 0.95)], 1),
            "p99_us": round(all_lats[int(n * 0.99)], 1),
        }
    finally:
        if px_proc:
            px_proc.terminate()
            try:
                px_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                px_proc.kill()
        up_proc.terminate()
        try:
            up_proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            up_proc.kill()


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="tektite_bench_"))
    try:
        print("Building Go and Rust reference binaries...")
        go_grep = tmp / "go_grep"
        go_server = tmp / "go_server"
        go_sbe = tmp / "go_sbe"
        go_proxy = tmp / "go_proxy"
        for out_b, src in [
            (go_grep, "benches/compare/go/grep.go"),
            (go_server, "benches/compare/go/server.go"),
            (go_sbe, "benches/compare/go/sbe_decode.go"),
            (go_proxy, "benches/compare/go/proxy.go"),
        ]:
            subprocess.run(
                ["go", "build", "-o", str(out_b), str(ROOT / src)], check=True
            )

        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--manifest-path",
                str(ROOT / "benches/compare/rust/Cargo.toml"),
            ],
            check=True,
        )
        rust_bin = ROOT / "benches/compare/rust/target/release"
        tk_grep = tmp / "tk_grep"
        tk_sbe = tmp / "tk_sbe"
        subprocess.run(
            [
                str(TEKTITE_BIN),
                "build",
                "--release",
                str(ROOT / "examples/01_cli_grep.tek"),
                "-o",
                str(tk_grep),
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                str(TEKTITE_BIN),
                "build",
                "--release",
                str(ROOT / "examples/07_sbe_decoder.tek"),
                "-o",
                str(tk_sbe),
            ],
            check=True,
            capture_output=True,
        )
        results = {}

        # -------- 1. Parquet Edit (500k rows -> filter + edit -> ZSTD Parquet) --------
        in_pq = tmp / "trades_500k.parquet"
        n_rows = 500_000
        syms = ["AAPL", "NVDA", "MSFT", "GOOG", "AMZN", "META", "TSLA", "AMD"]
        pl.DataFrame(
            {
                "ts": [1_700_000_000_000 + i * 10 for i in range(n_rows)],
                "symbol": [syms[i % 8] for i in range(n_rows)],
                "px": [
                    80.0 + ((i * 37) % 120) + (i % 100) * 0.01 for i in range(n_rows)
                ],
                "qty": pl.Series(
                    [(i * 13) % 500 for i in range(n_rows)], dtype=pl.UInt32
                ),
            }
        ).write_parquet(in_pq, compression="zstd", row_group_size=100_000)
        pq_args = [
            "--min-px=100.0",
            "--px-mult=1.05",
            "--qty-add=10",
            "--rename-from=AAPL",
            "--rename-to=AAPL.US",
            "--compression=zstd",
        ]
        pq_rows = {}
        for label, cmd_fn in [
            (
                "Tektite",
                lambda out: [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/05_parquet_edit.tek"),
                    "--",
                    f"--input={in_pq}",
                    f"--output={out}",
                    *pq_args,
                ],
            ),
            (
                "Rust",
                lambda out: [
                    str(rust_bin / "rust_parquet_edit"),
                    f"--input={in_pq}",
                    f"--output={out}",
                    *pq_args,
                ],
            ),
            (
                "Python (Polars)",
                lambda out: [
                    "python3",
                    str(ROOT / "benches/compare/python/parquet_edit.py"),
                    f"--input={in_pq}",
                    f"--output={out}",
                    *pq_args,
                ],
            ),
        ]:
            out_pq = tmp / f"out_{label.split()[0].lower()}.parquet"
            med_ms, out_str = bench_cmd(cmd_fn(out_pq), runs=3)
            parsed = json.loads(out_str.strip().splitlines()[-1])
            pq_rows[label] = {
                "median_ms": round(med_ms, 2),
                "rows_out": parsed["rows_out"],
            }
        results["1_parquet_edit_500k"] = pq_rows

        # -------- 2. Parallel File Grep CLI (16 MB across 16 files) --------
        corpus = tmp / "corpus"
        corpus.mkdir()
        chunk = (
            "alpha beta gamma delta tektite fast safe columnar arrow parquet " * 160
            + "\n"
        ) * 100
        for i in range(16):
            (corpus / f"shard_{i:02d}.txt").write_text(chunk)
        grep_res = {}
        expected_lines = None
        for label, cmd in [
            ("Tektite", [str(tk_grep), "tektite", str(corpus)]),
            ("Rust", [str(rust_bin / "rust_grep"), "tektite", str(corpus)]),
            ("Go", [str(go_grep), "tektite", str(corpus)]),
            (
                "Python",
                [
                    "python3",
                    str(ROOT / "benches/compare/python/grep.py"),
                    "tektite",
                    str(corpus),
                ],
            ),
        ]:
            med_ms, out_str = bench_cmd(cmd, runs=3)
            lines = [l.strip() for l in out_str.strip().splitlines() if l.strip()]
            if expected_lines is None:
                expected_lines = lines
            else:
                assert lines == expected_lines
            grep_res[label] = {
                "median_ms": round(med_ms, 2),
                "matched_files": len(lines),
            }
        results["2_parallel_grep_16mb"] = grep_res

        # -------- 3. HTTP/1.1 + SQLite WAL Webserver --------
        web_res = []
        p_tk = free_port()
        web_res.append(
            bench_http_server(
                "Tektite (SQLite WAL)",
                [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/04_sqlite_webserver.tek"),
                    "--",
                    f"--bind=127.0.0.1:{p_tk}",
                    f"--db={tmp}/tk.sqlite",
                ],
                p_tk,
            )
        )
        p_rs = free_port()
        web_res.append(
            bench_http_server(
                "Rust (SQLite WAL)",
                [
                    str(rust_bin / "rust_server"),
                    f"--bind=127.0.0.1:{p_rs}",
                    f"--db={tmp}/rs.sqlite",
                ],
                p_rs,
            )
        )
        p_go = free_port()
        web_res.append(
            bench_http_server(
                "Go (in-memory)", [str(go_server), f"--bind=127.0.0.1:{p_go}"], p_go
            )
        )
        results["3_http_sqlite_server"] = web_res

        # -------- 4. Zero-Copy FIX SBE Market Data Decoder (2,000,000 frames = 64 MB) --------
        sbe_file = tmp / "mdp3_2m.sbe"
        subprocess.run(
            [
                str(TEKTITE_BIN),
                "run",
                str(ROOT / "examples/07_sbe_decoder.tek"),
                "--",
                f"--input={sbe_file}",
                "--generate-frames=2000000",
            ],
            check=True,
            capture_output=True,
        )
        sbe_res = {}
        expected_qty = None
        for label, cmd in [
            ("Tektite", [str(tk_sbe), f"--input={sbe_file}"]),
            ("Rust", [str(rust_bin / "rust_sbe_decode"), str(sbe_file)]),
            ("Go", [str(go_sbe), str(sbe_file)]),
            (
                "Python (struct)",
                [
                    "python3",
                    str(ROOT / "benches/compare/python/sbe_decode.py"),
                    str(sbe_file),
                ],
            ),
        ]:
            med_ms, out_str = bench_cmd(cmd, runs=3)
            parsed = json.loads(out_str.strip().splitlines()[-1])
            if expected_qty is None:
                expected_qty = (parsed["total_qty"], parsed["checksum"])
            else:
                assert (
                    parsed["total_qty"],
                    parsed["checksum"],
                ) == expected_qty, f"SBE mismatch for {label}: {parsed}"
            sbe_res[label] = {
                "median_ms": round(med_ms, 2),
                "mframes_per_sec": round((2.0 / (med_ms / 1000.0)), 1),
            }
        results["4_sbe_wire_decode_2m_frames"] = sbe_res

        # -------- 5. .jsonl.zst Log-to-Parquet Streaming ETL (200,000 lines) --------
        log_zst = tmp / "access_200k.jsonl.zst"
        subprocess.run(
            [
                str(TEKTITE_BIN),
                "run",
                str(ROOT / "examples/08_log_etl.tek"),
                "--",
                "--generate-rows=200000",
                f"--output={log_zst}",
            ],
            check=True,
            capture_output=True,
        )
        etl_res = {}
        for label, cmd_fn in [
            (
                "Tektite",
                lambda out: [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/08_log_etl.tek"),
                    "--",
                    f"--input={log_zst}",
                    f"--output={out}",
                    "--min-status=200",
                    "--path-regex=^/api/",
                ],
            ),
            (
                "Rust",
                lambda out: [
                    str(rust_bin / "rust_log_etl"),
                    str(log_zst),
                    str(out),
                    "200",
                    "^/api/",
                ],
            ),
            (
                "Python (Polars)",
                lambda out: [
                    "python3",
                    str(ROOT / "benches/compare/python/log_etl.py"),
                    str(log_zst),
                    str(out),
                    "200",
                    "^/api/",
                ],
            ),
        ]:
            out_etl = tmp / f"etl_{label.split()[0].lower()}.parquet"
            med_ms, out_str = bench_cmd(cmd_fn(out_etl), runs=3)
            parsed = json.loads(out_str.strip().splitlines()[-1])
            etl_res[label] = {
                "median_ms": round(med_ms, 2),
                "lines_matched": parsed["lines_matched"],
            }
        results["5_jsonl_zst_log_etl_200k"] = etl_res

        # -------- 6. High-Concurrency Keep-Alive Reverse Proxy + Rate Limiter (16 clients x 150 reqs) --------
        px_res = []
        up_tk, px_tk = free_port(), free_port()
        px_res.append(
            bench_proxy_concurrent(
                "Tektite Proxy",
                [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/04_sqlite_webserver.tek"),
                    "--",
                    f"--bind=127.0.0.1:{up_tk}",
                    f"--db={tmp}/up_tk.sqlite",
                ],
                up_tk,
                [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/09_reverse_proxy.tek"),
                    "--",
                    f"--bind=127.0.0.1:{px_tk}",
                    f"--upstream=127.0.0.1:{up_tk}",
                    "--rate-limit=1000000",
                ],
                px_tk,
            )
        )
        up_rs, px_rs = free_port(), free_port()
        px_res.append(
            bench_proxy_concurrent(
                "Rust Proxy",
                [
                    str(rust_bin / "rust_server"),
                    f"--bind=127.0.0.1:{up_rs}",
                    f"--db={tmp}/up_rs.sqlite",
                ],
                up_rs,
                [
                    str(rust_bin / "rust_proxy"),
                    f"127.0.0.1:{px_rs}",
                    f"127.0.0.1:{up_rs}",
                ],
                px_rs,
            )
        )
        up_go, px_go = free_port(), free_port()
        px_res.append(
            bench_proxy_concurrent(
                "Go ReverseProxy",
                [str(go_server), f"--bind=127.0.0.1:{up_go}"],
                up_go,
                [str(go_proxy), f"127.0.0.1:{px_go}", f"127.0.0.1:{up_go}"],
                px_go,
            )
        )
        results["6_concurrent_reverse_proxy_16c"] = px_res

        # -------- 7. SQLite <-> Parquet Bi-Directional Sync & Hash-Join (500k fact x SQLite dims) --------
        join_res = {}
        for label, key in [
            ("Tektite", "tk"),
            ("Rust", "rs"),
            ("Python (Polars+sqlite3)", "py"),
        ]:
            db_p = tmp / f"dim_{key}.sqlite"
            out_j = tmp / f"sectors_{key}.parquet"
            subprocess.run(
                [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/10_sqlite_parquet_join.tek"),
                    "--",
                    f"--db={db_p}",
                    "--seed-dims",
                ],
                check=True,
                capture_output=True,
            )
            if key == "tk":
                cmd = [
                    str(TEKTITE_BIN),
                    "run",
                    str(ROOT / "examples/10_sqlite_parquet_join.tek"),
                    "--",
                    f"--trades={in_pq}",
                    f"--db={db_p}",
                    f"--output={out_j}",
                ]
            elif key == "rs":
                cmd = [
                    str(rust_bin / "rust_join_sync"),
                    str(in_pq),
                    str(db_p),
                    str(out_j),
                ]
            else:
                cmd = [
                    "python3",
                    str(ROOT / "benches/compare/python/join_sync.py"),
                    str(in_pq),
                    str(db_p),
                    str(out_j),
                ]
            med_ms, out_str = bench_cmd(cmd, runs=3)
            parsed = json.loads(out_str.strip().splitlines()[-1])
            assert (
                parsed["sectors_out"] == 4
            ), f"{label} expected 4 sectors_out, got {parsed}"
            join_res[label] = {
                "median_ms": round(med_ms, 2),
                "sectors_out": parsed["sectors_out"],
            }
        results["7_sqlite_parquet_join_500k"] = join_res

        # -------- 8. Warm Script Startup & Incremental Edit-Check Latency --------
        # Warm up Tektite BLAKE3 shebang cache once
        subprocess.run(
            [str(TEKTITE_BIN), "run", str(ROOT / "examples/11_startup_script.tek")],
            capture_output=True,
        )
        tk_warm_ms, _ = bench_cmd(
            [str(TEKTITE_BIN), "run", str(ROOT / "examples/11_startup_script.tek")],
            runs=5,
            expected_rc=129,
        )
        py_start_ms, _ = bench_cmd(
            ["python3", str(ROOT / "benches/compare/python/startup.py")],
            runs=5,
            expected_rc=129,
        )
        # Note: `go run` wraps any non-zero child exit status (129) into exit code 1.
        go_run_ms, _ = bench_cmd(
            ["go", "run", str(ROOT / "benches/compare/go/startup.go")],
            runs=3,
            expected_rc=1,
        )

        # Incremental check: warm `tektite check` vs warm `cargo check`
        cas_f = tmp / "startup.cas"
        subprocess.run(
            [
                str(TEKTITE_BIN),
                "check",
                str(ROOT / "examples/01_cli_grep.tek"),
                f"--cache={cas_f}",
            ],
            check=True,
            capture_output=True,
        )
        tk_chk_ms, _ = bench_cmd(
            [
                str(TEKTITE_BIN),
                "check",
                str(ROOT / "examples/01_cli_grep.tek"),
                f"--cache={cas_f}",
            ],
            runs=5,
        )
        cargo_chk_ms, _ = bench_cmd(
            [
                "cargo",
                "check",
                "--manifest-path",
                str(ROOT / "benches/compare/rust/Cargo.toml"),
            ],
            runs=3,
        )

        # Standalone AOT binary size: Tektite vs Go
        aot_bin = tmp / "startup_bin"
        go_startup_bin = tmp / "go_startup_bin"
        subprocess.run(
            [
                str(TEKTITE_BIN),
                "build",
                "--release",
                str(ROOT / "examples/11_startup_script.tek"),
                "-o",
                str(aot_bin),
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "go",
                "build",
                "-o",
                str(go_startup_bin),
                str(ROOT / "benches/compare/go/startup.go"),
            ],
            check=True,
            capture_output=True,
        )
        tk_aot_ms, _ = bench_cmd([str(aot_bin)], runs=5, expected_rc=129)
        go_aot_ms, _ = bench_cmd([str(go_startup_bin)], runs=5, expected_rc=129)
        results["8_dx_startup_and_incremental"] = {
            "warm_script_tektite_ms": round(tk_warm_ms, 2),
            "warm_script_python_ms": round(py_start_ms, 2),
            "go_run_ms": round(go_run_ms, 2),
            "aot_startup_tektite_ms": round(tk_aot_ms, 2),
            "aot_startup_go_ms": round(go_aot_ms, 2),
            "incremental_tektite_check_ms": round(tk_chk_ms, 2),
            "incremental_cargo_check_ms": round(cargo_chk_ms, 2),
            "tektite_minimal_binary_kb": round(aot_bin.stat().st_size / 1024.0, 1),
            "go_minimal_binary_kb": round(go_startup_bin.stat().st_size / 1024.0, 1),
        }

        print("\n=== FULL 8-WORKLOAD BENCHMARK RESULTS (JSON) ===")
        print(json.dumps(results, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
