#!/usr/bin/env python3
"""Cross-language benchmark suite for Tektite's new superpowers:
1. Direct stdlib MIR -> native AOT binary (`26_direct_stdlib_native.tek`)
2. SIMD Vector & Hybrid Search (`28_vec_hybrid_search.tek`: 50k x 128-dim, 20 queries) vs Rust & Python
3. Plan 9 / Unix Parallel SIMD Pipeline (`25_plan9_unix_toolkit.tek`: 1M lines / 52.8 MB) vs Go & Python
4. Distributed Cluster Simulator (`tektite sim`), TLA+ `tektite verify`, & `wasm32-wasip2` emit
"""

import json
import math
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEK = ROOT / "target/release/tektite"


def median_ms(fn, runs=5):
    fn()  # warmup
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        res = fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(times), res


def run_cmd(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)


def bench_vec_search(tmp: Path):
    print(
        "\n=== Superpower B: SIMD Vector Hybrid Search (50,000 x 128-dim, top-10, 20 queries, tag='code') ==="
    )
    tek_bin = tmp / "vec_search_tek"
    run_cmd(
        [
            str(TEK),
            "build",
            "--release",
            str(ROOT / "examples/28_vec_hybrid_search.tek"),
            "-o",
            str(tek_bin),
        ]
    )

    # Tektite Exact (parallel 8-wide FMA)
    out_exact = json.loads(
        run_cmd(
            [
                str(tek_bin),
                "--count=50000",
                "--dim=128",
                "--top-k=10",
                "--queries=20",
                "--tag=code",
            ]
        ).stdout
    )
    # Tektite IVF-Flat (64 lists, 8 probes)
    out_ivf = json.loads(
        run_cmd(
            [
                str(tek_bin),
                "--count=50000",
                "--dim=128",
                "--top-k=10",
                "--queries=20",
                "--tag=code",
                "--ivf",
            ]
        ).stdout
    )

    # Idiomatic single-threaded Rust baseline (`rustc -C opt-level=3`)
    rust_src = tmp / "vec_rs.rs"
    rust_bin = tmp / "vec_rs"
    rust_src.write_text(r"""use std::time::Instant;
fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}
fn norm(v: &mut [f32]) {
    let n = dot(v, v).sqrt();
    if n > 0.0 { for x in v.iter_mut() { *x /= n; } }
}
fn main() {
    let count = 50_000usize;
    let dim = 128usize;
    let tags = ["docs", "code", "logs", "metrics"];
    let mut vecs: Vec<(u64, &str, Vec<f32>)> = Vec::with_capacity(count + 1);
    for i in 0..count {
        let mut s = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517C_C1B7_2722_0A95;
        let mut v = vec![0.0f32; dim];
        for x in &mut v {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *x = (((s >> 40) as f32) / 16_777_216.0) - 0.5;
        }
        norm(&mut v);
        vecs.push((i as u64, tags[i % 4], v));
    }
    let mut target = vec![0.25f32; dim];
    norm(&mut target);
    vecs.push((999_999, "code", target.clone()));
    let t0 = Instant::now();
    let mut top1 = 0u64;
    for _ in 0..20 {
        let mut scored: Vec<(u64, f32)> = vecs.iter()
            .filter(|(_, t, _)| *t == "code")
            .map(|(id, _, v)| (*id, dot(&target, v)))
            .collect();
        scored.sort_unstable_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
        top1 = scored[0].0;
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"search_total_ms\":{:.2},\"per_query_ms\":{:.3},\"top1_id\":{}}}", ms, ms / 20.0, top1);
}
""")
    run_cmd(["rustc", "-C", "opt-level=3", str(rust_src), "-o", str(rust_bin)])
    rust_out = json.loads(run_cmd([str(rust_bin)]).stdout)

    # Python baseline (1 query scaled x20 so it finishes fast, or numpy if available)
    py_out = None
    try:
        import numpy as np  # type: ignore

        rng = np.random.default_rng(42)
        mat = rng.standard_normal((50_000, 128), dtype=np.float32)
        mat /= np.linalg.norm(mat, axis=1, keepdims=True)
        mask = (np.arange(50_000) % 4) == 1
        q = np.full(128, 0.25, dtype=np.float32)
        q /= np.linalg.norm(q)
        t0 = time.perf_counter()
        for _ in range(20):
            sub = mat[mask]
            scores = sub @ q
            _ = np.argpartition(scores, -10)[-10:]
        np_ms = (time.perf_counter() - t0) * 1000.0
        py_out = {
            "engine": "Python (NumPy)",
            "search_total_ms": round(np_ms, 2),
            "per_query_ms": round(np_ms / 20.0, 3),
        }
    except Exception:
        # Pure Python (1 query on 12,500 filtered vectors x 20)
        q = [1.0 / math.sqrt(128)] * 128
        vecs = [q] * 12500
        t0 = time.perf_counter()
        scores = [sum(a * b for a, b in zip(q, v)) for v in vecs]
        scores.sort(reverse=True)
        one_ms = (time.perf_counter() - t0) * 1000.0
        py_out = {
            "engine": "Python (pure, 20q est)",
            "search_total_ms": round(one_ms * 20, 2),
            "per_query_ms": round(one_ms, 3),
        }

    print(
        f"  Tektite Exact (8-wide FMA + Rayon): {out_exact['search_total_ms']:7.2f} ms total ({out_exact['per_query_ms']:.3f} ms/q) [top1={out_exact['top1_id']}]"
    )
    print(
        f"  Tektite IVF-Flat (64 lists, p=8):   {out_ivf['search_total_ms']:7.2f} ms total ({out_ivf['per_query_ms']:.3f} ms/q) [top1={out_ivf['top1_id']}]"
    )
    print(
        f"  Rust idiomatic (rustc -O3):         {rust_out['search_total_ms']:7.2f} ms total ({rust_out['per_query_ms']:.3f} ms/q) [top1={rust_out['top1_id']}]"
    )
    print(
        f"  {py_out['engine']:35s} {py_out['search_total_ms']:7.2f} ms total ({py_out['per_query_ms']:.3f} ms/q)"
    )


def bench_plan9_pipeline(tmp: Path):
    print(
        "\n=== Superpower C: Plan 9 / Unix Parallel SIMD Pipeline (1M lines / 52.8 MB, multi-literal grep + BLAKE3) ==="
    )
    tek_bin = tmp / "p9_toolkit_tek"
    run_cmd(
        [
            str(TEK),
            "build",
            "--release",
            str(ROOT / "examples/25_plan9_unix_toolkit.tek"),
            "-o",
            str(tek_bin),
        ]
    )
    out = json.loads(
        run_cmd([str(tek_bin), "--service=bench-p9", "--pipe-lines=1000000"]).stdout
    )
    pipe = out["pipe"]
    print(
        f"  Tektite UnixPipeline (AOT): {pipe['pipe_ms']:6.2f} ms ({pipe['throughput_gb_s']:.2f} GB/s, {pipe['matched_lines']} matches)"
    )

    # Python equivalent on identical 1M-line corpus
    buf = "".join(
        f"seq={i} level={'ERROR' if i % 10 == 0 else ('CRITICAL' if i % 25 == 0 else 'INFO')} svc=bench-p9 latency_us={i % 500}\n"
        for i in range(1_000_000)
    ).encode()
    import hashlib

    t0 = time.perf_counter()
    matched = [
        ln for ln in buf.splitlines(True) if (b"ERROR" in ln or b"CRITICAL" in ln)
    ]
    _ = hashlib.blake2b(b"".join(matched), digest_size=32).hexdigest()
    py_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"  Python (bytes split + blake2b): {py_ms:6.2f} ms ({(len(buf)/1e9)/(py_ms/1000):.2f} GB/s, {len(matched)} matches) -> Tektite {py_ms / max(pipe['pipe_ms'], 0.01):.1f}x faster"
    )


def bench_direct_stdlib_wasm_sim_verify(tmp: Path):
    print(
        "\n=== Superpowers A, D, E: Direct Stdlib AOT, WASM Emit, Cluster Sim, & TLA+ Verify ==="
    )
    # 1. Direct stdlib MIR -> native AOT binary (`26_direct_stdlib_native.tek`)
    bin26 = tmp / "direct_26"
    t0 = time.perf_counter()
    run_cmd(
        [
            str(TEK),
            "build",
            "--release",
            str(ROOT / "examples/26_direct_stdlib_native.tek"),
            "-o",
            str(bin26),
        ]
    )
    bld26_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    r26 = subprocess.run([str(bin26)], check=False)
    run26_ms = (time.perf_counter() - t0) * 1000.0
    assert r26.returncode == 5, f"expected rc=5, got {r26.returncode}"
    print(
        f"  26_direct_stdlib_native (pure .tek -> AOT ELF): build={bld26_ms:.1f}ms, exec={run26_ms:.2f}ms, rc={r26.returncode}"
    )

    # 2. WASM32-WASIP2 emit
    wasm_out = tmp / "ex27.wasm"
    t0 = time.perf_counter()
    run_cmd(
        [
            str(TEK),
            "build",
            "--target",
            "wasm32-wasip2",
            str(ROOT / "examples/27_grpc_vec_cluster_verify.tek"),
            "-o",
            str(wasm_out),
        ]
    )
    wasm_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"  wasm32-wasip2 emit (27_grpc_vec_cluster_verify.tek): {wasm_ms:.2f}ms, size={wasm_out.stat().st_size} bytes"
    )

    # 3. Distributed Cluster Simulator (5 nodes, 5000 steps)
    sim_out = json.loads(
        run_cmd(
            [str(TEK), "sim", "--nodes=5", "--steps=5000", "--seed=42", "--json"]
        ).stdout
    )
    rep = sim_out["report"]
    print(
        f"  tektite sim (5 nodes, 5000 steps): {sim_out['elapsed_ms']:.2f}ms, committed={rep['committed_writes']}, pkts={rep['packets_sent']}, linearizable={rep['linearizable']}"
    )

    # 4. Formal Verification (TLA+ export + BFS)
    t0 = time.perf_counter()
    ver_out = json.loads(
        run_cmd(
            [
                str(TEK),
                "verify",
                str(ROOT / "examples/27_grpc_vec_cluster_verify.tek"),
                "--json",
            ]
        ).stdout
    )
    ver_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"  tektite verify (TLA+ + BFS): {ver_ms:.2f}ms, states={ver_out['states_explored']}, invariants={ver_out['invariants_checked']}, verified={ver_out['verified']}"
    )


def main():
    if not TEK.exists():
        raise SystemExit(f"missing release binary: {TEK}")
    with tempfile.TemporaryDirectory(prefix="tk_super_") as td:
        tmp = Path(td)
        bench_vec_search(tmp)
        bench_plan9_pipeline(tmp)
        bench_direct_stdlib_wasm_sim_verify(tmp)


if __name__ == "__main__":
    main()
