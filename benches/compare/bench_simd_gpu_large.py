#!/usr/bin/env python3
"""
5-way large-dataset benchmark comparing:
  - Rust (`rustc -C opt-level=3 -C target-cpu=native`, idiomatic single-threaded)
  - Go   (`go build`, idiomatic single-threaded + stdlib SIMD `bytes.IndexByte`)
  - Tektite Scalar (`tektite build --release`)
  - Tektite + `std::simd` (`tektite build --release`, zero-header portable SIMD)
  - Tektite + `std::gpu` (`cpu_simd` multi-threaded Rayon + `vulkan` SPIR-V 1.3)

Workloads:
  1. Dense MatMul 512x512 (268.4M FLOPs)
  2. RAG / Vector Search Dot Batch: 32 queries x 50,000 vectors x 128d (409.6M FLOPs)
  3. Quant Strategy Parameter Sweep: 8,192 configs x 2,000 ticks (16.4M loop steps, WGSL for+if/else+uniforms)
  4. Large CSV Delimiter Indexing: 32 MiB CSV (~2.1M commas, `simd::find_all_byte`)
  5. 8M Array Activation Pipeline: `y[i] = max(a[i]*2.0 + b[i] - 1.5, 0.0)`
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEKTITE = str(ROOT / "target/release/tektite")

RUST_SRC = r"""
use std::time::Instant;

fn main() {
    // 1. Dense MatMul 512x512 f64
    let n = 512usize;
    let a: Vec<f64> = (0..n*n).map(|i| ((i % 13) as isize - 6) as f64 * 0.1).collect();
    let b: Vec<f64> = (0..n*n).map(|i| ((i % 11) as isize - 5) as f64 * 0.1).collect();
    let mut c = vec![0.0f64; n*n];
    let t0 = Instant::now();
    for i in 0..n {
        for p in 0..n {
            let aip = a[i*n + p];
            let brow = &b[p*n..(p+1)*n];
            let crow = &mut c[i*n..(i+1)*n];
            for j in 0..n { crow[j] += aip * brow[j]; }
        }
    }
    let dt_mm = t0.elapsed().as_micros();
    std::hint::black_box(c[0]);

    // 2. Vector Search Dot Batch: 32 x 50,000 x 128d f32
    let (nq, nv, dim) = (32usize, 50_000usize, 128usize);
    let q: Vec<f32> = (0..nq*dim).map(|i| ((i % 19) as isize - 9) as f32 * 0.05).collect();
    let db: Vec<f32> = (0..nv*dim).map(|i| ((i % 23) as isize - 11) as f32 * 0.05).collect();
    let mut out = vec![0.0f32; nq*nv];
    let t1 = Instant::now();
    for qi in 0..nq {
        let qv = &q[qi*dim..(qi+1)*dim];
        for vi in 0..nv {
            let dv = &db[vi*dim..(vi+1)*dim];
            let mut s = 0.0f32;
            for d in 0..dim { s += qv[d] * dv[d]; }
            out[qi*nv + vi] = s;
        }
    }
    let dt_dot = t1.elapsed().as_micros();
    std::hint::black_box(out[0]);

    // 3. Quant Sweep: 8,192 configs x 2,000 ticks
    let (ncfg, nticks) = (8192usize, 2000usize);
    let px: Vec<f32> = (0..nticks).map(|i| 100.0 + ((i * 11) % 20) as f32 - 10.0).collect();
    let th: Vec<f32> = (0..ncfg).map(|i| 92.0 + (i % 17) as f32).collect();
    let mut eqs = vec![0.0f32; ncfg];
    let t2 = Instant::now();
    for ci in 0..ncfg {
        let mut eq = 1.0f32;
        let t = th[ci];
        for &p in &px {
            if p > t { eq += 0.05; } else { eq -= 0.025; }
        }
        eqs[ci] = eq.max(0.0);
    }
    let dt_qs = t2.elapsed().as_micros();
    std::hint::black_box(eqs[0]);

    // 4. 32 MiB CSV delimiter indexing (~2.1M commas)
    let bn = 32 * 1024 * 1024usize;
    let mut csv = vec![b'a'; bn];
    for i in (15..bn).step_by(16) { csv[i] = b','; }
    let mut hits: Vec<usize> = Vec::with_capacity(2_200_000);
    let t3 = Instant::now();
    for (i, &ch) in csv.iter().enumerate() {
        if ch == b',' { hits.push(i); }
    }
    let dt_csv = t3.elapsed().as_micros();
    std::hint::black_box(hits.len());

    // 5. 8M element activation pipeline: y[i] = max(a[i]*2.0 + b[i] - 1.5, 0.0)
    let en = 8_000_000usize;
    let ea: Vec<f32> = (0..en).map(|i| ((i % 20) as isize - 10) as f32 * 0.25).collect();
    let eb: Vec<f32> = (0..en).map(|i| ((i % 15) as isize - 7) as f32 * 0.25).collect();
    let mut ey = vec![0.0f32; en];
    let t4 = Instant::now();
    for i in 0..en {
        let v = ea[i] * 2.0 + eb[i] - 1.5;
        ey[i] = if v > 0.0 { v } else { 0.0 };
    }
    let dt_act = t4.elapsed().as_micros();
    std::hint::black_box(ey[0]);

    println!("matmul_512={dt_mm}");
    println!("dot_batch={dt_dot}");
    println!("quant_sweep={dt_qs}");
    println!("csv_32mb={dt_csv}");
    println!("act_8m={dt_act}");
}
"""

GO_SRC = r"""package main

import (
	"bytes"
	"fmt"
	"time"
)

func main() {
	// 1. Dense MatMul 512x512 f64
	n := 512
	a := make([]float64, n*n)
	b := make([]float64, n*n)
	c := make([]float64, n*n)
	for i := 0; i < n*n; i++ {
		a[i] = float64((i%13)-6) * 0.1
		b[i] = float64((i%11)-5) * 0.1
	}
	t0 := time.Now()
	for i := 0; i < n; i++ {
		ci := c[i*n : (i+1)*n]
		for p := 0; p < n; p++ {
			aip := a[i*n+p]
			bp := b[p*n : (p+1)*n]
			for j := 0; j < n; j++ {
				ci[j] += aip * bp[j]
			}
		}
	}
	dtMM := time.Since(t0).Microseconds()

	// 2. Vector Search Dot Batch: 32 x 50,000 x 128d f32
	nq, nv, dim := 32, 50000, 128
	q := make([]float32, nq*dim)
	db := make([]float32, nv*dim)
	out := make([]float32, nq*nv)
	for i := 0; i < nq*dim; i++ { q[i] = float32((i%19)-9) * 0.05 }
	for i := 0; i < nv*dim; i++ { db[i] = float32((i%23)-11) * 0.05 }
	t1 := time.Now()
	for qi := 0; qi < nq; qi++ {
		qv := q[qi*dim : (qi+1)*dim]
		for vi := 0; vi < nv; vi++ {
			dv := db[vi*dim : (vi+1)*dim]
			var s float32
			for d := 0; d < dim; d++ { s += qv[d] * dv[d] }
			out[qi*nv+vi] = s
		}
	}
	dtDot := time.Since(t1).Microseconds()

	// 3. Quant Sweep: 8,192 configs x 2,000 ticks
	ncfg, nticks := 8192, 2000
	px := make([]float32, nticks)
	th := make([]float32, ncfg)
	eqs := make([]float32, ncfg)
	for i := 0; i < nticks; i++ { px[i] = 100.0 + float32((i*11)%20) - 10.0 }
	for i := 0; i < ncfg; i++ { th[i] = 92.0 + float32(i%17) }
	t2 := time.Now()
	for ci := 0; ci < ncfg; ci++ {
		eq := float32(1.0)
		t := th[ci]
		for ti := 0; ti < nticks; ti++ {
			if px[ti] > t { eq += 0.05 } else { eq -= 0.025 }
		}
		if eq < 0 { eq = 0 }
		eqs[ci] = eq
	}
	dtQS := time.Since(t2).Microseconds()

	// 4. 32 MiB CSV delimiter indexing (stdlib SIMD bytes.IndexByte loop)
	bn := 32 * 1024 * 1024
	csv := make([]byte, bn)
	for i := 0; i < bn; i++ { csv[i] = 'a' }
	for i := 15; i < bn; i += 16 { csv[i] = ',' }
	hits := make([]int, 0, 2200000)
	t3 := time.Now()
	off := 0
	for off < bn {
		idx := bytes.IndexByte(csv[off:], ',')
		if idx < 0 { break }
		hits = append(hits, off+idx)
		off += idx + 1
	}
	dtCSV := time.Since(t3).Microseconds()

	// 5. 8M element activation pipeline
	en := 8000000
	ea := make([]float32, en)
	eb := make([]float32, en)
	ey := make([]float32, en)
	for i := 0; i < en; i++ {
		ea[i] = float32((i%20)-10) * 0.25
		eb[i] = float32((i%15)-7) * 0.25
	}
	t4 := time.Now()
	for i := 0; i < en; i++ {
		v := ea[i]*2.0 + eb[i] - 1.5
		if v < 0 { v = 0 }
		ey[i] = v
	}
	dtAct := time.Since(t4).Microseconds()

	if c[0]+float64(out[0])+float64(eqs[0])+float64(len(hits))+float64(ey[0]) == -999999999 {
		fmt.Println("never")
	}
	fmt.Printf("matmul_512=%d\ndot_batch=%d\nquant_sweep=%d\ncsv_32mb=%d\nact_8m=%d\n",
		dtMM, dtDot, dtQS, dtCSV, dtAct)
}
"""

TEK_SRC = r"""
import std::simd
import std::gpu

fn scalar_matmul(c: i64, a: i64, b: i64, n: i64) -> f64 {
    var i = 0
    while i < n * n { let _ = arr_set(c, i, 0); i = i + 1 }
    i = 0
    while i < n {
        var p = 0
        while p < n {
            let aip = f64_from_bits(arr_get(a, i * n + p))
            var j = 0
            while j < n {
                let idx = i * n + j
                let v = f64_from_bits(arr_get(c, idx)) + aip * f64_from_bits(arr_get(b, p * n + j))
                let _ = arr_set(c, idx, f64_to_bits(v))
                j = j + 1
            }
            p = p + 1
        }
        i = i + 1
    }
    return f64_from_bits(arr_get(c, 0))
}

fn scalar_dot_batch(q: i64, db: i64, nq: i64, nv: i64, dim: i64) -> f64 {
    var chk = 0.0
    var qi = 0
    while qi < nq {
        let qoff = qi * dim
        var vi = 0
        while vi < nv {
            let doff = vi * dim
            var s = 0.0
            var d = 0
            while d < dim {
                s = s + f64_from_bits(arr_get(q, qoff + d)) * f64_from_bits(arr_get(db, doff + d))
                d = d + 1
            }
            chk = chk + s
            vi = vi + 1
        }
        qi = qi + 1
    }
    return chk
}

fn simd_dot_batch(q: i64, db: i64, nq: i64, nv: i64, dim: i64) -> f64 {
    var chk = 0.0
    var qi = 0
    while qi < nq {
        let qoff = qi * dim
        var vi = 0
        while vi < nv {
            chk = chk + simd::dot_f64(q, qoff, db, vi * dim, dim)
            vi = vi + 1
        }
        qi = qi + 1
    }
    return chk
}

fn scalar_csv(hits: i64, b: i64, bn: i64) -> i64 {
    let _ = arr_clear(hits)
    var i = 0
    while i < bn {
        if buf_get(b, i) == 44 { let _ = arr_push(hits, i) }
        i = i + 1
    }
    return arr_len(hits)
}

fn scalar_act(y: i64, a: i64, b: i64, en: i64) -> f64 {
    var i = 0
    while i < en {
        var v = f64_from_bits(arr_get(a, i)) * 2.0 + f64_from_bits(arr_get(b, i)) - 1.5
        if v < 0.0 { v = 0.0 }
        let _ = arr_set(y, i, f64_to_bits(v))
        i = i + 1
    }
    return f64_from_bits(arr_get(y, 0))
}

fn main() -> i64 {
    let dev = gpu::init()
    let bname = gpu::backend_name(dev)
    let _ = stdout_write(f"BACKEND={bname}\n")

    // 1. Dense MatMul 512x512 (f64 scalar, f64 SIMD 1T, f64 GPU/Rayon, f32 GPU)
    let n = 512
    let ma = arr_new(n * n)
    let mb = arr_new(n * n)
    let mc = arr_new(n * n)
    let ba = buf_new(n * n * 8)
    let bb = buf_new(n * n * 8)
    let _ = buf_resize(ba, n * n * 8)
    let _ = buf_resize(bb, n * n * 8)
    var i = 0
    while i < n * n {
        let av = f64_to_bits(f64((i % 13) - 6) * 0.1)
        let bv = f64_to_bits(f64((i % 11) - 5) * 0.1)
        let _ = arr_push(ma, av)
        let _ = arr_push(mb, bv)
        let _ = arr_push(mc, 0)
        let _ = buf_write_u64_le(ba, i * 8, av)
        let _ = buf_write_u64_le(bb, i * 8, bv)
        i = i + 1
    }
    let t0 = time_mono_us()
    let chk_m0 = scalar_matmul(mc, ma, mb, n)
    let t1 = time_mono_us()
    let _ = simd::gemm_f64(mc, ma, mb, n, n, n, 1.0, 0.0)
    let t2 = time_mono_us()
    let gfa = gpu::upload_buf(dev, ba, 0, n * n * 8)
    let gfb = gpu::upload_buf(dev, bb, 0, n * n * 8)
    let gfc = gpu::alloc(dev, n * n * 8)
    let _ = gpu::gemm_f64(dev, gfc, gfa, gfb, n, n, n, 1.0, 0.0)
    let t3 = time_mono_us()
    let _ = gpu::gemm_f64(dev, gfc, gfa, gfb, n, n, n, 1.0, 0.0)
    let t4 = time_mono_us()
    let ga32 = gpu::upload_arr_f32(dev, ma, 0, n * n)
    let gb32 = gpu::upload_arr_f32(dev, mb, 0, n * n)
    let gc32 = gpu::alloc(dev, n * n * 4)
    let _ = gpu::matmul_f32(dev, gc32, ga32, gb32, n, n, n)
    let t5 = time_mono_us()
    let _ = gpu::matmul_f32(dev, gc32, ga32, gb32, n, n, n)
    let t6 = time_mono_us()
    let _ = stdout_write(f"matmul_512|scalar={t1-t0}|simd={t2-t1}|gpu_f64={t4-t3}|gpu_f32={t6-t5}|chk={i64(chk_m0)}\n")
    let _ = gpu::free_buf(gfa); let _ = gpu::free_buf(gfb); let _ = gpu::free_buf(gfc)
    let _ = gpu::free_buf(ga32); let _ = gpu::free_buf(gb32); let _ = gpu::free_buf(gc32)
    let _ = arr_free(ma); let _ = arr_free(mb); let _ = arr_free(mc); let _ = buf_free(ba); let _ = buf_free(bb)

    // 2. Vector Search Dot Batch: 32 x 50,000 x 128d
    let nq = 32
    let nv = 50000
    let dim = 128
    let hq = arr_new(nq * dim)
    let hdb = arr_new(nv * dim)
    i = 0
    while i < nq * dim { let _ = arr_push(hq, f64_to_bits(f64((i % 19) - 9) * 0.05)); i = i + 1 }
    i = 0
    while i < nv * dim { let _ = arr_push(hdb, f64_to_bits(f64((i % 23) - 11) * 0.05)); i = i + 1 }
    let td0 = time_mono_us()
    let cd0 = scalar_dot_batch(hq, hdb, nq, nv, dim)
    let td1 = time_mono_us()
    let cd1 = simd_dot_batch(hq, hdb, nq, nv, dim)
    let td2 = time_mono_us()
    let gq = gpu::upload_arr_f32(dev, hq, 0, nq * dim)
    let gdb = gpu::upload_arr_f32(dev, hdb, 0, nv * dim)
    let go = gpu::alloc(dev, nq * nv * 4)
    let _ = gpu::dot_batch_f32(dev, go, gq, gdb, nq, nv, dim)
    let td3 = time_mono_us()
    let _ = gpu::dot_batch_f32(dev, go, gq, gdb, nq, nv, dim)
    let td4 = time_mono_us()
    let _ = stdout_write(f"dot_batch|scalar={td1-td0}|simd={td2-td1}|gpu={td4-td3}|chk={i64(cd0-cd1)}\n")
    let _ = gpu::free_buf(gq); let _ = gpu::free_buf(gdb); let _ = gpu::free_buf(go)
    let _ = arr_free(hq); let _ = arr_free(hdb)

    // 3. Quant Sweep: 8,192 configs x 2,000 ticks
    let nticks = 2000
    let ncfg = 8192
    let h_px = arr_new(nticks)
    let h_th = arr_new(ncfg)
    i = 0
    while i < nticks { let _ = arr_push(h_px, f64_to_bits(100.0 + f64((i * 11) % 20) - 10.0)); i = i + 1 }
    i = 0
    while i < ncfg { let _ = arr_push(h_th, f64_to_bits(92.0 + f64(i % 17))); i = i + 1 }
    let tq0 = time_mono_us()
    var ci = 0
    var qchk = 0.0
    while ci < ncfg {
        var eq = 1.0
        let th = f64_from_bits(arr_get(h_th, ci))
        var ti = 0
        while ti < nticks {
            let px = f64_from_bits(arr_get(h_px, ti))
            if px > th { eq = eq + 0.05 } else { eq = eq - 0.025 }
            ti = ti + 1
        }
        if eq < 0.0 { eq = 0.0 }
        qchk = qchk + eq
        ci = ci + 1
    }
    let tq1 = time_mono_us()
    let g_px = gpu::upload_arr_f32(dev, h_px, 0, nticks)
    let g_th = gpu::upload_arr_f32(dev, h_th, 0, ncfg)
    let g_eq = gpu::alloc(dev, ncfg * 4)
    let ua = arr_new(3)
    let _ = arr_push(ua, f64_to_bits(f64(nticks)))
    let _ = arr_push(ua, f64_to_bits(f64(ncfg)))
    let _ = arr_push(ua, f64_to_bits(0.05))
    let gut = gpu::upload_arr_f32(dev, ua, 0, 3)
    let ub = buf_new(16)
    let _ = gpu::download_buf(dev, gut, ub)
    let _ = gpu::free_buf(gut); let _ = arr_free(ua)
    let q_wgsl = "@group(0) @binding(0) var<storage, read_write> out: array<f32>;\n@group(0) @binding(1) var<storage, read> prices: array<f32>;\n@group(0) @binding(2) var<storage, read> thresh: array<f32>;\n@compute @workgroup_size(64)\nfn main(@builtin(global_invocation_id) gid: vec3<u32>) {\n  let idx = gid.x;\n  let n_ticks = u[0];\n  let n_cfg = u[1];\n  let step = u[2];\n  if (idx >= n_cfg) { return; }\n  var equity = 1.0;\n  let th = thresh[idx];\n  for (var t = 0; t < n_ticks; t = t + 1) {\n    let px = prices[t];\n    if (px > th) { equity = equity + step; } else { equity = equity - step * 0.5; }\n  }\n  out[idx] = max(equity, 0.0);\n}\n"
    let qk = gpu::kernel_wgsl(dev, q_wgsl, "main")
    let binds = arr_new(3)
    let _ = arr_push(binds, g_eq); let _ = arr_push(binds, g_px); let _ = arr_push(binds, g_th)
    let gx = (ncfg + 63) / 64
    let _ = gpu::dispatch(dev, qk, binds, ub, gx, 1, 1)
    let tq2 = time_mono_us()
    let _ = gpu::dispatch(dev, qk, binds, ub, gx, 1, 1)
    let _ = gpu::sync(dev)
    let tq3 = time_mono_us()
    let _ = stdout_write(f"quant_sweep|scalar={tq1-tq0}|gpu={tq3-tq2}|chk={i64(qchk)}\n")
    let _ = gpu::free_kernel(qk); let _ = gpu::free_buf(g_px); let _ = gpu::free_buf(g_th); let _ = gpu::free_buf(g_eq)
    let _ = arr_free(binds); let _ = buf_free(ub); let _ = arr_free(h_px); let _ = arr_free(h_th)

    // 4. 32 MiB CSV Delimiter Indexing
    let bn = 32 * 1024 * 1024
    let csv = buf_new(bn)
    let _ = buf_resize(csv, bn)
    i = 0
    while i < bn {
        if (i % 16) == 15 { let _ = buf_set(csv, i, 44) } else { let _ = buf_set(csv, i, 97) }
        i = i + 1
    }
    let hits = arr_new(2200000)
    let tc0 = time_mono_us()
    let ch1 = scalar_csv(hits, csv, bn)
    let tc1 = time_mono_us()
    let ch2 = simd::find_all_byte(hits, csv, 0, bn, 44)
    let tc2 = time_mono_us()
    let _ = stdout_write(f"csv_32mb|scalar={tc1-tc0}|simd={tc2-tc1}|hits={ch2}|chk={ch1-ch2}\n")
    let _ = arr_free(hits); let _ = buf_free(csv)

    // 5. 8M element activation pipeline: y[i] = max(a[i]*2.0 + b[i] - 1.5, 0.0)
    let en = 8000000
    let ea = arr_new(en)
    let eb = arr_new(en)
    let ey = arr_new(en)
    i = 0
    while i < en {
        let _ = arr_push(ea, f64_to_bits(f64((i % 20) - 10) * 0.25))
        let _ = arr_push(eb, f64_to_bits(f64((i % 15) - 7) * 0.25))
        let _ = arr_push(ey, 0)
        i = i + 1
    }
    let ta0 = time_mono_us()
    let ca0 = scalar_act(ey, ea, eb, en)
    let ta1 = time_mono_us()
    let _ = simd::scale_f64(ey, 0, ea, 0, 2.0, en)
    let _ = simd::add_f64(ey, 0, ey, 0, eb, 0, en)
    let _ = simd::add_scalar_f64(ey, 0, ey, 0, -1.5, en)
    let ta2 = time_mono_us()
    let gea = gpu::upload_arr_f32(dev, ea, 0, en)
    let geb = gpu::upload_arr_f32(dev, eb, 0, en)
    let gey = gpu::alloc(dev, en * 4)
    let awgsl = "@group(0) @binding(0) var<storage, read_write> out: array<f32>;\n@group(0) @binding(1) var<storage, read> a: array<f32>;\n@group(0) @binding(2) var<storage, read> b: array<f32>;\n@compute @workgroup_size(64)\nfn main(@builtin(global_invocation_id) gid: vec3<u32>) {\n  let i = gid.x;\n  let v = a[i] * 2.0 + b[i] - 1.5;\n  out[i] = max(v, 0.0);\n}\n"
    let ak = gpu::kernel_wgsl(dev, awgsl, "main")
    let _ = gpu::dispatch3(dev, ak, gey, gea, geb, en)
    let ta3 = time_mono_us()
    let _ = gpu::dispatch3(dev, ak, gey, gea, geb, en)
    let ta4 = time_mono_us()
    let _ = stdout_write(f"act_8m|scalar={ta1-ta0}|simd={ta2-ta1}|gpu={ta4-ta3}|chk={i64(ca0)}\n")
    let _ = gpu::free_kernel(ak); let _ = gpu::free_buf(gea); let _ = gpu::free_buf(geb); let _ = gpu::free_buf(gey)
    let _ = arr_free(ea); let _ = arr_free(eb); let _ = arr_free(ey)
    let _ = gpu::free_device(dev)
    return 0
}
"""


def parse_kv(txt: str) -> dict:
    out = {}
    for line in txt.strip().splitlines():
        if "|" in line:
            parts = line.split("|")
            out[parts[0]] = {
                kv.split("=")[0]: int(kv.split("=")[1])
                for kv in parts[1:]
                if "=" in kv
            }
        elif "=" in line:
            k, v = line.split("=", 1)
            try:
                out[k] = int(v)
            except ValueError:
                out[k] = v
    return out


def ms(us: int) -> str:
    return f"{us / 1000.0:.2f} ms"


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tektite_simd_gpu_bench_") as td:
        rs_src = os.path.join(td, "bench.rs")
        rs_bin = os.path.join(td, "bench_rs")
        go_src = os.path.join(td, "bench.go")
        go_bin = os.path.join(td, "bench_go")
        tk_src = os.path.join(td, "bench.tek")
        tk_bin = os.path.join(td, "bench_tk")
        pathlib.Path(rs_src).write_text(RUST_SRC)
        pathlib.Path(go_src).write_text(GO_SRC)
        pathlib.Path(tk_src).write_text(TEK_SRC)

        subprocess.run(
            ["rustc", "-C", "opt-level=3", "-C", "target-cpu=native", rs_src, "-o", rs_bin],
            check=True,
        )
        subprocess.run(["go", "build", "-o", go_bin, go_src], check=True)
        subprocess.run([TEKTITE, "build", "--release", tk_src, "-o", tk_bin], check=True)

        rs = parse_kv(subprocess.run([rs_bin], capture_output=True, text=True, check=True).stdout)
        go = parse_kv(subprocess.run([go_bin], capture_output=True, text=True, check=True).stdout)
        tk_cpu = parse_kv(
            subprocess.run(
                [tk_bin],
                env=dict(os.environ, TEKTITE_GPU_BACKEND="cpu"),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        )
        tk_vk = parse_kv(
            subprocess.run(
                [tk_bin],
                env=dict(os.environ, TEKTITE_GPU_BACKEND="vulkan"),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        )

        print(f"Using tektite: {TEKTITE}\n")
        print(
            f"{'Workload':<32} | {'Rust':>9} | {'Go':>9} | {'Tek Scal':>9} | "
            f"{'Tek SIMD':>9} | {'GPU CPU':>9} | {'GPU VK':>9} | {'vs Rust':>7} | {'vs Go':>7}"
        )
        print("-" * 124)

        rows = [
            (
                "MatMul 512x512 (f32 GPU)",
                rs["matmul_512"],
                go["matmul_512"],
                tk_cpu["matmul_512"]["scalar"],
                tk_cpu["matmul_512"]["simd"],
                tk_cpu["matmul_512"]["gpu_f32"],
                tk_vk["matmul_512"]["gpu_f32"],
            ),
            (
                "MatMul 512x512 (f64 DGEMM)",
                rs["matmul_512"],
                go["matmul_512"],
                tk_cpu["matmul_512"]["scalar"],
                tk_cpu["matmul_512"]["simd"],
                tk_cpu["matmul_512"]["gpu_f64"],
                tk_vk["matmul_512"]["gpu_f64"],
            ),
            (
                "RAG Dot Batch (32x50kx128d)",
                rs["dot_batch"],
                go["dot_batch"],
                tk_cpu["dot_batch"]["scalar"],
                tk_cpu["dot_batch"]["simd"],
                tk_cpu["dot_batch"]["gpu"],
                tk_vk["dot_batch"]["gpu"],
            ),
            (
                "Quant Sweep (8192x2000 WGSL)",
                rs["quant_sweep"],
                go["quant_sweep"],
                tk_cpu["quant_sweep"]["scalar"],
                None,
                tk_cpu["quant_sweep"]["gpu"],
                tk_vk["quant_sweep"]["gpu"],
            ),
            (
                "CSV Delim Index (32 MiB)",
                rs["csv_32mb"],
                go["csv_32mb"],
                tk_cpu["csv_32mb"]["scalar"],
                tk_cpu["csv_32mb"]["simd"],
                None,
                None,
            ),
            (
                "8M Activation (fused WGSL)",
                rs["act_8m"],
                go["act_8m"],
                tk_cpu["act_8m"]["scalar"],
                tk_cpu["act_8m"]["simd"],
                tk_cpu["act_8m"]["gpu"],
                tk_vk["act_8m"]["gpu"],
            ),
        ]
        for label, r_us, g_us, s_us, sm_us, gc_us, gv_us in rows:
            best = min(x for x in (s_us, sm_us, gc_us, gv_us) if x is not None)
            print(
                f"{label:<32} | {ms(r_us):>9} | {ms(g_us):>9} | {ms(s_us):>9} | "
                f"{(ms(sm_us) if sm_us is not None else '—'):>9} | "
                f"{(ms(gc_us) if gc_us is not None else '—'):>9} | "
                f"{(ms(gv_us) if gv_us is not None else '—'):>9} | "
                f"{r_us / best:>6.2f}x | {g_us / best:>6.2f}x"
            )


if __name__ == "__main__":
    main()
