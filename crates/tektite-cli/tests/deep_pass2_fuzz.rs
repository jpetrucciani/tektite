//! Pass 2 Deep Compiler, Optimizer (EMI), Binary Format, Package, & Concurrency Fuzz Suite:
//! 1. Equivalence-Modulo-Inputs (EMI) & Optimizer Torture across Cranelift JIT vs C11 -O0 vs
//!    C11 -O3 + ASan/UBSan (overflow, negative loop IVs, diamond if-conversion, switch tables,
//!    mutual recursion, dead-branch EMI, StrView/ByteBuf edge slicing).
//! 2. Mach-O 64-bit ad-hoc code signer binary fuzzing (5,000+ mutated/truncated/malicious inputs).
//! 3. Pure-Rust Wasm emitter framing fuzzing (valid `\0asm` header + LEB128 section boundaries).
//! 4. `tektite-pkg` manifest/lockfile/URL/path-traversal fuzzing (5,000+ adversarial inputs).
//! 5. 8-thread native C11 MPMC `sync_chan` + `mutex` + `atomic` + closure concurrency stress
//!    under `--release --sanitize=address,undefined`.

#[path = "support/tsan.rs"]
mod tsan;

use rayon::prelude::*;
use std::path::PathBuf;
use std::process::Command;
use tektite_codegen_clif::macho_sign::{ensure_adhoc_macho_signed, verify_macho_signature};
use tektite_codegen_clif::wasm_emit::emit_wasm_module;
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_mir::lower_to_mir;
use tektite_pkg::{Lockfile, Manifest, infer_pkg_name_from_git_url};
use tektite_span::SourceMap;
use tektite_syntax::parse;
use tektite_types::{CapabilityPolicy, check_module};

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}

#[test]
fn pass2_emi_and_optimizer_torture_differential() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Torture program specifically targeting:
    // - Signed overflow / wrapping near i64::MAX and i64::MIN (testing IAddNsw / loop IV lowering)
    // - Negative-to-positive and downward loop induction variables
    // - Pure vs side-effecting diamond if-conversion (`if_convert_pure_diamonds`)
    // - Negative, sparse, and dense `match` switch tables
    // - Mutual recursion + inlining + dead-branch EMI guards
    // - Zero-copy ByteBuf / StrView edge slicing (empty, inverted, negative, OOB)
    let src = r#"
fn opaque_zero(x: i64) -> i64 {
    // Always 0 for any x, but opaque across call boundary
    return ((x * x) & 1) - (x & 1)
}

fn even_step(n: i64, acc: i64) -> i64 {
    if n <= 0 { return acc }
    return odd_step(n - 1, (acc * 3 + n) ^ 0x55aa)
}

fn odd_step(n: i64, acc: i64) -> i64 {
    if n <= 0 { return acc }
    return even_step(n - 1, (acc - n * 7) ^ (acc >> 3))
}

fn switch_torture(x: i64) -> i64 {
    return match x {
        -1000 => 77,
        -2 => 11,
        -1 => 22,
        0 => 33,
        1 => 44,
        2 => 55,
        3 => 66,
        500000 => 99,
        _ => x * 3 + 1,
    }
}

fn side_effect_diamond(inout counter: i64, cond: i64) -> i64 {
    // Impure diamond MUST NOT evaluate both branches!
    var res = 0
    if cond != 0 {
        counter = counter + 10
        res = counter * 2
    } else {
        counter = counter - 3
        res = counter * 5
    }
    return res
}

fn pure_diamond(a: i64, b: i64) -> i64 {
    let x = if a > b { a - b } else { b - a }
    let y = if (x & 1) == 0 { x / 2 } else { x * 3 + 1 }
    return x ^ y
}

pub fn main() -> i64 needs { Stdout } {
    // 1. Negative & downward loop IVs + near-boundary arithmetic
    var iv_acc = 0
    var i = -20
    while i <= 20 {
        iv_acc = iv_acc + switch_torture(i)
        if i != 0 {
            iv_acc = iv_acc ^ (10000 / i) ^ (10000 % i)
        }
        i = i + 1
    }
    var j = 15
    while j > -15 {
        iv_acc = iv_acc + pure_diamond(j * 13, -j * 7)
        j = j - 3
    }

    // 2. Near i64::MAX / i64::MIN wraparound stress (no UB in C11 wrapping arithmetic!)
    let big = 9223372036854775800
    var wrap_acc = big
    var k = 0
    while k < 16 {
        wrap_acc = wrap_acc + 1
        k = k + 1
    }
    let min_v = -9223372036854775807 - 1
    let min_sub = min_v - 5

    // 3. Impure diamond side-effect preservation
    var ctr = 100
    let d1 = side_effect_diamond(inout ctr, 1)
    let d2 = side_effect_diamond(inout ctr, 0)
    let d3 = side_effect_diamond(inout ctr, 1)

    // 4. EMI dead-branch injection (must never execute dead mutation!)
    var emi_guard = 42
    if opaque_zero(iv_acc) != 0 {
        emi_guard = 999999
        ctr = -999999
    }

    // 5. Mutual recursion
    let mrec = even_step(18, 12345)

    // 6. ByteBuf edge slicing & out-of-bounds clamping
    let b = buf_from_str("hello-tektite")
    let s_ok = buf_to_str(b, 6, 7)
    let s_empty = buf_to_str(b, 0, 0)
    let s_oob = buf_to_str(b, 999, 50)
    let s_neg = buf_to_str(b, -5, 10)
    let _ = buf_free(b)

    let _ = stdout_write(f"{iv_acc}|{wrap_acc}|{min_sub}|{ctr}|{d1}|{d2}|{d3}|{emi_guard}|{mrec}|{s_ok}:{s_empty.len()}:{s_oob.len()}:{s_neg.len()}\n")
    return 0
}
"#;

    let src_path = tmp.path().join("emi_torture.tek");
    std::fs::write(&src_path, src).expect("write emi");

    // A. Cranelift JIT
    let jit = Command::new(tektite_bin())
        .args(["run", "--jit", src_path.to_str().unwrap()])
        .output()
        .expect("run jit");
    assert!(
        jit.status.success(),
        "EMI JIT failed:\n{}",
        String::from_utf8_lossy(&jit.stderr)
    );

    // B. C11 dev (-O0 / -O1)
    let bin_dev = tmp.path().join("emi_dev");
    let st_dev = Command::new(tektite_bin())
        .args([
            "build",
            src_path.to_str().unwrap(),
            "-o",
            bin_dev.to_str().unwrap(),
        ])
        .output()
        .expect("build dev");
    assert!(
        st_dev.status.success(),
        "EMI dev build failed:\n{}",
        String::from_utf8_lossy(&st_dev.stderr)
    );
    let run_dev = Command::new(&bin_dev).output().expect("run dev");
    assert!(run_dev.status.success());

    // C. C11 --release (-O3) + ASan + UBSan
    let bin_rel = tmp.path().join("emi_rel_ubsan");
    let st_rel = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--sanitize=address,undefined",
            src_path.to_str().unwrap(),
            "-o",
            bin_rel.to_str().unwrap(),
        ])
        .output()
        .expect("build rel ubsan");
    assert!(
        st_rel.status.success(),
        "EMI rel+ASan/UBSan build failed:\n{}",
        String::from_utf8_lossy(&st_rel.stderr)
    );
    let run_rel = Command::new(&bin_rel)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run rel ubsan");
    assert!(
        run_rel.status.success() && run_rel.stderr.is_empty(),
        "EMI C11 -O3 ASan/UBSan FAILED!\nstatus={:?}\nstderr:\n{}",
        run_rel.status,
        String::from_utf8_lossy(&run_rel.stderr)
    );

    assert_eq!(
        jit.stdout,
        run_dev.stdout,
        "JIT vs dev mismatch:\nJIT: {}\nDEV: {}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&run_dev.stdout)
    );
    assert_eq!(
        run_dev.stdout,
        run_rel.stdout,
        "dev vs -O3+UBSan mismatch:\nDEV: {}\nREL: {}",
        String::from_utf8_lossy(&run_dev.stdout),
        String::from_utf8_lossy(&run_rel.stdout)
    );
    let out_s = String::from_utf8_lossy(&run_rel.stdout);
    assert!(
        out_s.contains("|117|"),
        "side_effect_diamond counter corrupted: {out_s}"
    );
    assert!(out_s.contains("|42|"), "EMI dead branch executed: {out_s}");
    assert!(
        out_s.contains("|tektite:0:0:0"),
        "ByteBuf edge slicing unexpected: {out_s}"
    );
}

#[test]
fn pass2_macho_signer_wasm_emitter_and_pkg_fuzz() {
    // 1. Fuzz Mach-O verifier & ad-hoc signer with 5,000 mutated / truncated / adversarial blobs
    let macho_failures: Vec<String> = (0..5_000usize)
        .into_par_iter()
        .filter_map(|i| {
            std::panic::catch_unwind(|| {
                let mut rng = Rng::new(0xFA70_0001_u64.wrapping_mul(i as u64 + 1));
                let len = rng.range(1024);
                let mut buf = rng.bytes(len);
                // Seed Mach-O 64-bit little-endian magic on half the cases to hit deep parser paths!
                if i % 2 == 0 && buf.len() >= 32 {
                    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
                    // Inject plausible ncmds & sizeofcmds
                    let ncmds = (rng.next_u64() % 16) as u32;
                    let sz = (rng.next_u64() % 512) as u32;
                    buf[16..20].copy_from_slice(&ncmds.to_le_bytes());
                    buf[20..24].copy_from_slice(&sz.to_le_bytes());
                    if i % 4 == 0 && buf.len() >= 48 {
                        // LC_CODE_SIGNATURE (0x1d) or LC_SEGMENT_64 (0x19)
                        let cmd = if i % 8 == 0 { 0x1du32 } else { 0x19u32 };
                        buf[32..36].copy_from_slice(&cmd.to_le_bytes());
                        let csz = (8 + (rng.next_u64() % 128)) as u32;
                        buf[36..40].copy_from_slice(&csz.to_le_bytes());
                    }
                }
                let _ = verify_macho_signature(&buf);
                let _ = ensure_adhoc_macho_signed(&mut buf, "fuzz_bin");
            })
            .err()
            .map(|_| format!("Mach-O signer panicked on case {i}"))
        })
        .collect();
    assert!(
        macho_failures.is_empty(),
        "Mach-O fuzz panics: {:?}",
        &macho_failures[..macho_failures.len().min(3)]
    );

    // 2. Fuzz `tektite-pkg` Manifest / Lockfile / Git-URL parsing with 5,000 adversarial inputs
    let pkg_seeds = [
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        "[dependencies]\nfoo = { git = \"https://github.com/a/b.git\", rev = \"deadbeef\" }\n",
        "[[codegen]]\ngenerator = \"tektite-proto\"\ninputs = [\"../a\"]\noutput = \"/etc/passwd\"\n",
        "[[package]]\nname = \"x\"\nversion = \"1\"\nchecksum = \"abc\"\n",
        "https://github.com/user/repo.git",
        "git@github.com:org/pkg.git///",
        "../../../etc/passwd\0\r\n",
        "",
    ];
    let pkg_failures: Vec<String> = (0..5_000usize)
        .into_par_iter()
        .filter_map(|i| {
            std::panic::catch_unwind(|| {
                let mut rng = Rng::new(0x706B_6700_u64.wrapping_mul(i as u64 + 1));
                let mut s = pkg_seeds[rng.range(pkg_seeds.len())].to_string();
                for _ in 0..(1 + rng.range(5)) {
                    let blen = 1 + rng.range(24);
                    let b = rng.bytes(blen);
                    s.push_str(&String::from_utf8_lossy(&b));
                }
                let _ = Manifest::parse_str(&s);
                let _ = Lockfile::parse_str(&s);
                let _ = infer_pkg_name_from_git_url(&s);
            })
            .err()
            .map(|_| format!("tektite-pkg panicked on case {i}"))
        })
        .collect();
    assert!(
        pkg_failures.is_empty(),
        "tektite-pkg fuzz panics: {:?}",
        &pkg_failures[..pkg_failures.len().min(3)]
    );

    // 3. Fuzz pure-Rust Wasm emitter over 50 random valid programs & verify Wasm binary framing
    for idx in 0..50u64 {
        let mut rng = Rng::new(0x5741_534D_u64.wrapping_add(idx * 131));
        let k1 = (rng.next_u64() % 50) as i64 + 1;
        let k2 = (rng.next_u64() % 30) as i64 + 2;
        let src = format!(
            "fn work(n: i64) -> i64 {{\n\
             \x20   var acc = {k1}\n\
             \x20   var i = 0\n\
             \x20   while i < n {{\n\
             \x20       if (i & 1) == 0 {{ acc = acc + i * {k2} }} else {{ acc = acc ^ (i + {k1}) }}\n\
             \x20       i = i + 1\n\
             \x20   }}\n\
             \x20   return acc\n\
             }}\n\
             pub fn main() -> i64 {{ return work(10) }}\n"
        );
        let mut sm = SourceMap::new();
        let fid = sm.add_file("wasm_fuzz.tek", &src);
        let mut diags = DiagBag::new();
        let prog = parse(fid, &src, &mut diags);
        assert!(!diags.has_errors());
        let hir = lower("wasm_fuzz", &prog, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors());
        let mir = lower_to_mir(&hir, &env, &rep);
        let wasm = emit_wasm_module(&mir).expect("emit wasm module");
        assert!(wasm.len() >= 8);
        assert_eq!(&wasm[0..8], b"\0asm\x01\x00\x00\x00");
        // Verify every Wasm section header frames cleanly to exact EOF!
        let mut pos = 8usize;
        while pos < wasm.len() {
            let _sec_id = wasm[pos];
            pos += 1;
            let mut sec_len = 0usize;
            let mut shift = 0u32;
            loop {
                assert!(pos < wasm.len(), "truncated LEB128 in wasm case {idx}");
                let byte = wasm[pos];
                pos += 1;
                sec_len |= ((byte & 0x7f) as usize) << shift;
                if (byte & 0x80) == 0 {
                    break;
                }
                shift += 7;
            }
            pos += sec_len;
            assert!(
                pos <= wasm.len(),
                "wasm section overran EOF in case {idx}: pos={pos} len={}",
                wasm.len()
            );
        }
        assert_eq!(pos, wasm.len());
    }
}

#[test]
fn pass2_multithreaded_c11_mpmc_concurrency_stress_asan_ubsan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // 4 producers + 4 consumers hammering a bounded MPMC `sync_chan` (capacity 8 -> heavy
    // contention & backpressure!), shared `mutex`, `atomic`, and capturing closures under ASan/UBSan!
    let src = r#"
pub fn main() -> i64 needs { Stdout } {
    let ch = sync_chan_new(8)
    let mu = mutex_new()
    let recv_sum = atomic_new(0)
    let recv_cnt = atomic_new(0)
    let mu_cnt = atomic_new(0)
    let per_prod = 4000

    // 4 consumers draining until channel is closed and empty
    let c1 = thread_spawn(|| {
        while 1 == 1 {
            let v = sync_chan_recv(ch)
            if v <= 0 { break }
            atomic_add(recv_sum, v)
            atomic_add(recv_cnt, 1)
        }
        return 0
    })
    let c2 = thread_spawn(|| {
        while 1 == 1 {
            let v = sync_chan_recv(ch)
            if v <= 0 { break }
            atomic_add(recv_sum, v)
            atomic_add(recv_cnt, 1)
        }
        return 0
    })
    let c3 = thread_spawn(|| {
        while 1 == 1 {
            let v = sync_chan_recv(ch)
            if v <= 0 { break }
            atomic_add(recv_sum, v)
            atomic_add(recv_cnt, 1)
        }
        return 0
    })
    let c4 = thread_spawn(|| {
        while 1 == 1 {
            let v = sync_chan_recv(ch)
            if v <= 0 { break }
            atomic_add(recv_sum, v)
            atomic_add(recv_cnt, 1)
        }
        return 0
    })

    // 4 producers sending 1..=per_prod each + contending on shared mutex
    let p1 = thread_spawn(|| {
        var i = 1
        while i <= per_prod {
            let _ = sync_chan_send(ch, i)
            if (i & 63) == 0 {
                mutex_lock(mu)
                atomic_add(mu_cnt, 1)
                mutex_unlock(mu)
            }
            i = i + 1
        }
        return 0
    })
    let p2 = thread_spawn(|| {
        var i = 1
        while i <= per_prod {
            let _ = sync_chan_send(ch, i)
            if (i & 63) == 0 {
                mutex_lock(mu)
                atomic_add(mu_cnt, 1)
                mutex_unlock(mu)
            }
            i = i + 1
        }
        return 0
    })
    let p3 = thread_spawn(|| {
        var i = 1
        while i <= per_prod {
            let _ = sync_chan_send(ch, i)
            if (i & 63) == 0 {
                mutex_lock(mu)
                atomic_add(mu_cnt, 1)
                mutex_unlock(mu)
            }
            i = i + 1
        }
        return 0
    })
    let p4 = thread_spawn(|| {
        var i = 1
        while i <= per_prod {
            let _ = sync_chan_send(ch, i)
            if (i & 63) == 0 {
                mutex_lock(mu)
                atomic_add(mu_cnt, 1)
                mutex_unlock(mu)
            }
            i = i + 1
        }
        return 0
    })

    let _ = thread_join(p1)
    let _ = thread_join(p2)
    let _ = thread_join(p3)
    let _ = thread_join(p4)
    sync_chan_close(ch)
    let _ = thread_join(c1)
    let _ = thread_join(c2)
    let _ = thread_join(c3)
    let _ = thread_join(c4)

    let total_cnt = atomic_load(recv_cnt)
    let total_sum = atomic_load(recv_sum)
    let total_mu = atomic_load(mu_cnt)
    // Post-close send must fail cleanly (return 0)
    let after_close = sync_chan_send(ch, 999)

    sync_chan_free(ch)
    mutex_free(mu)
    atomic_free(recv_sum)
    atomic_free(recv_cnt)
    atomic_free(mu_cnt)

    let expected_cnt = 4 * per_prod
    let expected_sum = 4 * ((per_prod * (per_prod + 1)) / 2)
    assert_eq(total_cnt, expected_cnt)
    assert_eq(total_sum, expected_sum)
    assert_eq(after_close, 0)
    Stdout.writeln(total_cnt)
    Stdout.writeln(total_sum)
    Stdout.writeln(total_mu)
    return 0
}
"#;
    let src_path = tmp.path().join("mpmc_stress.tek");
    let bin_path = tmp.path().join("mpmc_stress_bin");
    std::fs::write(&src_path, src).expect("write mpmc stress");

    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--sanitize=address,undefined",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("build mpmc stress");
    assert!(
        build.status.success(),
        "MPMC stress build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&bin_path)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run mpmc stress");
    assert!(
        run.status.success() && run.stderr.is_empty(),
        "MPMC 8-thread stress ASan/UBSan FAILED:\nstatus={:?}\nstdout:\n{}\nstderr:\n{}",
        run.status,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "16000\n32008000\n248\n"
    );

    // Also verify zero data races under ThreadSanitizer (`--sanitize=thread`) when supported by host cc!
    let tsan_bin = tmp.path().join("mpmc_stress_tsan");
    let tsan_build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--sanitize=thread",
            src_path.to_str().unwrap(),
            "-o",
            tsan_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build mpmc tsan");
    if tsan_build.status.success() {
        let tsan_run = tsan::run(&tsan_bin);
        assert!(
            tsan_run.status.success() && tsan_run.stderr.is_empty(),
            "MPMC 8-thread ThreadSanitizer FAILED:\nstatus={:?}\nstderr:\n{}",
            tsan_run.status,
            String::from_utf8_lossy(&tsan_run.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&tsan_run.stdout),
            "16000\n32008000\n248\n"
        );
    }
}
