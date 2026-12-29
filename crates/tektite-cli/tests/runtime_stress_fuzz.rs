use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn tektite_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_tektite") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/debug/tektite")
}

fn tektite_cmd() -> Command {
    let mut c = Command::new(tektite_bin());
    c.env("TEKTITE_TEST_FAST_CC", "1");
    c
}

/// Spawn a command and wait up to `timeout` before killing it (catches infinite loops cleanly).
fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<(bool, String, String), String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("wait_with_output failed: {e}"))?;
                return Ok((
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).to_string(),
                    String::from_utf8_lossy(&out.stderr).to_string(),
                ));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "TIMED OUT after {timeout:?} (possible infinite loop)"
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("try_wait failed: {e}")),
        }
    }
}

/// Measure exact kernel-reported peak RSS (in KiB) of a child process via `wait4(2)` on Linux/macOS
/// (zero `/proc` polling races even for sub-millisecond runs).
fn run_and_measure_peak_rss_kb(
    bin: &PathBuf,
    args: &[&str],
    timeout: Duration,
) -> Result<u64, String> {
    let py = r#"
import os, subprocess, sys
bin_path, timeout_s, *cmd_args = sys.argv[1:]
p = subprocess.Popen([bin_path, *cmd_args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    p.wait(timeout=float(timeout_s))
except subprocess.TimeoutExpired:
    p.kill()
    p.wait()
    sys.stderr.write("TIMED OUT\n")
    sys.exit(124)
# Re-run with os.wait4 directly to get exact child ru_maxrss
"#;
    let _ = py;
    let py_wait4 = r#"
import os, signal, subprocess, sys, threading
bin_path, timeout_s, *cmd_args = sys.argv[1:]
p = subprocess.Popen([bin_path, *cmd_args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
timed_out = [False]
def killer():
    timed_out[0] = True
    try:
        p.kill()
    except OSError:
        pass
t = threading.Timer(float(timeout_s), killer)
t.start()
_, status, ru = os.wait4(p.pid, 0)
t.cancel()
out = p.stdout.read().decode("utf-8", "replace")
err = p.stderr.read().decode("utf-8", "replace")
if timed_out[0]:
    sys.stderr.write(f"TIMED OUT\nstdout={out}\nstderr={err}\n")
    sys.exit(124)
rc = os.waitstatus_to_exitcode(status)
if rc != 0:
    sys.stderr.write(f"EXIT {rc}\nstdout={out}\nstderr={err}\n")
    sys.exit(rc if rc > 0 else 1)
# Linux ru_maxrss is in KiB; macOS ru_maxrss is in bytes
rss_kb = ru.ru_maxrss // 1024 if sys.platform == "darwin" else ru.ru_maxrss
print(rss_kb)
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(py_wait4)
        .arg(bin)
        .arg(timeout.as_secs_f64().to_string())
        .args(args)
        .output()
        .map_err(|e| format!("python3 wait4 wrapper failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "child failed (status={}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("parse ru_maxrss failed: {e}"))
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        (self.next() as usize) % max
    }
}

fn escape_tek_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Suite 1: 4-Way Tier (JIT vs Core vs Full, in BOTH ST 0x7E and MT 0x7D) differential fuzzer
/// targeting C11 fast-path string/buffer/sbuf implementations against the Rust reference.
#[test]
fn suite1_tier_matrix_differential_string_and_buf_fuzz() {
    let td = tempfile::tempdir().expect("tempdir");
    let mut rng = Rng(0x5EED_F00D_CAFE_1234);

    // Adversarial alphabet biased toward multi-byte separator partial matches, empty strings,
    // repeated chars, whitespace, HTML chars, digits, and signs.
    let alphabet = [
        ",", " ", ", ", ",,", "a", "b", "ab", "aba", "-", "--", "---", "<", "&", "0", "1", "9",
        "\\", "\t", "\r", "\n", "A", "Z",
    ];
    let mut cases = String::new();

    // Hand-picked killer edge cases first
    let fixed_pairs: &[(&str, &str)] = &[
        ("a,2", ", "),
        ("a,", ", "),
        (",a", ", "),
        (",", ", "),
        ("", ", "),
        ("", ""),
        ("abc", ""),
        ("a--b--c-", "--"),
        ("a--b---c--", "---"),
        ("xxxx", "xx"),
        ("xxxxx", "xx"),
        ("  hello \t\n ", " "),
        ("a, b, c, ", ", "),
        (", , ", ", "),
        ("<tag attr=\"v\">a&b'c</tag>", "<"),
        ("-9223372036854775807", "-"),
        ("  +42  ", " "),
        ("000123", "0"),
    ];

    let mut case_idx = 0usize;
    for &(hay, sep) in fixed_pairs {
        let eh = escape_tek_str(hay);
        let es = escape_tek_str(sep);
        cases.push_str(&format!(
            "    acc = check_str_ops(str_concat(\"\", {eh}), str_concat(\"\", {es}), {case_idx}, acc)\n"
        ));
        case_idx += 1;
    }

    // 160 randomized adversarial pairs (including partial separator suffixes!)
    for _ in 0..160 {
        let h_parts = rng.range(7);
        let mut hay = String::new();
        for _ in 0..h_parts {
            hay.push_str(alphabet[rng.range(alphabet.len())]);
        }
        let s_parts = rng.range(4);
        let mut sep = String::new();
        for _ in 0..s_parts {
            sep.push_str(alphabet[rng.range(alphabet.len())]);
        }
        // Bias 30% of cases to end with a strict prefix of `sep` + 1 mismatched byte (the `str_hang` pattern!)
        if sep.len() >= 2 && rng.range(10) < 3 {
            let cut = 1 + rng.range(sep.len() - 1);
            if sep.is_char_boundary(cut) {
                hay.push_str(&sep[..cut]);
                hay.push('!');
            }
        }
        let eh = escape_tek_str(&hay);
        let es = escape_tek_str(&sep);
        cases.push_str(&format!(
            "    acc = check_str_ops(str_concat(\"\", {eh}), str_concat(\"\", {es}), {case_idx}, acc)\n"
        ));
        case_idx += 1;
    }

    let make_program = |tier_trigger: &str, run_mt: bool| -> String {
        let body = format!(
            r#"
fn mix(acc: i64, v: i64) -> i64 {{
    return (acc * 1315423911 + v + 2654435761) & 4611686018427387903
}}

fn check_str_ops(h: Str, d: Str, cid: i64, acc_in: i64) -> i64 {{
    var acc = acc_in
    let m = str_arena_mark()
    let hl = str_len(h)
    let dl = str_len(d)
    acc = mix(acc, hl)
    acc = mix(acc, dl)
    acc = mix(acc, str_byte_at(h, 0))
    acc = mix(acc, str_byte_at(h, hl - 1))
    acc = mix(acc, str_byte_at(h, hl))
    acc = mix(acc, str_byte_at(h, -1))
    acc = mix(acc, str_index_of(h, d))
    acc = mix(acc, str_contains(h, d))
    acc = mix(acc, str_count(h, d))
    acc = mix(acc, str_starts_with(h, d))
    acc = mix(acc, str_ends_with(h, d))
    acc = mix(acc, str_eq(h, d))
    let c = str_cmp(h, d)
    acc = mix(acc, if c < 0 {{ -1 }} else if c > 0 {{ 1 }} else {{ 0 }})
    acc = mix(acc, str_split_count(h, d))
    for k in -1..5 {{
        let part = str_split_get(h, d, k)
        acc = mix(acc, str_len(part))
        acc = mix(acc, str_byte_at(part, 0))
        acc = mix(acc, str_byte_at(part, str_len(part) - 1))
    }}
    let sl = str_slice(h, 1, if hl > 1 {{ hl - 1 }} else {{ 1 }})
    acc = mix(acc, str_len(sl))
    let lo = str_to_lower(h)
    let up = str_to_upper(h)
    let tr = str_trim(h)
    let rep = str_replace(h, d, "!")
    acc = mix(acc, str_len(lo) + str_len(up) * 3 + str_len(tr) * 7 + str_len(rep) * 11)
    acc = mix(acc, str_byte_at(rep, 0))
    acc = mix(acc, str_byte_at(rep, str_len(rep) - 1))
    acc = mix(acc, str_to_i64(h, 777 + cid))
    // sbuf + html escape parity
    let _ = sbuf_begin()
    let _ = sbuf_push_str("[")
    let _ = sbuf_push_html_escape(h)
    let _ = sbuf_push_str(":")
    let _ = sbuf_push_i64(cid)
    let _ = sbuf_push_str(":")
    let _ = sbuf_push_bool(dl > 0)
    let _ = sbuf_push_str("]")
    let built = sbuf_finish()
    acc = mix(acc, str_len(built))
    acc = mix(acc, str_byte_at(built, 1))
    // ByteBuf substring search parity vs str_index_of
    let hb = bytebuf_new(hl + 4)
    let db = bytebuf_new(dl + 4)
    let _ = buf_push_str(hb, h)
    let _ = buf_push_str(db, d)
    let bf = buf_find_bytes_range(hb, 0, buf_len(hb), db, 0, buf_len(db))
    let si = str_index_of(h, d)
    if bf != si {{
        let _ = stdout_write(f"MISMATCH_FIND cid={{cid}} bf={{bf}} si={{si}}\n")
        return -999999
    }}
    let _ = buf_free(hb)
    let _ = buf_free(db)
    let _ = str_arena_reset(m)
    let _ = stdout_write(f"C{{cid}}={{acc}} h=[{{hl}}] d=[{{dl}}]\n")
    return acc
}}

fn run_suite() -> i64 {{
    var acc: i64 = 17
    var h = ""
    var d = ""
{cases}
    // Also exercise > 4096B string ops (large heap node path in both ST and MT)
    let big_b = bytebuf_new(5200)
    for i in 0..5100 {{ let _ = buf_push(big_b, 97 + (i % 26)) }}
    let _ = buf_push_str(big_b, ",2")
    let big_s = buf_to_str(big_b, 0, buf_len(big_b))
    let _ = buf_free(big_b)
    acc = check_str_ops(big_s, ", ", 999, acc)
    acc = check_str_ops(big_s, "xyz", 1000, acc)
    return acc
}}

fn main() -> i64 {{
    {tier_trigger}
    let res = {invoke}
    let _ = stdout_write(f"HASH={{res}}\n")
    return 0
}}
"#,
            cases = cases.replace("{{''}}", ""),
            tier_trigger = tier_trigger,
            invoke = if run_mt {
                "thread_join(thread_spawn(|| run_suite()))"
            } else {
                "run_suite()"
            }
        );
        body
    };

    // Note: in `fixed_pairs`, replace the tiny `f"{''}..."` placeholder cleanly:
    let clean = |s: String| s.replace("f\"\"", "\"\"");

    // 1. Reference output via Cranelift JIT (pure Rust stdlib_abi.rs)
    let jit_src = td.path().join("fuzz_jit.tek");
    std::fs::write(
        &jit_src,
        clean(make_program("let _ = blake3_i64(1)", false)),
    )
    .unwrap();
    let mut jit_cmd = tektite_cmd();
    jit_cmd.args(["run", "--jit", jit_src.to_str().unwrap()]);
    let (ok, jit_out, jit_err) =
        run_with_timeout(jit_cmd, Duration::from_secs(15)).expect("JIT fuzz run");
    assert!(
        ok && jit_out.contains("HASH=") && !jit_out.contains("MISMATCH"),
        "JIT fuzz failed:\nstdout={jit_out}\nstderr={jit_err}"
    );

    // 2. Compare against 4 C11 release variants: (Core ST, Core MT, Full ST, Full MT)
    let configs = [
        (
            "core_st",
            "let _ = env_get(\"TK_NONEXISTENT_VAR_999\")",
            false,
        ),
        (
            "core_mt",
            "let _ = env_get(\"TK_NONEXISTENT_VAR_999\")",
            true,
        ),
        ("full_st", "let _ = blake3_i64(1)", false),
        ("full_mt", "let _ = blake3_i64(1)", true),
    ];

    for (label, trigger, is_mt) in configs {
        let src = td.path().join(format!("fuzz_{label}.tek"));
        let bin = td.path().join(format!("fuzz_{label}_bin"));
        std::fs::write(&src, clean(make_program(trigger, is_mt))).unwrap();
        let b = tektite_cmd()
            .args([
                "build",
                "--release",
                src.to_str().unwrap(),
                "-o",
                bin.to_str().unwrap(),
            ])
            .output()
            .expect("build fuzz variant");
        assert!(
            b.status.success(),
            "build {label} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&b.stdout),
            String::from_utf8_lossy(&b.stderr)
        );
        let (rok, rel_out, rel_err) = run_with_timeout(Command::new(&bin), Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("{label} execution error: {e}"));
        if !rok || rel_out != jit_out {
            let mut first_diff = String::new();
            for (i, (jl, rl)) in jit_out.lines().zip(rel_out.lines()).enumerate() {
                if jl != rl {
                    first_diff = format!(
                        "first diff at line {}:\n  JIT: {jl}\n  {label}: {rl}",
                        i + 1
                    );
                    break;
                }
            }
            panic!("DIFFERENTIAL MISMATCH in {label}!\n{first_diff}\nstderr: {rel_err}");
        }
    }
}

/// Suite 2: Cross-lifetime container poisoning matrix.
/// Stores transient arena strings (small, f-str, >4KB, sliced) into EVERY container/sink,
/// calls `str_arena_reset(m)`, overwrites the arena with poison bytes, and asserts every
/// stored value survived intact across JIT, Core ST/MT, and Full ST/MT.
#[test]
fn suite2_container_str_arena_poison_and_lifetime_matrix() {
    let td = tempfile::tempdir().expect("tempdir");

    let make_src = |tier_trigger: &str, run_mt: bool| -> String {
        format!(
            r#"
struct StrHolder {{
    pub tag: Str,
    pub payload: Str,
}}

fn make_long_str(prefix: Str, n: i64) -> Str {{
    let b = bytebuf_new(n + 16)
    let _ = buf_push_str(b, prefix)
    for i in 0..n {{ let _ = buf_push(b, 97 + (i % 26)) }}
    let s = buf_to_str(b, 0, buf_len(b))
    let _ = buf_free(b)
    return s
}}

fn poison_arena() -> i64 {{
    var acc = 0
    for k in 0..32 {{
        let p = str_to_upper(f"poison_overwrite_slot_{{k}}_xxxxxxxxxxxxxxxxxxxx")
        acc = acc + str_len(p)
    }}
    let big_p = make_long_str("POISON_BIG_", 6000)
    return acc + str_len(big_p)
}}

fn run_poison_matrix() -> i64 {{
    // 1. StrVec (svec_push + svec_set) surviving str_arena_reset + overwrite
    let sv = svec_new()
    for i in 0..6 {{
        let m = str_arena_mark()
        let val = if i == 5 {{ make_long_str("BIGSV_", 5000) }} else {{ f"sv_item_{{i}}" }}
        let _ = svec_push(sv, val)
        let _ = str_arena_reset(m)
    }}
    let m_set = str_arena_mark()
    let _ = svec_set(sv, 2, f"sv_replaced_{{20 + 2}}")
    let _ = str_arena_reset(m_set)
    let _ = poison_arena()
    assert_str_eq(svec_get(sv, 0), "sv_item_0")
    assert_str_eq(svec_get(sv, 1), "sv_item_1")
    assert_str_eq(svec_get(sv, 2), "sv_replaced_22")
    assert_str_eq(svec_get(sv, 4), "sv_item_4")
    let big_sv = svec_get(sv, 5)
    assert_eq(str_len(big_sv), 5006)
    assert_eq(str_starts_with(big_sv, "BIGSV_abc"), 1)
    // Inverse check: handle from svec_get must survive svec_free (std/tui.tek contract)
    let popped = svec_get(sv, 2)
    let _ = svec_free(sv)
    assert_str_eq(popped, "sv_replaced_22")

    // 2. StrMap (smap_set key AND value) surviving str_arena_reset + overwrite
    let sm = smap_new()
    for i in 0..5 {{
        let m = str_arena_mark()
        let k = f"key_{{i}}"
        let v = if i == 4 {{ make_long_str("BIGSM_", 5000) }} else {{ f"val_{{i * 10}}" }}
        let _ = smap_set(sm, k, v)
        let _ = str_arena_reset(m)
    }}
    let _ = poison_arena()
    assert_str_eq(smap_get(sm, "key_0"), "val_0")
    assert_str_eq(smap_get(sm, "key_3"), "val_30")
    let big_sm = smap_get(sm, "key_4")
    assert_eq(str_len(big_sm), 5006)
    assert_eq(str_starts_with(big_sm, "BIGSM_abc"), 1)
    let sm_val = smap_get(sm, "key_3")
    let _ = smap_free(sm)
    assert_str_eq(sm_val, "val_30")

    // 3. Generic Vec<Str> (including > 4KB heap-backed strings!) surviving str_arena_reset + overwrite
    var v: Vec<Str> = Vec.new()
    for i in 0..5 {{
        let m = str_arena_mark()
        let vs = if i == 4 {{ make_long_str("BIGVEC_", 5000) }} else {{ f"vec_str_{{i}}" }}
        v.push(vs)
        let _ = str_arena_reset(m)
    }}
    let _ = poison_arena()
    assert_str_eq(v.get(0), "vec_str_0")
    assert_str_eq(v.get(3), "vec_str_3")
    let big_v = v.get(4)
    assert_eq(str_len(big_v), 5007)
    assert_eq(str_starts_with(big_v, "BIGVEC_abc"), 1)

    // 4. Generic Map<Str, Str> and Map<i64, Str> (including > 4KB values!) surviving str_arena_reset + overwrite
    var mp: Map<Str, Str> = Map.new()
    var imp: Map<i64, Str> = Map.new()
    for i in 0..5 {{
        let m = str_arena_mark()
        let mv = if i == 4 {{ make_long_str("BIGMAP_", 5000) }} else {{ f"mv_{{i}}" }}
        mp.set(f"mk_{{i}}", mv)
        imp.set(i, mv)
        let _ = str_arena_reset(m)
    }}
    let m_vset = str_arena_mark()
    v.set(1, f"vec_set_replaced_{{10 + 1}}")
    let _ = str_arena_reset(m_vset)
    let _ = poison_arena()
    assert_str_eq(v.get(1), "vec_set_replaced_11")
    assert_str_eq(mp.get("mk_0"), "mv_0")
    assert_str_eq(mp.get("mk_3"), "mv_3")
    let big_m = mp.get("mk_4")
    assert_eq(str_len(big_m), 5007)
    assert_eq(str_starts_with(big_m, "BIGMAP_abc"), 1)
    assert_str_eq(imp.get(0, ""), "mv_0")
    let big_im = imp.get(4, "")
    assert_eq(str_len(big_im), 5007)
    assert_eq(str_starts_with(big_im, "BIGMAP_abc"), 1)

    return 42
}}

fn main() -> i64 {{
    {tier_trigger}
    let r = {invoke}
    assert_eq(r, 42)
    let _ = stdout_write("POISON_MATRIX_OK\n")
    return 0
}}
"#,
            tier_trigger = tier_trigger,
            invoke = if run_mt {
                "thread_join(thread_spawn(|| run_poison_matrix()))"
            } else {
                "run_poison_matrix()"
            }
        )
    };

    let configs = [
        ("jit_st", "let _ = blake3_i64(1)", false, true),
        (
            "core_st",
            "let _ = env_get(\"TK_NONEXISTENT_VAR_999\")",
            false,
            false,
        ),
        (
            "core_mt",
            "let _ = env_get(\"TK_NONEXISTENT_VAR_999\")",
            true,
            false,
        ),
        ("full_st", "let _ = blake3_i64(1)", false, false),
        ("full_mt", "let _ = blake3_i64(1)", true, false),
    ];

    for (label, trigger, is_mt, use_jit) in configs {
        let src = td.path().join(format!("poison_{label}.tek"));
        std::fs::write(&src, make_src(trigger, is_mt)).unwrap();
        if use_jit {
            let mut cmd = tektite_cmd();
            cmd.args(["run", "--jit", src.to_str().unwrap()]);
            let (ok, out, err) =
                run_with_timeout(cmd, Duration::from_secs(15)).expect("jit poison");
            assert!(
                ok && out.trim() == "POISON_MATRIX_OK",
                "POISON MATRIX FAILED in {label}:\nstdout={out}\nstderr={err}"
            );
        } else {
            let bin = td.path().join(format!("poison_{label}_bin"));
            let b = tektite_cmd()
                .args([
                    "build",
                    "--release",
                    src.to_str().unwrap(),
                    "-o",
                    bin.to_str().unwrap(),
                ])
                .output()
                .expect("build poison");
            assert!(
                b.status.success(),
                "build {label} failed:\nstderr={}",
                String::from_utf8_lossy(&b.stderr)
            );
            let (ok, out, err) = run_with_timeout(Command::new(&bin), Duration::from_secs(10))
                .unwrap_or_else(|e| panic!("{label} error: {e}"));
            assert!(
                ok && out.trim() == "POISON_MATRIX_OK",
                "POISON MATRIX FAILED in {label}:\nstdout={out}\nstderr={err}"
            );
        }
    }
}

/// Suite 3: Steady-state RSS retention soak (`RSS(4N) - RSS(N)` must stay flat).
/// Catches retention leaks that Valgrind/LSan report as "0 bytes lost" because they are
/// still referenced in global/TLS tables and freed at `atexit`.
#[test]
fn suite3_steady_state_rss_retention_4x_soak() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("rss_soak.tek");
    std::fs::write(
        &src,
        r#"
fn leave_buf() -> i64 {
    let b = bytebuf_new(60000)
    for i in 0..60000 { let _ = buf_push(b, 65) }
    return buf_len(b)
}

fn leave_arr() -> i64 {
    let a = intarr_new(8000)
    for i in 0..8000 { let _ = arr_push(a, i) }
    return arr_len(a)
}

fn make_5kb_buf() -> i64 {
    let b = buf_new(5000)
    let _ = buf_push(b, 65)
    return b
}

fn leave_vec_map() -> i64 {
    var v: Vec<i64> = Vec.new()
    for i in 0..4000 { v.push(i) }
    var mp: Map<i64, i64> = Map.new()
    for i in 0..500 { mp.set(i, i * 2) }
    return v.len() + mp.len()
}

fn letters(size: i64) -> Str {
    let b = buf_new(size)
    for i in 0..size { let _ = buf_push(b, 97) }
    let s = buf_to_str(b, 0, size)
    let _ = buf_free(b)
    return s
}

fn work_case(kind: i64, rounds: i64) -> i64 {
    if kind == 4 {
        // MT 50KB strings + str_arena_mark/reset
        let text = letters(50000)
        var n = 0
        for r in 0..rounds {
            let m = str_arena_mark()
            let copy = f"{text}!"
            n = n + str_len(copy)
            let _ = str_arena_reset(m)
        }
        return n
    }
    if kind == 5 {
        // MT 1 outer mark + 120 inner marks (half reset, half un-reset!) + 120 x 5KB strings
        let text = letters(5000)
        var n = 0
        for r in 0..rounds {
            let outer = str_arena_mark()
            for i in 0..120 {
                let inner = str_arena_mark()
                if (i & 1) == 0 {
                    let _ = str_arena_reset(inner)
                }
                let copy = str_to_upper(text)
                n = n + str_len(copy)
            }
            let _ = str_arena_reset(outer)
        }
        return n
    }
    if kind == 6 {
        // Repeated svec_new/svec_push(5KB)/svec_free + smap_new/smap_set(5KB)/smap_free churn
        let pad = letters(5000)
        var n = 0
        for r in 0..rounds {
            let m = str_arena_mark()
            let sv = svec_new()
            let sm = smap_new()
            for i in 0..10 {
                let s = f"req_{r}_{i}_{pad}"
                let _ = svec_push(sv, s)
                let _ = smap_set(sm, f"k_{i}", s)
            }
            n = n + svec_len(sv) + smap_len(sm)
            let _ = svec_free(sv)
            let _ = smap_free(sm)
            let _ = str_arena_reset(m)
        }
        return n
    }
    if kind == 7 {
        // SQLite prepared stmt + regex churn in Full RT
        let db = sqlite_open_str(":memory:")
        let _ = sqlite_exec_str(db, "CREATE TABLE kv (k TEXT, v TEXT);")
        let re = regex_compile("item_[0-9]+")
        var n = 0
        for r in 0..rounds {
            let m = str_arena_mark()
            let st = sqlite_prepare(db, "INSERT INTO kv VALUES (?1, ?2)")
            let _ = sqlite_bind_str(st, 1, f"k_{r}")
            let _ = sqlite_bind_str(st, 2, f"item_{r}_value_payload_0123456789")
            let _ = sqlite_step(st)
            let _ = sqlite_finalize(st)
            let _ = sqlite_exec_str(db, "DELETE FROM kv;")
            let _ = regex_is_match(re, f"hello item_{r} world")
            n = n + 1
            let _ = str_arena_reset(m)
        }
        let _ = regex_free(re)
        let _ = sqlite_close(db)
        return n
    }
    if kind == 14 {
        let s64 = letters(64)
        let s4095 = letters(4095)
        let s4096 = letters(4096)
        let s4097 = letters(4097)
        let s16k = letters(16384)
        var n = 0
        for r in 0..rounds {
            let m = str_arena_mark()
            n = n + str_len(f"{s64}!") + str_len(f"{s4095}!") + str_len(f"{s4096}!") + str_len(f"{s4097}!") + str_len(f"{s16k}!")
            let _ = str_arena_reset(m)
        }
        return n
    }
    return 0
}

fn main() -> i64 {
    let kind = str_to_i64(cli_arg(0), 1)
    let rounds = str_to_i64(cli_arg(1), 500)
    if kind == 1 {
        for i in 0..rounds { let _ = thread_join(thread_spawn(|| leave_buf())) }
        return 0
    }
    if kind == 2 {
        for i in 0..rounds { let _ = thread_join(thread_spawn(|| leave_arr())) }
        return 0
    }
    if kind == 3 {
        for i in 0..rounds { let _ = thread_join(thread_spawn(|| leave_vec_map())) }
        return 0
    }
    if kind == 8 {
        // Single-threaded >64 nested marks + 50KB strings (never spawns any thread!)
        let text = letters(5000)
        var n = 0
        for r in 0..rounds {
            let outer = str_arena_mark()
            for i in 0..120 {
                let inner = str_arena_mark()
                if (i & 1) == 0 { let _ = str_arena_reset(inner) }
                n = n + str_len(str_to_upper(text))
            }
            let _ = str_arena_reset(outer)
        }
        return if n > 0 { 0 } else { 1 }
    }
    if kind == 9 {
        // Middle-size 256 B buf churn (freed_buf.md case 1)
        for i in 0..rounds {
            let b = buf_new(256)
            let _ = buf_push(b, 65)
            let _ = buf_free(b)
        }
        return 0
    }
    if kind == 10 {
        // Middle-size 64-item arr churn (freed_buf.md case 4)
        for i in 0..rounds {
            let a = arr_new(64)
            let _ = arr_push(a, 65)
            let _ = arr_free(a)
        }
        return 0
    }
    if kind == 11 {
        // 5,000 live 64 B bufs at once per round (freed_buf.md case 2)
        let all = arr_new(5000)
        for i in 0..5000 { let _ = arr_push(all, 0) }
        for r in 0..rounds {
            for i in 0..5000 { let _ = arr_set(all, i, buf_new(64)) }
            for i in 0..5000 { let _ = buf_free(arr_get(all, i)) }
        }
        return arr_free(all)
    }
    if kind == 12 {
        // Cross-thread 5 KB buf returned from worker and freed by parent (freed_buf.md case 3)
        for i in 0..rounds {
            let b = thread_join(thread_spawn(|| make_5kb_buf()))
            let _ = buf_free(b)
        }
        return 0
    }
    if kind == 13 {
        // ST Str arena boundary sweep across 64/4095/4096/4097/16384 B (0x7E inline + large heap nodes)
        let s64 = letters(64)
        let s4095 = letters(4095)
        let s4096 = letters(4096)
        let s4097 = letters(4097)
        let s16k = letters(16384)
        var n = 0
        for r in 0..rounds {
            let m = str_arena_mark()
            n = n + str_len(f"{s64}!") + str_len(f"{s4095}!") + str_len(f"{s4096}!") + str_len(f"{s4097}!") + str_len(f"{s16k}!")
            let _ = str_arena_reset(m)
        }
        return if n > 0 { 0 } else { 1 }
    }
    if kind == 14 {
        // MT Str arena boundary sweep across 64/4095/4096/4097/16384 B (0x7D inline + large heap nodes)
        let _ = thread_join(thread_spawn(|| work_case(14, rounds)))
        return 0
    }
    let _ = thread_join(thread_spawn(|| work_case(kind, rounds)))
    return 0
}
"#,
    )
    .expect("write rss_soak.tek");

    let bin = td.path().join("rss_soak_bin");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build rss_soak");
    assert!(
        b.status.success(),
        "build rss_soak failed:\nstderr={}",
        String::from_utf8_lossy(&b.stderr)
    );

    // (kind, name, n1, n4, max_allowed_growth_kb)
    // Each scenario allocates 15-80 MB total over n4 rounds if leaking; flat retention keeps delta < 6 MB.
    let scenarios: &[(i64, &str, &str, &str, u64)] = &[
        (1, "thread_leave_buf_60kb", "400", "1600", 4 * 1024),
        (2, "thread_leave_arr_64kb", "400", "1600", 4 * 1024),
        (3, "thread_leave_vec_map", "400", "1600", 4 * 1024),
        (4, "mt_50kb_str_arena", "400", "1600", 4 * 1024),
        (5, "mt_120_nested_marks_5kb", "100", "400", 4 * 1024),
        (6, "svec_smap_create_free_churn_5kb", "200", "800", 6 * 1024),
        (7, "sqlite_regex_churn", "400", "1600", 6 * 1024),
        (8, "st_120_nested_marks_5kb", "100", "400", 4 * 1024),
        (9, "small_buf_256b_churn", "50000", "200000", 4 * 1024),
        (10, "small_arr_64_churn", "50000", "200000", 4 * 1024),
        (11, "many_64b_bufs_burst", "100", "400", 4 * 1024),
        (12, "cross_thread_5kb_buf_free", "5000", "20000", 4 * 1024),
        (13, "st_str_arena_boundary_sweep", "400", "1600", 4 * 1024),
        (14, "mt_str_arena_boundary_sweep", "400", "1600", 4 * 1024),
    ];

    let mut failures = Vec::new();
    for &(kind, name, n1, n4, max_delta_kb) in scenarios {
        let ks = kind.to_string();
        let rss1 = run_and_measure_peak_rss_kb(&bin, &[&ks, n1], Duration::from_secs(20))
            .unwrap_or_else(|e| panic!("soak {name} (n={n1}) failed: {e}"));
        let rss4 = run_and_measure_peak_rss_kb(&bin, &[&ks, n4], Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("soak {name} (n={n4}) failed: {e}"));
        let delta = rss4.saturating_sub(rss1);
        eprintln!(
            "[RSS soak] {name}: n={n1} -> {rss1} KB, n={n4} -> {rss4} KB, delta={delta} KB (limit {max_delta_kb} KB)"
        );
        if delta > max_delta_kb {
            failures.push(format!(
                "{name}: RSS grew by {delta} KB ({rss1} KB -> {rss4} KB, limit {max_delta_kb} KB)"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "Steady-state RSS retention leaks detected:\n{}",
        failures.join("\n")
    );
}

/// Suite 4: Live-pipe interactive `stdout_flush()` matrix across all tiers and stdout APIs.
#[test]
fn suite4_live_pipe_stdout_flush_all_tiers_and_apis() {
    let td = tempfile::tempdir().expect("tempdir");

    let apis = [
        (
            "stdout_write_fstr",
            "let _ = stdout_write(f\"ready {n}\\n\")",
        ),
        (
            "stdout_write_var",
            "let s = f\"ready {n}\\n\"\n    let _ = stdout_write(s)",
        ),
        ("str_print_fstr", "let _ = str_print(f\"ready {n}\")"),
        (
            "sbuf_write_stdout",
            "let _ = sbuf_begin()\n    let _ = sbuf_push_str(\"ready \")\n    let _ = sbuf_push_i64(n)\n    let _ = sbuf_push_str(\"\\n\")\n    let _ = sbuf_write_stdout()",
        ),
    ];
    let tiers = [
        ("none", ""),
        ("core", "let _ = env_get(\"TK_NONEXISTENT_VAR_999\")"),
        ("full", "let _ = blake3_i64(1)"),
    ];

    for (tname, trigger) in tiers {
        for (aname, write_stmt) in apis {
            let src = td.path().join(format!("flush_{tname}_{aname}.tek"));
            let bin = td.path().join(format!("flush_{tname}_{aname}_bin"));
            std::fs::write(
                &src,
                format!(
                    r#"
fn main() -> i64 {{
    {trigger}
    let n = 1
    {write_stmt}
    let _ = stdout_flush()
    let _ = time_sleep_ms(1500)
    return 0
}}
"#
                ),
            )
            .unwrap();
            let b = tektite_cmd()
                .args([
                    "build",
                    "--release",
                    src.to_str().unwrap(),
                    "-o",
                    bin.to_str().unwrap(),
                ])
                .output()
                .expect("build flush test");
            assert!(
                b.status.success(),
                "build flush_{tname}_{aname} failed:\nstderr={}",
                String::from_utf8_lossy(&b.stderr)
            );
            let t0 = Instant::now();
            let mut child = Command::new(&bin)
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn flush test");
            let mut reader = BufReader::new(child.stdout.take().expect("piped stdout"));
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .expect("read flushed line before sleep");
            let dt = t0.elapsed();
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(
                line, "ready 1\n",
                "flush_{tname}_{aname}: unexpected output {line:?}"
            );
            assert!(
                dt < Duration::from_millis(800),
                "flush_{tname}_{aname} did NOT flush before sleep (took {dt:?})"
            );
        }
    }
}

/// Suite 5: Cross-thread `TkBuf`/`TkArr` handoff, concurrent pipe, 1.05M slot reclamation,
/// cross-thread grow, and unpooled (>64 concurrent) thread-exit liveness.
#[test]
fn suite5_cross_thread_buf_handoff_and_slot_reclaim() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("cross_thread_bufs.tek");
    std::fs::write(
        &src,
        r#"
fn handoff_maker(c: i64) -> i64 {
    for i in 0..10 {
        let b = buf_new(64)
        let _ = buf_push(b, 65 + i)
        let _ = chan_send(c, b)
    }
    return 0
}

fn pipe_maker(c: i64, count: i64) -> i64 {
    for i in 0..count {
        let b = buf_new(64)
        let _ = buf_push(b, 65 + (i & 15))
        let _ = chan_send(c, b)
    }
    return 0
}

fn grow_maker(c: i64) -> i64 {
    let b = buf_new(64)
    let _ = buf_push(b, 42)
    let a = arr_new(16)
    let _ = arr_push(a, 99)
    let _ = chan_send(c, b)
    let _ = chan_send(c, a)
    return 0
}

fn overflow_worker(gate: i64, out_c: i64, id: i64) -> i64 {
    let b = buf_new(128)
    let _ = buf_push(b, 65 + (id % 26))
    let _ = chan_send(out_c, b)
    let _ = chan_recv(gate)
    return 0
}

fn main() -> i64 {
    // 1. Channel handoff after worker job returns (20 rounds, 10 bufs each)
    let hc = chan_new(64)
    for r in 0..20 {
        let _ = thread_join(thread_spawn(|| handoff_maker(hc)))
        for i in 0..10 {
            let b = chan_recv(hc)
            assert_eq(buf_get(b, 0), 65 + i)
            let _ = buf_free(b)
        }
    }

    // 2. Concurrent pipe while worker finishes and returns (20 rounds x 2,000 bufs)
    let pc = chan_new(64)
    for r in 0..20 {
        let t = thread_spawn(|| pipe_maker(pc, 2000))
        for i in 0..2000 {
            let b = chan_recv(pc)
            assert_eq(buf_get(b, 0), 65 + (i & 15))
            let _ = buf_free(b)
        }
        let _ = thread_join(t)
    }

    // 3. Cross-thread slot exhaustion regression: 1,050,000 bufs (> 1,048,576 table cap!)
    let t_big = thread_spawn(|| pipe_maker(pc, 1050000))
    for i in 0..1050000 {
        let b = chan_recv(pc)
        if buf_get(b, 0) != 65 + (i & 15) {
            return 2
        }
        let _ = buf_free(b)
    }
    let _ = thread_join(t_big)

    // 4. Cross-thread buf_grow / arr_grow from small slab -> medium pool -> free
    let gc = chan_new(8)
    for r in 0..500 {
        let _ = thread_join(thread_spawn(|| grow_maker(gc)))
        let b = chan_recv(gc)
        let a = chan_recv(gc)
        for k in 0..600 { let _ = buf_push(b, k & 255) }
        for k in 0..100 { let _ = arr_push(a, k) }
        assert_eq(buf_get(b, 0), 42)
        assert_eq(buf_len(b), 601)
        assert_eq(arr_get(a, 0), 99)
        assert_eq(arr_len(a), 101)
        let _ = buf_free(b)
        let _ = arr_free(a)
    }

    // 5. Unpooled (>64 concurrent) thread exit: handles must stay alive past OS thread exit
    //    and reclaim cleanly when freed by main!
    let gate = chan_new(128)
    let out_c = chan_new(128)
    let ths = arr_new(80)
    for i in 0..80 {
        let _ = arr_push(ths, thread_spawn(|| overflow_worker(gate, out_c, i)))
    }
    for i in 0..80 { let _ = chan_send(gate, 1) }
    for i in 0..80 { let _ = thread_join(arr_get(ths, i)) }
    for i in 0..80 {
        let b = chan_recv(out_c)
        let v = buf_get(b, 0)
        if v < 65 || v > 90 {
            return 3
        }
        let _ = buf_free(b)
    }
    let _ = arr_free(ths)

    let _ = stdout_write("CROSS_THREAD_BUF_OK\n")
    return 0
}
"#,
    )
    .expect("write cross_thread_bufs.tek");

    let bin = td.path().join("cross_thread_bufs_bin");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build cross_thread_bufs");
    assert!(
        b.status.success(),
        "build cross_thread_bufs failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let (ok, out, err) = run_with_timeout(Command::new(&bin), Duration::from_secs(30))
        .expect("run cross_thread_bufs");
    assert!(
        ok && out.trim() == "CROSS_THREAD_BUF_OK",
        "cross_thread_bufs failed:\nstdout={out}\nstderr={err}"
    );
}

/// Suite 6: Exhaustive allocator boundary sweep, live-burst cap stress, cross-thread
/// ownership matrix (`Buf`/`Arr`/`Obj`/`Enum`/`Sync`), and exact internal high-water-mark
/// assertions (`rt_mem_stats`) across ST and MT.
#[test]
fn suite6_allocator_boundary_burst_and_hwm_matrix() {
    let td = tempfile::tempdir().expect("tempdir");

    // 6A: Single-threaded exact HWM check across every buf/arr size-class boundary,
    // multi-tier grow ladder, and 5,000-live burst for Buf/Arr/Obj/Enum/Map/SkeyMap.
    let st_src = td.path().join("hwm_st.tek");
    std::fs::write(
        &st_src,
        r#"
struct SmallObj {
    pub a: i64,
    pub b: i64,
    pub c: i64,
}

struct BigObj {
    pub f0: i64, pub f1: i64, pub f2: i64, pub f3: i64, pub f4: i64,
    pub f5: i64, pub f6: i64, pub f7: i64, pub f8: i64, pub f9: i64,
}

enum Msg {
    Empty,
    Pair(i64, i64),
}

fn churn_buf_boundaries(rounds: i64) -> i64 {
    let sizes = arr_new(32)
    let _ = arr_push(sizes, 0)
    let _ = arr_push(sizes, 1)
    let _ = arr_push(sizes, 15)
    let _ = arr_push(sizes, 16)
    let _ = arr_push(sizes, 63)
    let _ = arr_push(sizes, 64)
    let _ = arr_push(sizes, 65)
    let _ = arr_push(sizes, 127)
    let _ = arr_push(sizes, 128)
    let _ = arr_push(sizes, 129)
    let _ = arr_push(sizes, 255)
    let _ = arr_push(sizes, 256)
    let _ = arr_push(sizes, 257)
    let _ = arr_push(sizes, 511)
    let _ = arr_push(sizes, 512)
    let _ = arr_push(sizes, 513)
    let _ = arr_push(sizes, 1024)
    let _ = arr_push(sizes, 4095)
    let _ = arr_push(sizes, 4096)
    let _ = arr_push(sizes, 4097)
    let _ = arr_push(sizes, 65535)
    let _ = arr_push(sizes, 65536)
    let _ = arr_push(sizes, 131072)
    let _ = arr_push(sizes, 262144)
    let _ = arr_push(sizes, 262145)
    let _ = arr_push(sizes, 524288)
    let _ = arr_push(sizes, 1048576)
    let _ = arr_push(sizes, 2097152)
    let _ = arr_push(sizes, 2097153)
    let n = arr_len(sizes)
    var acc = 0
    for r in 0..rounds {
        for i in 0..n {
            let b = buf_new(arr_get(sizes, i))
            let _ = buf_push(b, 65 + (i & 15))
            acc = acc + buf_get(b, 0)
            let _ = buf_free(b)
        }
    }
    let _ = arr_free(sizes)
    return acc
}

fn churn_arr_boundaries(rounds: i64) -> i64 {
    let sizes = arr_new(32)
    let _ = arr_push(sizes, 0)
    let _ = arr_push(sizes, 1)
    let _ = arr_push(sizes, 15)
    let _ = arr_push(sizes, 16)
    let _ = arr_push(sizes, 17)
    let _ = arr_push(sizes, 31)
    let _ = arr_push(sizes, 32)
    let _ = arr_push(sizes, 33)
    let _ = arr_push(sizes, 63)
    let _ = arr_push(sizes, 64)
    let _ = arr_push(sizes, 65)
    let _ = arr_push(sizes, 128)
    let _ = arr_push(sizes, 512)
    let _ = arr_push(sizes, 4096)
    let _ = arr_push(sizes, 32768)
    let _ = arr_push(sizes, 32769)
    let _ = arr_push(sizes, 65536)
    let _ = arr_push(sizes, 262144)
    let _ = arr_push(sizes, 262145)
    let n = arr_len(sizes)
    var acc = 0
    for r in 0..rounds {
        for i in 0..n {
            let a = arr_new(arr_get(sizes, i))
            let _ = arr_push(a, i + 1)
            acc = acc + arr_get(a, 0)
            let _ = arr_free(a)
        }
    }
    let _ = arr_free(sizes)
    return acc
}

fn churn_grow_ladders(rounds: i64) -> i64 {
    var acc = 0
    for r in 0..rounds {
        // Step a small 64 B buf across 64 -> 128 -> 256 -> 512 -> 4096 -> 65536 -> 300000 -> 2200000
        let b = buf_new(64)
        let _ = buf_resize(b, 100)
        let _ = buf_resize(b, 200)
        let _ = buf_resize(b, 400)
        let _ = buf_resize(b, 4096)
        let _ = buf_resize(b, 65536)
        let _ = buf_resize(b, 300000)
        let _ = buf_resize(b, 2200000)
        acc = acc + buf_len(b)
        let _ = buf_free(b)

        // Step a small 16-item arr across 16 -> 32 -> 64 -> 256 -> 4096 -> 40000
        let a = arr_new(16)
        let _ = arr_resize(a, 24)
        let _ = arr_resize(a, 48)
        let _ = arr_resize(a, 200)
        let _ = arr_resize(a, 4096)
        let _ = arr_resize(a, 40000)
        acc = acc + arr_len(a)
        let _ = arr_free(a)
    }
    return acc
}

fn burst_buf_size(sz: i64, rounds: i64) -> i64 {
    let all = arr_new(5000)
    for i in 0..5000 { let _ = arr_push(all, 0) }
    var acc = 0
    for r in 0..rounds {
        for i in 0..5000 {
            let b = buf_new(sz)
            let _ = buf_push(b, 65 + (i & 7))
            let _ = arr_set(all, i, b)
        }
        for i in 0..5000 {
            let b = arr_get(all, i)
            acc = acc + buf_get(b, 0)
            let _ = buf_free(b)
        }
    }
    let _ = arr_free(all)
    return acc
}

fn burst_arr_size(sz: i64, rounds: i64) -> i64 {
    let all = arr_new(5000)
    for i in 0..5000 { let _ = arr_push(all, 0) }
    var acc = 0
    for r in 0..rounds {
        for i in 0..5000 {
            let a = arr_new(sz)
            let _ = arr_push(a, i)
            let _ = arr_set(all, i, a)
        }
        for i in 0..5000 {
            let a = arr_get(all, i)
            acc = acc + arr_get(a, 0)
            let _ = arr_free(a)
        }
    }
    let _ = arr_free(all)
    return acc
}

fn churn_composites(rounds: i64) -> i64 {
    var acc = 0
    for r in 0..rounds {
        let s = SmallObj { a: r, b: r + 1, c: r + 2 }
        let big = BigObj {
            f0: r, f1: 1, f2: 2, f3: 3, f4: 4,
            f5: 5, f6: 6, f7: 7, f8: 8, f9: r + 9
        }
        let m = Msg.Pair(s.a, big.f9)
        var mp: Map<i64, i64> = Map.new()
        mp.set(1, s.b)
        var smp: Map<Str, i64> = Map.new()
        smp.set("k", big.f9)
        match m {
            Msg.Pair(x, y) => { acc = acc + x + y + mp.get(1, 0) + smp.get("k") }
            Msg.Empty => {}
        }
    }
    return acc
}

fn main() -> i64 {
    // Warm up every size class and composite table
    let _ = churn_buf_boundaries(2)
    let _ = churn_arr_boundaries(2)
    let _ = churn_grow_ladders(2)
    let _ = churn_composites(10)

    let buf_hwm0 = rt_mem_stats(1)
    let arr_hwm0 = rt_mem_stats(2)
    let slab0 = rt_mem_stats(3)
    let med0 = rt_mem_stats(4)
    let obj_hwm0 = rt_mem_stats(6)
    let enum_hwm0 = rt_mem_stats(7)
    let map_hwm0 = rt_mem_stats(8)
    let smap_hwm0 = rt_mem_stats(9)

    let _ = churn_buf_boundaries(200)
    let _ = churn_arr_boundaries(200)
    let _ = churn_grow_ladders(20)
    let _ = churn_composites(2000)

    assert_eq(rt_mem_stats(1), buf_hwm0)
    assert_eq(rt_mem_stats(2), arr_hwm0)
    assert_eq(rt_mem_stats(3), slab0)
    assert_eq(rt_mem_stats(4), med0)
    assert_eq(rt_mem_stats(6), obj_hwm0)
    assert_eq(rt_mem_stats(7), enum_hwm0)
    assert_eq(rt_mem_stats(8), map_hwm0)
    assert_eq(rt_mem_stats(9), smap_hwm0)

    // Simultaneous 5,000-live burst across 64/128/256/512 B bufs & 16/32/64-item arrs:
    // After round 1 fills the peak working set, rounds 2..5 MUST add 0 slots, 0 slabs, 0 med chunks!
    let _ = burst_buf_size(64, 1)
    let _ = burst_buf_size(128, 1)
    let _ = burst_buf_size(256, 1)
    let _ = burst_buf_size(512, 1)
    let _ = burst_arr_size(16, 1)
    let _ = burst_arr_size(32, 1)
    let _ = burst_arr_size(64, 1)

    let b_hwm1 = rt_mem_stats(1)
    let a_hwm1 = rt_mem_stats(2)
    let slab1 = rt_mem_stats(3)
    let med1 = rt_mem_stats(4)

    let _ = burst_buf_size(64, 4)
    let _ = burst_buf_size(128, 4)
    let _ = burst_buf_size(256, 4)
    let _ = burst_buf_size(512, 4)
    let _ = burst_arr_size(16, 4)
    let _ = burst_arr_size(32, 4)
    let _ = burst_arr_size(64, 4)

    assert_eq(rt_mem_stats(1), b_hwm1)
    assert_eq(rt_mem_stats(2), a_hwm1)
    assert_eq(rt_mem_stats(3), slab1)
    assert_eq(rt_mem_stats(4), med1)

    let _ = stdout_write("HWM_ST_OK\n")
    return 0
}
"#,
    )
    .expect("write hwm_st.tek");

    // 6B: Multi-threaded cross-thread ownership & exhaustion matrix
    // (`Buf`/`Arr`/`Obj`/`Enum`/`Map`/`SKeyMap`/`SoA`/`Sync`), 20-bit generation wraparound,
    // reverse main->workers reclamation, and 2 waves of 80 unpooled overflow threads
    // verifying exact TkMtThreadState recycling!
    let mt_src = td.path().join("hwm_mt.tek");
    std::fs::write(
        &mt_src,
        r#"
struct SmallObj {
    pub a: i64,
    pub b: i64,
}

struct BigObj {
    pub f0: i64, pub f1: i64, pub f2: i64, pub f3: i64, pub f4: i64,
    pub f5: i64, pub f6: i64, pub f7: i64, pub f8: i64, pub f9: i64,
}

enum Msg {
    None,
    Data(i64, i64),
}

fn mt_producer(c_buf: i64, c_arr: i64, c_obj: i64, c_enum: i64, rounds: i64) -> i64 {
    for i in 0..rounds {
        let sz = if (i & 3) == 0 { 64 } else if (i & 3) == 1 { 128 } else if (i & 3) == 2 { 256 } else { 5000 }
        let b = buf_new(sz)
        let _ = buf_push(b, 65 + (i & 15))
        let _ = sync_chan_send(c_buf, b)

        let asz = if (i & 1) == 0 { 16 } else { 64 }
        let a = arr_new(asz)
        let _ = arr_push(a, i)
        let _ = sync_chan_send(c_arr, a)

        let obj = __obj_new(if (i & 1) == 0 { 4 } else { 12 })
        let _ = __obj_set(obj, 0, i + 7)
        let _ = sync_chan_send(c_obj, obj)

        let en = __enum_make(1, i + 11, 0, 0)
        let _ = sync_chan_send(c_enum, en)
    }
    return 0
}

fn mt_comp_producer(c_map: i64, c_skey: i64, c_soa: i64, rounds: i64) -> i64 {
    for i in 0..rounds {
        let m: Map<i64, i64> = map_new()
        let _ = m.insert(i, i + 1)
        let _ = m.insert(i + 100000, i + 2)
        let _ = sync_chan_send(c_map, m)

        let sm: Map<Str, i64> = Map.new()
        let _ = sm.insert("short_k", i + 3)
        let _ = sm.insert("heap_key_exceeding_24_byte_inline_limit_alpha", i + 4)
        let _ = sm.insert("heap_key_to_delete_exceeding_24_byte_limit_beta", i + 5)
        let _ = sm.del("heap_key_to_delete_exceeding_24_byte_limit_beta")
        let _ = sync_chan_send(c_skey, sm)

        let s = soa_new(2, 4)
        let _ = soa_push2(s, i, i * 3)
        let _ = sync_chan_send(c_soa, s)
    }
    return 0
}

fn reverse_free_worker(ch: i64, count: i64) -> i64 {
    for i in 0..count {
        let b = sync_chan_recv(ch)
        if buf_get(b, 0) != 88 { return 1 }
        let _ = buf_free(b)
    }
    return 0
}

fn gen_wrap_worker() -> i64 {
    // 1,060,000 > 2^20 (1,048,576) forces full 20-bit MT generation wraparound on slot 1!
    for i in 0..1060000 {
        let b = buf_new(64)
        let _ = buf_push(b, i & 127)
        let _ = buf_free(b)
    }
    return 0
}

fn overflow_all_types(gate: i64, chs: i64, id: i64) -> i64 {
    let b = buf_new(192)
    let _ = buf_push(b, 65 + (id % 26))
    let a = arr_new(48)
    let _ = arr_push(a, id + 100)
    let o = __obj_new(12)
    let _ = __obj_set(o, 11, id + 200)
    let e = __enum_make(2, id + 300, 0, 0)
    let m: Map<i64, i64> = map_new()
    let _ = m.insert(7, id + 400)
    let sm: Map<Str, i64> = Map.new()
    let _ = sm.insert("overflow_long_heap_key_0123456789_abcdef", id + 500)
    let s = soa_new(2, 4)
    let _ = soa_push2(s, id, id + 600)
    let _ = sync_chan_send(arr_get(chs, 0), b)
    let _ = sync_chan_send(arr_get(chs, 1), a)
    let _ = sync_chan_send(arr_get(chs, 2), o)
    let _ = sync_chan_send(arr_get(chs, 3), e)
    let _ = sync_chan_send(arr_get(chs, 4), m)
    let _ = sync_chan_send(arr_get(chs, 5), sm)
    let _ = sync_chan_send(arr_get(chs, 6), s)
    let _ = sync_chan_recv(gate)
    return 0
}

fn run_mt_pipe(c_buf: i64, c_arr: i64, c_obj: i64, c_enum: i64, rounds: i64) -> i64 {
    let t = thread_spawn(|| mt_producer(c_buf, c_arr, c_obj, c_enum, rounds))
    for i in 0..rounds {
        let b = sync_chan_recv(c_buf)
        assert_eq(buf_get(b, 0), 65 + (i & 15))
        // Grow cross-thread on every 8th buffer to exercise remote_fl on grow too!
        if (i & 7) == 0 {
            let _ = buf_resize(b, 600)
            assert_eq(buf_len(b), 600)
        }
        let _ = buf_free(b)

        let a = sync_chan_recv(c_arr)
        assert_eq(arr_get(a, 0), i)
        if (i & 7) == 0 {
            let _ = arr_resize(a, 100)
            assert_eq(arr_len(a), 100)
        }
        let _ = arr_free(a)

        let o = sync_chan_recv(c_obj)
        assert_eq(__obj_get(o, 0), i + 7)
        let _ = __obj_free(o)

        let e = sync_chan_recv(c_enum)
        assert_eq(__enum_tag(e), 1)
        assert_eq(__enum_field(e, 0), i + 11)
        let _ = __enum_free(e)
    }
    let _ = thread_join(t)
    return 0
}

fn run_mt_comp_pipe(c_map: i64, c_skey: i64, c_soa: i64, rounds: i64) -> i64 {
    let t = thread_spawn(|| mt_comp_producer(c_map, c_skey, c_soa, rounds))
    for i in 0..rounds {
        let m: Map<i64, i64> = sync_chan_recv(c_map)
        assert_eq(m.get(i), i + 1)
        if (i & 15) == 0 {
            for k in 0..20 { let _ = m.insert(i + 200000 + k, k) }
        }
        let _ = map_free(m)

        let sm: Map<Str, i64> = sync_chan_recv(c_skey)
        assert_eq(sm.get("short_k"), i + 3)
        assert_eq(sm.get("heap_key_exceeding_24_byte_inline_limit_alpha"), i + 4)
        assert_eq(sm.has("heap_key_to_delete_exceeding_24_byte_limit_beta"), 0)
        if (i & 15) == 0 {
            let _ = sm.insert("consumer_added_long_heap_key_exceeding_24_bytes", i)
        }
        let _ = skeymap_free(sm)

        let s = sync_chan_recv(c_soa)
        assert_eq(soa_get(s, 1, 0), i * 3)
        if (i & 15) == 0 {
            for k in 0..10 { let _ = soa_push2(s, k, k * 2) }
        }
        let _ = soa_free(s)
    }
    let _ = thread_join(t)
    return 0
}

fn run_overflow_wave(gate: i64, chs: i64) -> i64 {
    let ths = arr_new(80)
    for i in 0..80 {
        let _ = arr_push(ths, thread_spawn(|| overflow_all_types(gate, chs, i)))
    }
    for i in 0..80 { let _ = sync_chan_send(gate, 1) }
    for i in 0..80 { let _ = thread_join(arr_get(ths, i)) }
    // All 80 threads (including 16+ unpooled OS threads!) have now exited BEFORE main reads/frees!
    for i in 0..80 {
        let b = sync_chan_recv(arr_get(chs, 0))
        let bv = buf_get(b, 0)
        if bv < 65 || bv > 90 { return 11 }
        let _ = buf_free(b)

        let a = sync_chan_recv(arr_get(chs, 1))
        let av = arr_get(a, 0)
        if av < 100 || av >= 180 { return 12 }
        let _ = arr_free(a)

        let o = sync_chan_recv(arr_get(chs, 2))
        let ov = __obj_get(o, 11)
        if ov < 200 || ov >= 280 { return 13 }
        let _ = __obj_free(o)

        let e = sync_chan_recv(arr_get(chs, 3))
        if __enum_tag(e) != 2 { return 14 }
        let ev = __enum_field(e, 0)
        if ev < 300 || ev >= 380 { return 15 }
        let _ = __enum_free(e)

        let m: Map<i64, i64> = sync_chan_recv(arr_get(chs, 4))
        let mv = m.get(7)
        if mv < 400 || mv >= 480 { return 16 }
        let _ = map_free(m)

        let sm: Map<Str, i64> = sync_chan_recv(arr_get(chs, 5))
        let smv = sm.get("overflow_long_heap_key_0123456789_abcdef")
        if smv < 500 || smv >= 580 { return 17 }
        let _ = skeymap_free(sm)

        let s = sync_chan_recv(arr_get(chs, 6))
        let sv = soa_get(s, 1, 0)
        if sv < 600 || sv >= 680 { return 18 }
        let _ = soa_free(s)
    }
    let _ = arr_free(ths)
    return 0
}

fn main() -> i64 {
    // 1. Sync primitive slot reuse past TK_SYNC_MAX_SLOTS (16,384): 20,000 sequential creates/frees!
    for i in 0..20000 {
        let m = mutex_new()
        let _ = mutex_free(m)
        let c = sync_chan_new(4)
        let _ = sync_chan_free(c)
        let at = atomic_new(i)
        assert_eq(atomic_load(at), i)
        let _ = atomic_free(at)
    }

    // 2. Cross-thread ownership & reclamation HWM check across Buf, Arr, Obj, Enum
    let c_buf = sync_chan_new(32)
    let c_arr = sync_chan_new(32)
    let c_obj = sync_chan_new(32)
    let c_enum = sync_chan_new(32)

    let _ = run_mt_pipe(c_buf, c_arr, c_obj, c_enum, 128)
    let _ = run_mt_pipe(c_buf, c_arr, c_obj, c_enum, 10000)

    // Across 10,000 concurrent cross-thread allocations over a 32-slot channel,
    // handle-table HWMs, slabs, and med-chunks must stay O(workers * channel_cap),
    // NEVER O(rounds)! (Using rt_mem_stats(5) accounts for how many pool workers
    // were woken under heavy CI scheduler load without weakening the per-worker bound.)
    let st1 = rt_mem_stats(5)
    assert(st1 <= 8)
    assert(rt_mem_stats(1) <= st1 * 40)
    assert(rt_mem_stats(2) <= st1 * 40)
    assert(rt_mem_stats(6) <= st1 * 40)
    assert(rt_mem_stats(7) <= st1 * 40)
    assert(rt_mem_stats(3) <= st1 * 65536)
    assert(rt_mem_stats(4) <= st1 * 2097152)

    // Also verify 1,000 sequential spawn/join waves (4,000 handles of each type) stay strictly bounded
    // to at most 1 slab and 1 med-chunk per worker thread woken across all 1,000 waves!
    for r in 0..1000 {
        let _ = run_mt_pipe(c_buf, c_arr, c_obj, c_enum, 4)
    }
    let st2 = rt_mem_stats(5)
    assert(st2 <= 32)
    assert(rt_mem_stats(1) <= st2 * 40)
    assert(rt_mem_stats(2) <= st2 * 40)
    assert(rt_mem_stats(6) <= st2 * 40)
    assert(rt_mem_stats(7) <= st2 * 40)
    assert(rt_mem_stats(3) <= st2 * 65536)
    assert(rt_mem_stats(4) <= st2 * 2097152)

    let _ = sync_chan_free(c_buf)
    let _ = sync_chan_free(c_arr)
    let _ = sync_chan_free(c_obj)
    let _ = sync_chan_free(c_enum)

    // 3. Cross-thread ownership & reclamation HWM check across Map<i64,i64>, Map<Str,i64>, SoA
    let c_map = sync_chan_new(32)
    let c_skey = sync_chan_new(32)
    let c_soa = sync_chan_new(32)
    let _ = run_mt_comp_pipe(c_map, c_skey, c_soa, 4000)
    let st3 = rt_mem_stats(5)
    assert(rt_mem_stats(8) <= st3 * 40)
    assert(rt_mem_stats(9) <= st3 * 40)
    assert(rt_mem_stats(10) <= st3 * 40)
    let _ = sync_chan_free(c_map)
    let _ = sync_chan_free(c_skey)
    let _ = sync_chan_free(c_soa)

    // 4. Reverse direction: main allocates 20,000 bufs freed by 4 concurrent workers
    let rch = sync_chan_new(64)
    let rw = arr_new(4)
    for w in 0..4 {
        let _ = arr_push(rw, thread_spawn(|| reverse_free_worker(rch, 5000)))
    }
    for i in 0..20000 {
        let b = buf_new(64)
        let _ = buf_push(b, 88)
        let _ = sync_chan_send(rch, b)
    }
    for w in 0..4 { assert_eq(thread_join(arr_get(rw, w)), 0) }
    let _ = arr_free(rw)
    let _ = sync_chan_free(rch)
    let hwm_after_rev = rt_mem_stats(1)
    assert(hwm_after_rev <= st3 * 40 + 200)

    // 5. 20-bit generation wraparound (>1,048,576 cycles on 1 slot)
    let gw = thread_spawn(|| gen_wrap_worker())
    let _ = thread_join(gw)
    assert(rt_mem_stats(1) <= hwm_after_rev + 8)

    // 6. Three consecutive 80-thread unpooled overflow waves (>64 pool cap) across ALL 7 handle types:
    //    Waves 2 & 3 MUST reuse Wave 1's retired TkMtThreadStates (without recycling, 3 waves would
    //    allocate 1 + 64 + 3*16 = 113+ states; with recycling, total stays bounded near 81!).
    let gate = sync_chan_new(128)
    let chs = arr_new(7)
    for k in 0..7 { let _ = arr_push(chs, sync_chan_new(128)) }

    assert_eq(run_overflow_wave(gate, chs), 0)
    let states_after_w1 = rt_mem_stats(5)
    assert_eq(run_overflow_wave(gate, chs), 0)
    assert_eq(run_overflow_wave(gate, chs), 0)
    let states_after_w3 = rt_mem_stats(5)
    assert(states_after_w3 <= states_after_w1 + 8)
    assert(states_after_w3 <= 96)

    for k in 0..7 { let _ = sync_chan_free(arr_get(chs, k)) }
    let _ = arr_free(chs)
    let _ = sync_chan_free(gate)

    let _ = stdout_write("HWM_MT_OK\n")
    return 0
}
"#,
    )
    .expect("write hwm_mt.tek");

    for (label, src_path, expected) in [
        ("hwm_st", &st_src, "HWM_ST_OK"),
        ("hwm_mt", &mt_src, "HWM_MT_OK"),
    ] {
        let bin = td.path().join(format!("{label}_bin"));
        let b = tektite_cmd()
            .args([
                "build",
                "--release",
                src_path.to_str().unwrap(),
                "-o",
                bin.to_str().unwrap(),
            ])
            .output()
            .expect("build hwm test");
        assert!(
            b.status.success(),
            "build {label} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&b.stdout),
            String::from_utf8_lossy(&b.stderr)
        );
        let (ok, out, err) = run_with_timeout(Command::new(&bin), Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{label} error: {e}"));
        assert!(
            ok && out.trim() == expected,
            "{label} failed:\nstdout={out}\nstderr={err}"
        );
    }
}

/// Suite 7: Default ThreadSanitizer (`-fsanitize=thread`) and AddressSanitizer + LeakSanitizer
/// (`-fsanitize=address`) concurrency & lifetime gate covering cross-thread
/// `Buf`/`Arr`/`Obj`/`Enum`/`Map`/`SKeyMap`/`SoA` handoff, MPMC contention, concurrent
/// double-free races, cross-thread grow/rehash, and multi-wave unpooled (>64) thread exit.
#[test]
fn suite7_tsan_and_asan_lsan_concurrency_gate() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let require_deep = std::env::var("TEKTITE_REQUIRE_DEEP_VERIFY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let td = tempfile::tempdir().expect("tempdir");

    let probe_c = td.path().join("san_probe.c");
    std::fs::write(&probe_c, "int main(void) { return 0; }\n").unwrap();

    let src = td.path().join("san_concurrency.tek");
    std::fs::write(
        &src,
        r#"
fn pipe_worker(chs: i64, count: i64) -> i64 {
    let c_buf = arr_get(chs, 0)
    let c_arr = arr_get(chs, 1)
    let c_obj = arr_get(chs, 2)
    let c_enum = arr_get(chs, 3)
    let c_map = arr_get(chs, 4)
    let c_skey = arr_get(chs, 5)
    let c_soa = arr_get(chs, 6)
    for i in 0..count {
        let b = buf_new(if (i & 1) == 0 { 64 } else { 256 })
        let _ = buf_push(b, 65 + (i & 15))
        let _ = sync_chan_send(c_buf, b)

        let a = arr_new(if (i & 1) == 0 { 16 } else { 64 })
        let _ = arr_push(a, i)
        let _ = sync_chan_send(c_arr, a)

        let o = __obj_new(if (i & 1) == 0 { 4 } else { 12 })
        let _ = __obj_set(o, 0, i)
        let _ = sync_chan_send(c_obj, o)

        let e = __enum_make(1, i, 0, 0)
        let _ = sync_chan_send(c_enum, e)

        let m: Map<i64, i64> = map_new()
        let _ = m.insert(i, i + 1)
        let _ = sync_chan_send(c_map, m)

        let sm: Map<Str, i64> = Map.new()
        let _ = sm.insert("tsan_long_heap_key_exceeding_24_bytes_01234", i + 2)
        let _ = sm.insert("tsan_del_heap_key_exceeding_24_bytes_56789", i + 3)
        let _ = sm.del("tsan_del_heap_key_exceeding_24_bytes_56789")
        let _ = sync_chan_send(c_skey, sm)

        let s = soa_new(2, 4)
        let _ = soa_push2(s, i, i * 2)
        let _ = sync_chan_send(c_soa, s)
    }
    return 0
}

fn mpmc_producer(ch: i64, count: i64) -> i64 {
    for i in 0..count {
        let b = buf_new(if (i & 1) == 0 { 64 } else { 512 })
        let _ = buf_push(b, 65 + (i & 15))
        let _ = sync_chan_send(ch, b)
    }
    return 0
}

fn mpmc_consumer(ch: i64, count: i64) -> i64 {
    for i in 0..count {
        let b = sync_chan_recv(ch)
        let v = buf_get(b, 0)
        if v < 65 || v > 80 { return 1 }
        let _ = buf_free(b)
    }
    return 0
}

fn df_racer_all(hs: i64) -> i64 {
    let _ = buf_free(arr_get(hs, 0))
    let _ = arr_free(arr_get(hs, 1))
    let _ = map_free(arr_get(hs, 2))
    let _ = skeymap_free(arr_get(hs, 3))
    let _ = soa_free(arr_get(hs, 4))
    return 0
}

fn overflow_worker(gate: i64, chs: i64, id: i64) -> i64 {
    let b = buf_new(128)
    let _ = buf_push(b, 65 + (id % 26))
    let o = __obj_new(12)
    let _ = __obj_set(o, 11, id + 100)
    let e = __enum_make(2, id + 200, 0, 0)
    let m: Map<i64, i64> = map_new()
    let _ = m.insert(1, id + 300)
    let sm: Map<Str, i64> = Map.new()
    let _ = sm.insert("overflow_tsan_long_heap_key_0123456789_xyz", id + 400)
    let s = soa_new(2, 4)
    let _ = soa_push2(s, id, id + 500)
    let _ = sync_chan_send(arr_get(chs, 0), b)
    let _ = sync_chan_send(arr_get(chs, 1), o)
    let _ = sync_chan_send(arr_get(chs, 2), e)
    let _ = sync_chan_send(arr_get(chs, 3), m)
    let _ = sync_chan_send(arr_get(chs, 4), sm)
    let _ = sync_chan_send(arr_get(chs, 5), s)
    let _ = sync_chan_recv(gate)
    return 0
}

fn main() -> i64 {
    // 1. Single-producer / consumer pipe across all 7 handle types + cross-thread grow/rehash
    let chs = arr_new(7)
    for k in 0..7 { let _ = arr_push(chs, sync_chan_new(32)) }

    let t = thread_spawn(|| pipe_worker(chs, 1000))
    for i in 0..1000 {
        let b = sync_chan_recv(arr_get(chs, 0))
        if buf_get(b, 0) != 65 + (i & 15) { return 2 }
        if (i & 15) == 0 { let _ = buf_resize(b, 600) }
        let _ = buf_free(b)

        let a = sync_chan_recv(arr_get(chs, 1))
        if arr_get(a, 0) != i { return 3 }
        if (i & 15) == 0 { let _ = arr_resize(a, 100) }
        let _ = arr_free(a)

        let o = sync_chan_recv(arr_get(chs, 2))
        if __obj_get(o, 0) != i { return 4 }
        let _ = __obj_free(o)

        let e = sync_chan_recv(arr_get(chs, 3))
        if __enum_tag(e) != 1 || __enum_field(e, 0) != i { return 5 }
        let _ = __enum_free(e)

        let m: Map<i64, i64> = sync_chan_recv(arr_get(chs, 4))
        if m.get(i) != i + 1 { return 11 }
        if (i & 15) == 0 {
            for j in 0..20 { let _ = m.insert(i + 10000 + j, j) }
        }
        let _ = map_free(m)

        let sm: Map<Str, i64> = sync_chan_recv(arr_get(chs, 5))
        if sm.get("tsan_long_heap_key_exceeding_24_bytes_01234") != i + 2 { return 12 }
        if sm.has("tsan_del_heap_key_exceeding_24_bytes_56789") != 0 { return 13 }
        if (i & 15) == 0 {
            let _ = sm.insert("consumer_rehash_long_heap_key_0123456789", i)
        }
        let _ = skeymap_free(sm)

        let s = sync_chan_recv(arr_get(chs, 6))
        if soa_get(s, 1, 0) != i * 2 { return 14 }
        if (i & 15) == 0 {
            for j in 0..8 { let _ = soa_push2(s, j, j) }
        }
        let _ = soa_free(s)
    }
    let _ = thread_join(t)
    for k in 0..7 { let _ = sync_chan_free(arr_get(chs, k)) }
    let _ = arr_free(chs)

    // 2. 4-producer x 4-consumer MPMC contention
    let mch = sync_chan_new(64)
    let mps = arr_new(4)
    let mcs = arr_new(4)
    for k in 0..4 {
        let _ = arr_push(mps, thread_spawn(|| mpmc_producer(mch, 250)))
        let _ = arr_push(mcs, thread_spawn(|| mpmc_consumer(mch, 250)))
    }
    for k in 0..4 {
        let _ = thread_join(arr_get(mps, k))
        if thread_join(arr_get(mcs, k)) != 0 { return 15 }
    }
    let _ = arr_free(mps)
    let _ = arr_free(mcs)
    let _ = sync_chan_free(mch)

    // 3. Concurrent double-free races across Buf, Arr, Map, SKeyMap, SoA
    for d in 0..100 {
        let hs = arr_new(5)
        let b = buf_new(64)
        let a = arr_new(16)
        let m: Map<i64, i64> = map_new()
        let _ = m.insert(1, 2)
        let sm: Map<Str, i64> = Map.new()
        let _ = sm.insert("df_race_long_heap_key_0123456789_abcdef", 3)
        let s = soa_new(2, 4)
        let _ = soa_push2(s, 4, 5)
        let _ = arr_push(hs, b)
        let _ = arr_push(hs, a)
        let _ = arr_push(hs, m)
        let _ = arr_push(hs, sm)
        let _ = arr_push(hs, s)
        let rt = thread_spawn(|| df_racer_all(hs))
        let _ = buf_free(b)
        let _ = arr_free(a)
        let _ = map_free(m)
        let _ = skeymap_free(sm)
        let _ = soa_free(s)
        let _ = thread_join(rt)
        let _ = arr_free(hs)
    }

    // 4. 2 waves of 80 concurrent threads exercising unpooled (>64) thread exit + state recycling
    //    AND saving stale handles from Wave 1 to verify cross-incarnation rejection in Wave 2!
    let gate = sync_chan_new(128)
    let ochs = arr_new(6)
    for k in 0..6 { let _ = arr_push(ochs, sync_chan_new(128)) }
    let stale_w1 = arr_new(6)
    for w in 0..2 {
        let ths = arr_new(80)
        for i in 0..80 {
            let _ = arr_push(ths, thread_spawn(|| overflow_worker(gate, ochs, i)))
        }
        for i in 0..80 { let _ = sync_chan_send(gate, 1) }
        for i in 0..80 { let _ = thread_join(arr_get(ths, i)) }
        for i in 0..80 {
            let b = sync_chan_recv(arr_get(ochs, 0))
            let bv = buf_get(b, 0)
            if bv < 65 || bv > 90 { return 6 }
            let _ = buf_free(b)
            let o = sync_chan_recv(arr_get(ochs, 1))
            let ov = __obj_get(o, 11)
            if ov < 100 || ov >= 180 { return 7 }
            let _ = __obj_free(o)
            let e = sync_chan_recv(arr_get(ochs, 2))
            if __enum_tag(e) != 2 { return 8 }
            let _ = __enum_free(e)
            let m: Map<i64, i64> = sync_chan_recv(arr_get(ochs, 3))
            let mv = m.get(1)
            if mv < 300 || mv >= 380 { return 9 }
            let _ = map_free(m)
            let sm: Map<Str, i64> = sync_chan_recv(arr_get(ochs, 4))
            let smv = sm.get("overflow_tsan_long_heap_key_0123456789_xyz")
            if smv < 400 || smv >= 480 { return 10 }
            let _ = skeymap_free(sm)
            let s = sync_chan_recv(arr_get(ochs, 5))
            let sv = soa_get(s, 1, 0)
            if sv < 500 || sv >= 580 { return 16 }
            let _ = soa_free(s)
            if w == 0 && i == 79 {
                let _ = arr_push(stale_w1, b)
                let _ = arr_push(stale_w1, o)
                let _ = arr_push(stale_w1, e)
                let _ = arr_push(stale_w1, m)
                let _ = arr_push(stale_w1, sm)
                let _ = arr_push(stale_w1, s)
            }
        }
        let _ = arr_free(ths)
    }
    for k in 0..6 { let _ = sync_chan_free(arr_get(ochs, k)) }
    let _ = arr_free(ochs)
    let _ = sync_chan_free(gate)

    // 5. Adversarial forged / boundary / cross-incarnation stale handle torture across all 7 types
    let bad = arr_new(16)
    let _ = arr_push(bad, 0)
    let _ = arr_push(bad, -1)
    let _ = arr_push(bad, 9223372036854775807)
    let _ = arr_push(bad, -9223372036854775807)
    // Forged TID=1 with huge OOB slot index, boundary TID=4095, OOB TID=4096
    let _ = arr_push(bad, (1 << 52) | (1 << 32) | 999999)
    let _ = arr_push(bad, (4095 << 52) | (1 << 32) | 1)
    let _ = arr_push(bad, (4096 << 52) | (1 << 32) | 1)
    for k in 0..6 { let _ = arr_push(bad, arr_get(stale_w1, k)) }
    let nbad = arr_len(bad)
    for bi in 0..nbad {
        let h = arr_get(bad, bi)
        if buf_len(h) != 0 { return 21 }
        if buf_get(h, 0) != -1 { return 22 }
        let _ = buf_push(h, 1)
        let _ = buf_resize(h, 16)
        if buf_free(h) != 0 { return 23 }

        if arr_len(h) != 0 { return 24 }
        if arr_get(h, 0) != 0 { return 25 }
        let _ = arr_push(h, 1)
        if arr_free(h) != 0 { return 26 }

        if __obj_get(h, 0) != 0 { return 27 }
        let _ = __obj_set(h, 0, 9)
        if __obj_free(h) != 0 { return 28 }

        if __enum_tag(h) != -1 { return 29 }
        if __enum_free(h) != 0 { return 30 }

        if map_len(h) != 0 { return 31 }
        if map_get(h, 1, -7) != -7 { return 32 }
        if map_free(h) != 0 { return 33 }

        if skeymap_len(h) != 0 { return 34 }
        if skeymap_get(h, "k") != 0 { return 35 }
        if skeymap_free(h) != 0 { return 36 }

        if soa_len(h) != 0 { return 37 }
        if soa_get(h, 0, 0) != 0 { return 38 }
        if soa_free(h) != 0 { return 39 }
    }
    let _ = arr_free(bad)
    let _ = arr_free(stale_w1)

    // 6. Zero-capacity boundary handles created on a worker, grown/shrunk/freed on main (UBSan memcpy(NULL,0) check!)
    let zch = sync_chan_new(8)
    let zt = thread_spawn(|| {
        let zb = buf_new(0)
        let za = arr_new(0)
        let zm: Map<i64, i64> = map_with_capacity(0)
        let zsm: Map<Str, i64> = skeymap_with_capacity(0)
        let zs = soa_new(2, 0)
        let _ = sync_chan_send(zch, zb)
        let _ = sync_chan_send(zch, za)
        let _ = sync_chan_send(zch, zm)
        let _ = sync_chan_send(zch, zsm)
        let _ = sync_chan_send(zch, zs)
        return 0
    })
    let zb = sync_chan_recv(zch)
    let _ = buf_resize(zb, 0)
    let _ = buf_push(zb, 42)
    if buf_get(zb, 0) != 42 { return 41 }
    let _ = buf_resize(zb, 0)
    let _ = buf_free(zb)

    let za = sync_chan_recv(zch)
    let _ = arr_resize(za, 0)
    let _ = arr_push(za, 99)
    if arr_get(za, 0) != 99 { return 42 }
    let _ = arr_free(za)

    let zm: Map<i64, i64> = sync_chan_recv(zch)
    let _ = zm.insert(5, 55)
    if zm.get(5) != 55 { return 43 }
    let _ = map_free(zm)

    let zsm: Map<Str, i64> = sync_chan_recv(zch)
    let _ = zsm.insert("zero_cap_key", 66)
    if zsm.get("zero_cap_key") != 66 { return 44 }
    let _ = skeymap_free(zsm)

    let zs = sync_chan_recv(zch)
    let _ = soa_push2(zs, 7, 77)
    if soa_get(zs, 1, 0) != 77 { return 45 }
    let _ = soa_free(zs)

    let _ = thread_join(zt)
    let _ = sync_chan_free(zch)
    return 0
}
"#,
    )
    .expect("write san_concurrency.tek");

    for san in ["thread", "address,undefined"] {
        let probe_out = td.path().join(format!("probe_{}", san.replace(',', "_")));
        let probe = Command::new("cc")
            .args([
                &format!("-fsanitize={san}"),
                "-fno-sanitize-recover=all",
                "-pthread",
                probe_c.to_str().unwrap(),
                "-o",
                probe_out.to_str().unwrap(),
            ])
            .output();
        let supported = probe.as_ref().is_ok_and(|o| o.status.success());
        if !supported {
            if require_deep {
                panic!(
                    "TEKTITE_REQUIRE_DEEP_VERIFY=1 requires -fsanitize={san} support, probe failed: {:?}",
                    probe.map(|o| String::from_utf8_lossy(&o.stderr).to_string())
                );
            }
            eprintln!("[san gate] skipping -fsanitize={san}: host cc lacks sanitizer runtime");
            continue;
        }
        let bin = td.path().join(format!("san_{}_bin", san.replace(',', "_")));
        let mut build_cmd = tektite_cmd();
        build_cmd.env("TEKTITE_SANITIZE", san).args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ]);
        let b = build_cmd.output().expect("build sanitizer test");
        assert!(
            b.status.success(),
            "build -fsanitize={san} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&b.stdout),
            String::from_utf8_lossy(&b.stderr)
        );
        let (ok, out, err) = run_with_timeout(Command::new(&bin), Duration::from_secs(120))
            .unwrap_or_else(|e| panic!("-fsanitize={san} execution error: {e}"));
        assert!(
            ok && err.trim().is_empty(),
            "-fsanitize={san} FAILED!\nstdout={out}\nstderr={err}"
        );
    }
}

/// Suite 8: Cranelift JIT (`tektite run`) vs Release C11 (`tektite build --release`) differential
/// parity on cross-thread `Buf`/`Arr`/`Map`/`SKeyMap`/`SoA` handoff, grow/rehash, and stale/forged
/// handle rejection.
#[test]
fn suite8_jit_vs_release_mt_composite_and_stale_handle_parity() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("mt_parity.tek");
    std::fs::write(
        &src,
        r#"
fn worker(chs: i64) -> i64 {
    let b = buf_new(64)
    let _ = buf_push(b, 72)
    let _ = buf_push(b, 105)
    let a = arr_new(16)
    let _ = arr_push(a, 12345)
    let m: Map<i64, i64> = map_new()
    let _ = m.insert(42, 9001)
    let sm: Map<Str, i64> = Map.new()
    let _ = sm.insert("parity_long_heap_key_0123456789_abcdef", 777)
    let s = soa_new(2, 4)
    let _ = soa_push2(s, 11, 22)
    let _ = sync_chan_send(arr_get(chs, 0), b)
    let _ = sync_chan_send(arr_get(chs, 1), a)
    let _ = sync_chan_send(arr_get(chs, 2), m)
    let _ = sync_chan_send(arr_get(chs, 3), sm)
    let _ = sync_chan_send(arr_get(chs, 4), s)
    return 0
}

fn main() -> i64 {
    let chs = arr_new(5)
    for k in 0..5 { let _ = arr_push(chs, sync_chan_new(8)) }
    let t = thread_spawn(|| worker(chs))
    let b = sync_chan_recv(arr_get(chs, 0))
    let a = sync_chan_recv(arr_get(chs, 1))
    let m: Map<i64, i64> = sync_chan_recv(arr_get(chs, 2))
    let sm: Map<Str, i64> = sync_chan_recv(arr_get(chs, 3))
    let s = sync_chan_recv(arr_get(chs, 4))
    let _ = thread_join(t)

    let _ = buf_resize(b, 1024)
    let _ = arr_resize(a, 128)
    for k in 0..32 { let _ = m.insert(100 + k, k) }
    let _ = sm.insert("extra_long_heap_key_0123456789_abcdef", 888)
    for k in 0..16 { let _ = soa_push2(s, k, k * 5) }

    let acc = buf_get(b, 0) + buf_get(b, 1) + buf_len(b)
        + arr_get(a, 0) + arr_len(a)
        + m.get(42) + m.get(131) + map_len(m)
        + sm.get("parity_long_heap_key_0123456789_abcdef")
        + sm.get("extra_long_heap_key_0123456789_abcdef")
        + soa_get(s, 1, 0) + soa_get(s, 1, 16) + soa_len(s)

    let f1 = buf_free(b) + buf_free(b)
    let f2 = arr_free(a) + arr_free(a)
    let f3 = map_free(m) + map_free(m)
    let f4 = skeymap_free(sm) + skeymap_free(sm)
    let f5 = soa_free(s) + soa_free(s)
    // Stale reads after free MUST return safe sentinel defaults identically across JIT and C11!
    let stale_ok = if buf_len(b) == 0 && arr_len(a) == 0 && map_len(m) == 0 && skeymap_len(sm) == 0 && soa_len(s) == 0 { 1 } else { 0 }

    for k in 0..5 { let _ = sync_chan_free(arr_get(chs, k)) }
    let _ = arr_free(chs)
    let _ = stdout_write(f"PARITY:{acc}:{f1}:{f2}:{f3}:{f4}:{f5}:{stale_ok}\n")
    return 0
}
"#,
    )
    .expect("write mt_parity.tek");

    // 1. Cranelift JIT run
    let jit = tektite_cmd()
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("jit run mt_parity");
    assert!(
        jit.status.success(),
        "JIT mt_parity failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );
    let jit_out = String::from_utf8_lossy(&jit.stdout).trim().to_string();

    // 2. Release C11 AOT run
    let bin = td.path().join("mt_parity_bin");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build mt_parity");
    assert!(
        b.status.success(),
        "build mt_parity failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let (ok, rel_out, rel_err) =
        run_with_timeout(Command::new(&bin), Duration::from_secs(30)).expect("run mt_parity");
    assert!(
        ok && rel_err.trim().is_empty(),
        "release mt_parity failed:\nstdout={rel_out}\nstderr={rel_err}"
    );
    assert_eq!(
        jit_out,
        rel_out.trim(),
        "JIT vs Release C11 MT parity mismatch!"
    );
    assert!(
        jit_out.ends_with(":0:0:1:1:1:1"),
        "unexpected parity output: {jit_out}"
    );
}

/// Suite 9: High-concurrency sync primitives (`rwlock_*`, lock-free `sync_chan` slab with
/// waiters-only signal elision & concurrent `sync_chan_free`) and native `net_poll_*` O(ready)
/// multiplexed reactor (`epoll`/`kqueue`/`WSAPoll`) across JIT, Release C11, Strict C11, TSan,
/// and ASan+LSan+UBSan.
#[test]
fn suite9_rwlock_sync_chan_and_net_poll_reactor_matrix() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("sync_and_reactor.tek");
    std::fs::write(
        &src,
        r#"
import std::net

fn rw_reader(rw: i64, a1: i64, a2: i64, iters: i64) -> i64 {
    var ok = 0
    var i = 0
    while i < iters {
        if rwlock_read_lock(rw) != 1 { return -1 }
        let v1 = atomic_load(a1)
        let v2 = atomic_load(a2)
        if rwlock_read_unlock(rw) != 1 { return -2 }
        if v1 == v2 { ok = ok + 1 }
        i = i + 1
    }
    return ok
}

fn rw_writer(rw: i64, a1: i64, a2: i64, iters: i64) -> i64 {
    var i = 0
    while i < iters {
        if rwlock_write_lock(rw) != 1 { return -1 }
        let _ = atomic_add(a1, 1)
        let _ = atomic_add(a2, 1)
        if rwlock_write_unlock(rw) != 1 { return -2 }
        i = i + 1
    }
    return iters
}

fn chan_receiver_until_close(ch: i64, got_cnt: i64) -> i64 {
    var sum = 0
    while true {
        let v = sync_chan_recv(ch)
        if v == 0 { break }
        sum = sum + v
        let _ = atomic_add(got_cnt, 1)
    }
    return sum
}

fn tcp_echo_client(port: i64, cid: i64, rounds: i64) -> i64 {
    let fd = net_tcp_connect("127.0.0.1", port, 5000)
    if fd < 0 { return -1 }
    let wbuf = buf_new(32)
    let rbuf = buf_new(32)
    var r = 0
    while r < rounds {
        buf_clear(wbuf)
        buf_push(wbuf, 65 + (cid % 26))
        buf_push(wbuf, 48 + (r % 10))
        buf_push(wbuf, 10)
        if net_write_buf(fd, wbuf, 0, 3) != 3 {
            buf_free(wbuf)
            buf_free(rbuf)
            net_close(fd)
            return -2
        }
        buf_clear(rbuf)
        while buf_len(rbuf) < 3 {
            let rn = net_read_buf(fd, rbuf, 3 - buf_len(rbuf))
            if rn <= 0 {
                buf_free(wbuf)
                buf_free(rbuf)
                net_close(fd)
                return -3
            }
        }
        if buf_get(rbuf, 0) != 65 + (cid % 26) || buf_get(rbuf, 1) != 48 + (r % 10) || buf_get(rbuf, 2) != 10 {
            buf_free(wbuf)
            buf_free(rbuf)
            net_close(fd)
            return -4
        }
        r = r + 1
    }
    buf_free(wbuf)
    buf_free(rbuf)
    net_close(fd)
    return rounds
}

fn tcp_reactor_server(lfd: i64, total_clients: i64) -> i64 {
    let p = net::reactor_new()
    if p <= 0 { return -10 }
    if net::reactor_add(p, lfd, 0, 1) != 1 { return -11 }

    let conn_fds = arr_new(64)
    let conn_rbufs = arr_new(64)
    var i = 0
    while i < 64 {
        arr_push(conn_fds, -1)
        arr_push(conn_rbufs, 0)
        i = i + 1
    }

    let out_tok = arr_new(32)
    let out_ev = arr_new(32)
    var closed = 0
    var echoed = 0
    var next_slot = 1

    while closed < total_clients {
        let n = net::reactor_wait(p, out_tok, out_ev, 32, 500)
        if n < 0 { break }
        var k = 0
        while k < n {
            let tok = arr_get(out_tok, k)
            let ev = arr_get(out_ev, k)
            if tok == 0 {
                while true {
                    let cfd = net::tcp_accept_nonblock(lfd)
                    if cfd < 0 { break }
                    let slot = next_slot
                    next_slot = next_slot + 1
                    arr_set(conn_fds, slot, cfd)
                    arr_set(conn_rbufs, slot, buf_new(64))
                    let _ = net::reactor_add(p, cfd, slot, 1)
                }
            } else {
                let cfd = arr_get(conn_fds, tok)
                let rbuf = arr_get(conn_rbufs, tok)
                if cfd >= 0 {
                    var done = 0
                    while true {
                        let rn = net::sock_read_buf_nonblock(cfd, rbuf, 64)
                        if rn == -2 { break }
                        if rn <= 0 {
                            done = 1
                            break
                        }
                        let bl = buf_len(rbuf)
                        var off = 0
                        while off < bl {
                            let wn = net::sock_write_buf_nonblock(cfd, rbuf, off, bl - off)
                            if wn > 0 {
                                off = off + wn
                            } else if wn == -2 {
                                let _ = net::reactor_mod(p, cfd, tok, 3)
                                break
                            } else {
                                done = 1
                                break
                            }
                        }
                        if off == bl {
                            echoed = echoed + (bl / 3)
                            buf_clear(rbuf)
                        }
                    }
                    if done == 1 || (ev & 4) != 0 {
                        if done == 1 {
                            let _ = net::reactor_del(p, cfd)
                            net_close(cfd)
                            buf_free(rbuf)
                            arr_set(conn_fds, tok, -1)
                            arr_set(conn_rbufs, tok, 0)
                            closed = closed + 1
                        }
                    }
                }
            }
            k = k + 1
        }
    }

    arr_free(out_tok)
    arr_free(out_ev)
    arr_free(conn_fds)
    arr_free(conn_rbufs)
    if net::reactor_free(p) != 1 { return -12 }
    if net::reactor_free(p) != 0 { return -13 }
    if net::reactor_add(p, lfd, 0, 1) != 0 { return -14 }
    if net::reactor_mod(p, lfd, 0, 1) != 0 { return -15 }
    if net::reactor_del(p, lfd) != 0 { return -16 }
    let t2 = arr_new(4)
    let e2 = arr_new(4)
    let stale_w = net::reactor_wait(p, t2, e2, 4, 1)
    arr_free(t2)
    arr_free(e2)
    if stale_w != -1 { return -17 }
    return echoed
}

fn poll_waiter_race(p: i64) -> i64 {
    let tok = arr_new(8)
    let ev = arr_new(8)
    var i = 0
    while i < 200 {
        let n = net_poll_wait(p, tok, ev, 8, 2)
        if n < 0 { break }
        i = i + 1
    }
    arr_free(tok)
    arr_free(ev)
    return 1
}

fn main() -> i64 {
    // 1. RwLock: 4 readers + 2 writers verifying linearizable pair invariant + stale rejection
    let rw = rwlock_new()
    let a1 = atomic_new(0)
    let a2 = atomic_new(0)
    let r1 = thread_spawn(|| rw_reader(rw, a1, a2, 400))
    let r2 = thread_spawn(|| rw_reader(rw, a1, a2, 400))
    let r3 = thread_spawn(|| rw_reader(rw, a1, a2, 400))
    let r4 = thread_spawn(|| rw_reader(rw, a1, a2, 400))
    let w1 = thread_spawn(|| rw_writer(rw, a1, a2, 200))
    let w2 = thread_spawn(|| rw_writer(rw, a1, a2, 200))
    let rsum = thread_join(r1) + thread_join(r2) + thread_join(r3) + thread_join(r4)
    let wsum = thread_join(w1) + thread_join(w2)
    if rsum != 1600 || wsum != 400 || atomic_load(a1) != 400 || atomic_load(a2) != 400 { return 1 }
    if rwlock_free(rw) != 1 || rwlock_free(rw) != 0 { return 2 }
    if rwlock_read_lock(rw) != 0 || rwlock_write_lock(rw) != 0 { return 3 }
    let _ = atomic_free(a1)
    let _ = atomic_free(a2)

    // 2. Lock-free SyncChan slab: exact non-pow2 logical cap=3 + concurrent free waking blocked recv
    let ch = sync_chan_new(3)
    if sync_chan_send(ch, 10) != 1 || sync_chan_send(ch, 20) != 1 || sync_chan_send(ch, 30) != 1 { return 4 }
    let got_cnt = atomic_new(0)
    let cr = thread_spawn(|| chan_receiver_until_close(ch, got_cnt))
    if sync_chan_send(ch, 40) != 1 { return 5 }
    // Wait until all 4 items are consumed, then free while receiver is blocked in sync_chan_recv!
    while atomic_load(got_cnt) < 4 { time_sleep_ms(1) }
    time_sleep_ms(5)
    if sync_chan_free(ch) != 1 || sync_chan_free(ch) != 0 { return 7 }
    if thread_join(cr) != 100 { return 8 }
    let _ = atomic_free(got_cnt)

    // 3. Native net_poll_* multiplexed TCP server (16 clients x 6 rounds)
    let lfd = net::tcp_listen_reuseport_on("127.0.0.1", 0, 256)
    if lfd < 0 { return 9 }
    let port = net_tcp_port(lfd)
    let srv = thread_spawn(|| tcp_reactor_server(lfd, 16))
    let cs = arr_new(16)
    var c = 0
    while c < 16 {
        let cid = c
        arr_push(cs, thread_spawn(|| tcp_echo_client(port, cid, 6)))
        c = c + 1
    }
    c = 0
    while c < 16 {
        if thread_join(arr_get(cs, c)) != 6 { return 10 + c }
        c = c + 1
    }
    arr_free(cs)
    if thread_join(srv) != 96 { return 30 }

    // 4. Concurrent net_poll_free vs net_poll_wait deferred teardown race
    var rr = 0
    while rr < 12 {
        let rp = net_poll_new()
        let _ = net_poll_add(rp, lfd, 7, 1)
        let wt1 = thread_spawn(|| poll_waiter_race(rp))
        let wt2 = thread_spawn(|| poll_waiter_race(rp))
        let _ = net_poll_mod(rp, lfd, 8, 1)
        if net_poll_free(rp) != 1 || net_poll_free(rp) != 0 { return 40 }
        let _ = thread_join(wt1)
        let _ = thread_join(wt2)
        rr = rr + 1
    }
    net_close(lfd)

    let _ = stdout_write("SUITE9_SYNC_REACTOR_OK\n")
    return 0
}
"#,
    )
    .expect("write sync_and_reactor.tek");

    // 1. Cranelift JIT (`TEKTITE_RUN_JIT=1` forces Rust/JIT runtime path!)
    let jit = tektite_cmd()
        .env("TEKTITE_RUN_JIT", "1")
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("jit run sync_and_reactor");
    assert!(
        jit.status.success()
            && String::from_utf8_lossy(&jit.stdout).trim() == "SUITE9_SYNC_REACTOR_OK",
        "JIT suite9 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // 2. Release C11 + Strict C11 (`-Wall -Wextra -Wshadow -Werror`)
    let bin_rel = td.path().join("sync_and_reactor_rel");
    let b_rel = tektite_cmd()
        .env("TEKTITE_CC_EXTRA", "-Wall -Wextra -Wshadow -Werror")
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin_rel.to_str().unwrap(),
        ])
        .output()
        .expect("build strict release suite9");
    assert!(
        b_rel.status.success(),
        "strict release build suite9 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b_rel.stdout),
        String::from_utf8_lossy(&b_rel.stderr)
    );
    let (ok_r, out_r, err_r) =
        run_with_timeout(Command::new(&bin_rel), Duration::from_secs(30)).expect("run rel suite9");
    assert!(
        ok_r && out_r.trim() == "SUITE9_SYNC_REACTOR_OK" && err_r.trim().is_empty(),
        "release suite9 failed:\nstdout={out_r}\nstderr={err_r}"
    );

    // 3. TSan + ASan/LSan/UBSan on Linux when host cc supports sanitizers
    #[cfg(target_os = "linux")]
    {
        let require_deep = std::env::var("TEKTITE_REQUIRE_DEEP_VERIFY")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let probe_c = td.path().join("probe_san9.c");
        std::fs::write(&probe_c, "int main(void) { return 0; }\n").expect("write probe_san9.c");
        for (label, san) in [("tsan", "thread"), ("asan_ubsan", "address,undefined")] {
            let probe_out = td.path().join(format!("probe9_{label}"));
            let probe = Command::new("cc")
                .args([
                    &format!("-fsanitize={san}"),
                    "-fno-sanitize-recover=all",
                    "-pthread",
                    probe_c.to_str().unwrap(),
                    "-o",
                    probe_out.to_str().unwrap(),
                ])
                .output();
            if !probe.as_ref().is_ok_and(|o| o.status.success()) {
                assert!(
                    !require_deep,
                    "TEKTITE_REQUIRE_DEEP_VERIFY=1 requires -fsanitize={san} support"
                );
                continue;
            }
            let bin_s = td.path().join(format!("sync_and_reactor_{label}"));
            let b_s = tektite_cmd()
                .env("TEKTITE_SANITIZE", san)
                .args([
                    "build",
                    "--release",
                    src.to_str().unwrap(),
                    "-o",
                    bin_s.to_str().unwrap(),
                ])
                .output()
                .expect("build sanitized suite9");
            assert!(
                b_s.status.success(),
                "build -fsanitize={san} suite9 failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&b_s.stdout),
                String::from_utf8_lossy(&b_s.stderr)
            );
            let (ok_s, out_s, err_s) =
                run_with_timeout(Command::new(&bin_s), Duration::from_secs(60))
                    .unwrap_or_else(|e| panic!("-fsanitize={san} suite9 error: {e}"));
            assert!(
                ok_s && out_s.trim() == "SUITE9_SYNC_REACTOR_OK" && err_s.trim().is_empty(),
                "-fsanitize={san} suite9 failed:\nstdout={out_s}\nstderr={err_s}"
            );
        }
    }
}
