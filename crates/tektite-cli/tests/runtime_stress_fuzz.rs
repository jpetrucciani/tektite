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
    let b = buf_new(60000)
    for i in 0..60000 { let _ = buf_push(b, 65) }
    return buf_len(b)
}

fn leave_arr() -> i64 {
    let a = arr_new(8000)
    for i in 0..8000 { let _ = arr_push(a, i) }
    return arr_len(a)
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
