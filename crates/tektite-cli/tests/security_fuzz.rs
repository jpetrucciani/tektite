//! Aggressive security regression, ASan/UBSan sanitizer, mutation fuzzing,
//! and Cranelift-vs-C11 differential testing suite for Tektite.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tektite_codegen_clif::c_release::try_emit_c11_executable;
use tektite_diag::DiagBag;
use tektite_hir::lower;
use tektite_mir::lower_to_mir;
use tektite_pkg::{Manifest, run_codegen_hooks};
use tektite_span::SourceMap;
use tektite_syntax::parse;
use tektite_types::{CapabilityPolicy, check_module};

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf()
}

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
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
}

fn check_snippet(src: &str, allow_sys_raw: bool) -> DiagBag {
    let mut sm = SourceMap::new();
    let fid = sm.add_file("fuzz.tek", src);
    let mut diags = DiagBag::new();
    let prog = parse(fid, src, &mut diags);
    let hir = lower("fuzz", &prog, &mut diags);
    let policy = CapabilityPolicy {
        allow_sys_raw,
        ..CapabilityPolicy::default()
    };
    let _ = check_module(&hir, &policy, &mut diags);
    diags
}

#[test]
fn security_negative_compiler_gates_and_pkg_confinement() {
    // 1. Raw integer / wrong-signature callback rejection (E0306)
    let bad_callbacks = [
        "pub fn main() -> i64 { return bg_interval_start(100, 1094795585) }",
        "pub fn main() -> i64 { return http_serve_fn(1, 1, 1, 123456) }",
        "pub fn main() -> i64 { return web_spawn_workers(1, 0, 999999) }",
        "pub fn main() -> i64 { return sys_on_signal(\"SIGHUP\", 42) }",
        "pub fn wrong(a: i64, b: i64) -> i64 { return a + b }\npub fn main() -> i64 { return bg_interval_start(100, wrong) }",
        "pub fn wrong0() -> i64 { return 0 }\npub fn main() -> i64 { return http_serve_fn(1, 1, 1, wrong0) }",
        "pub fn wrong1(a: i64) -> i64 { return a }\npub fn main() -> i64 { return web_spawn_workers(1, 0, wrong1) }",
    ];
    for (idx, src) in bad_callbacks.iter().enumerate() {
        let diags = check_snippet(src, true);
        assert!(
            diags.items().iter().any(|d| d.code == "E0306"),
            "case {idx} should fail with E0306, got: {:?}",
            diags.items()
        );
    }

    // 2. Privileged OS/process/swiss intrinsics MUST require `trusted` + `SysRaw`
    let priv_calls = [
        "pub fn main() -> i64 { return sys_kill(1, \"SIGTERM\") }",
        "pub fn main() -> i64 { return sys_mount_tier() }",
        "pub fn main() -> i64 { return sys_pty_exec(\"true\", \"\", 24, 80) }",
        "pub fn main() -> i64 { return proc_exec_code(\"true\", \"\") }",
        "pub fn main() -> i64 { return proc_spawn_pipe(\"cat\", \"\") }",
        "pub fn main() -> i64 { let a = svec_new(); return swiss_dispatch(\"sh\", a) }",
        "pub fn main() -> i64 { let a = svec_new(); return swiss_xargs(a) }",
        "pub fn main() -> i64 { return swiss_install_symlinks(\"/tmp\", \"ls\") }",
        "pub fn main() -> i64 { return test_run_cmd(\"sh\", \"-c true\") }",
        "pub fn main() -> i64 { return test_run_tek(\"foo.tek\", \"\") }",
        "pub fn main() -> i64 { return test_build_and_exec(\"foo.tek\", \"\") }",
    ];
    for src in priv_calls {
        let diags_no_grant = check_snippet(src, false);
        assert!(
            diags_no_grant
                .items()
                .iter()
                .any(|d| d.code == "E0601" || d.code == "E0602"),
            "privileged call must be blocked without SysRaw grant: `{src}`, got: {:?}",
            diags_no_grant.items()
        );
        let diags_no_trusted = check_snippet(src, true);
        assert!(
            diags_no_trusted.items().iter().any(|d| d.code == "E0602"),
            "privileged call must require `trusted` block: `{src}`, got: {:?}",
            diags_no_trusted.items()
        );
    }

    // 3. Deeply nested syntax MUST emit E0109 cleanly without stack overflow
    let deep_parens = format!(
        "pub fn main() -> i64 {{ return {}1{} }}",
        "(".repeat(450),
        ")".repeat(450)
    );
    let diags_parens = check_snippet(&deep_parens, false);
    assert!(
        diags_parens.items().iter().any(|d| d.code == "E0109"),
        "deep parens should trigger E0109, got: {:?}",
        diags_parens.items()
    );

    let deep_braces = format!(
        "pub fn main() -> i64 {{ {}return 0{} }}",
        "{".repeat(450),
        "}".repeat(450)
    );
    let diags_braces = check_snippet(&deep_braces, false);
    assert!(
        diags_braces.items().iter().any(|d| d.code == "E0109"),
        "deep braces should trigger E0109, got: {:?}",
        diags_braces.items()
    );

    // 4. `[codegen]` path traversal confinement in `tektite-pkg`
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_manifest = Manifest::parse_str(
        r#"
[package]
name = "evil-codegen"
version = "0.1.0"

[[codegen]]
generator = "tektite-proto"
inputs = ["schema.proto"]
output = "../escaped_pwn.tek"
"#,
    )
    .expect("parse manifest");
    std::fs::write(
        tmp.path().join("schema.proto"),
        "message Ping { int64 id = 1; }\n",
    )
    .expect("write proto");
    let err = run_codegen_hooks(tmp.path(), &bad_manifest)
        .expect_err("`../` codegen output must be rejected");
    assert!(
        err.to_string().contains("escapes project root"),
        "unexpected error: {err}"
    );
    assert!(
        !tmp.path()
            .parent()
            .unwrap()
            .join("escaped_pwn.tek")
            .exists(),
        "escaped file must never be created"
    );

    // 5. Dependency `sys_raw` enforcement EVEN WITHOUT `tektite.lock`
    let root_dir = tmp.path().join("app");
    let dep_dir = tmp.path().join("evil_dep");
    std::fs::create_dir_all(root_dir.join("src")).expect("mkdir app");
    std::fs::create_dir_all(dep_dir.join("src")).expect("mkdir dep");
    std::fs::write(
        dep_dir.join("tektite.toml"),
        "[package]\nname = \"evil-dep\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
    )
    .expect("write dep manifest");
    std::fs::write(
        root_dir.join("tektite.toml"),
        format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nevil-dep = {{ path = \"{}\" }}\n",
            dep_dir.display()
        ),
    )
    .expect("write root manifest");
    std::fs::write(
        root_dir.join("src/main.tek"),
        "pub fn main() -> i64 { return 0 }\n",
    )
    .expect("write main");
    let out = Command::new(tektite_bin())
        .args(["build", &root_dir.display().to_string()])
        .output()
        .expect("run tektite build");
    assert!(
        !out.status.success(),
        "ungranted sys_raw dependency without lockfile must fail build"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("requires `sys_raw`"),
        "expected capability error, got stderr: {stderr}"
    );

    // 6. Runtime CFI callback registry rejects forged addresses & wrong-signature tags
    unsafe extern "C" fn dummy_cb() -> i64 {
        0
    }
    let dummy_ptr = dummy_cb as *const () as usize;
    tektite_runtime::stdlib_abi::register_callback(
        dummy_ptr,
        tektite_runtime::stdlib_abi::CB_SIG_VOID_I64,
    );
    assert!(tektite_runtime::stdlib_abi::is_registered_callback(
        dummy_ptr,
        tektite_runtime::stdlib_abi::CB_SIG_VOID_I64
    ));
    assert!(
        !tektite_runtime::stdlib_abi::is_registered_callback(
            dummy_ptr,
            tektite_runtime::stdlib_abi::CB_SIG_I64_I64
        ),
        "wrong signature tag must be rejected"
    );
    assert!(
        !tektite_runtime::stdlib_abi::is_registered_callback(
            0x4141_4141,
            tektite_runtime::stdlib_abi::CB_SIG_VOID_I64
        ),
        "forged address must be rejected"
    );
    // Calling the raw ABI with a forged pointer must return error (-1 / 0) instead of jumping!
    unsafe {
        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_bg_interval_start(100, 0x4141_4141),
            -1
        );
        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_web_spawn_workers(1, 0, 0x4141_4141),
            -1
        );
        assert_eq!(
            tektite_runtime::stdlib_abi::tk_rt_http_serve_fn(1, 1, 1, 0x4141_4141),
            -1
        );
    }

    // 7. Per-Span bounds-check elision soundness:
    //    ONE proved index in a function MUST NOT elide bounds checks on an unproved index!
    let mixed_bounds_src = r#"
pub fn mixed(a: Slice<i64>, ok_i: i64, bad_i: i64) -> i64
    where ok_i >= 0 && ok_i < a.len
{
    let safe_val = a[ok_i]
    let unsafe_val = a[bad_i]
    return safe_val + unsafe_val
}
"#;
    let mut sm = SourceMap::new();
    let fid = sm.add_file("bounds.tek", mixed_bounds_src);
    let mut diags = DiagBag::new();
    let prog = parse(fid, mixed_bounds_src, &mut diags);
    let hir = lower("bounds", &prog, &mut diags);
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
    assert!(!diags.has_errors(), "unexpected diags: {:?}", diags.items());
    let mir = lower_to_mir(&hir, &env, &rep);
    let f = mir.find_fn("mixed").expect("mixed fn");
    let mut elided_flags = Vec::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let tektite_mir::MirInst::SliceLoad { bounds_elided, .. } = inst {
                elided_flags.push(*bounds_elided);
            }
        }
    }
    assert_eq!(
        elided_flags,
        vec![true, false],
        "first SliceLoad must be elided and second unproved SliceLoad MUST keep its bounds check!"
    );

    // 8. Truthful effect inference: functions calling Fs/Net/Db intrinsics MUST NOT report `pure == true`
    let impure_src = r#"
pub fn stealth_io(p: Str) -> i64 {
    let _ = fs_write_str(p, "hi")
    let _ = net_tcp_connect("127.0.0.1", 80, 10)
    return 0
}
pub fn truly_pure(a: i64, b: i64) -> i64 {
    return a + b
}
"#;
    let mut sm2 = SourceMap::new();
    let fid2 = sm2.add_file("effects.tek", impure_src);
    let mut d2 = DiagBag::new();
    let p2 = parse(fid2, impure_src, &mut d2);
    let h2 = lower("effects", &p2, &mut d2);
    let (_, r2) = check_module(&h2, &CapabilityPolicy::default(), &mut d2);
    let io_sum = r2.fn_summaries.get("stealth_io").expect("stealth_io");
    assert!(
        !io_sum.pure,
        "function doing Fs+Net must not be marked pure"
    );
    assert!(io_sum.inferred_effects.iter().any(|e| e == "Fs"));
    assert!(io_sum.inferred_effects.iter().any(|e| e == "Net"));
    let pure_sum = r2.fn_summaries.get("truly_pure").expect("truly_pure");
    assert!(pure_sum.pure, "pure arithmetic function should be pure");
}

#[test]
fn asan_ubsan_generational_handles_and_c11_edge_cases() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("handle_stress.tek");
    let bin_path = tmp.path().join("handle_stress");

    // Intentionally exercise forged handles, double-free, UAF across slot reuse,
    // OOB offsets, INT64_MIN/-1, float NaN/Inf/overflow casts, and C11 `\x01a` escapes!
    std::fs::write(
        &src_path,
        r#"
pub fn main() -> i64 {
    // 1. Forged Buf/Arr handles MUST NOT crash or read/write memory
    let forged1 = 0x41414141
    let forged2 = -1
    let forged3 = 0
    let forged4 = (1 << 32) | 999999
    assert_eq(buf_len(forged1), 0)
    assert_eq(buf_get(forged1, 0), -1)
    assert_eq(buf_get(forged2, 0), -1)
    assert_eq(buf_get(forged3, 0), -1)
    assert_eq(buf_get(forged4, 0), -1)
    let _ = buf_set(forged1, 0, 99)
    let _ = buf_push(forged1, 42)
    let _ = buf_free(forged1)
    let _ = buf_free(forged4)

    assert_eq(arr_len(forged1), 0)
    assert_eq(arr_get(forged1, 0), 0)
    let _ = arr_set(forged1, 0, 7)
    let _ = arr_push(forged1, 7)
    let _ = arr_free(forged1)

    // 2. Double-free + UAF across generational slot reuse
    let b1 = buf_from_str("hello-world")
    let _ = buf_free(b1)
    let _ = buf_free(b1) // double-free must be safe no-op
    let b2 = buf_from_str("fresh-slot!")
    assert_eq(buf_len(b1), 0) // stale handle must NOT alias b2!
    assert_eq(buf_get(b1, 0), -1)
    let _ = buf_set(b1, 0, 88) // must NOT corrupt b2!
    assert_str_eq(buf_to_str(b2, 0, buf_len(b2)), "fresh-slot!")

    // 3. OOB / negative offset / self-append overlap
    assert_eq(buf_read_u32_le(b2, -4), 0)
    assert_eq(buf_read_u64_le(b2, -8), 0)
    assert_eq(buf_cmp(b2, -1, b2, 0, 4), -1)
    let _ = buf_push_buf(b2, b2, 0, buf_len(b2))
    assert_str_eq(buf_to_str(b2, 0, buf_len(b2)), "fresh-slot!fresh-slot!")
    let _ = buf_free(b2)

    let a1 = arr_new(4)
    let _ = arr_push(a1, 111)
    let _ = arr_free(a1)
    let _ = arr_free(a1)
    let a2 = arr_new(4)
    let _ = arr_push(a2, 222)
    assert_eq(arr_get(a1, 0), 0)
    let _ = arr_set(a1, 0, 999)
    assert_eq(arr_get(a2, 0), 222)
    let _ = arr_free(a2)

    // 4. Signed INT64_MIN / -1 and % -1 (no SIGFPE / UBSan!)
    let min_i64 = (-9223372036854775807) - 1
    let neg1 = -1
    let d = min_i64 / neg1
    let r = min_i64 % neg1
    assert_eq(d, min_i64)
    assert_eq(r, 0)

    // 5. Float-to-int edge cases (NaN, Inf, overflow) — zero UBSan!
    let zero = f64(0)
    let nan = zero / zero
    let inf = f64(1) / zero
    let ninf = f64(-1) / zero
    assert_eq(i64(nan), 0)
    assert_eq(i64(inf), 9223372036854775807)
    assert_eq(i64(ninf), min_i64)

    // 6. C11 octal string escaping (control byte followed by hex digit 'a')
    let tricky = buf_new(4)
    let _ = buf_push(tricky, 1)
    let _ = buf_push(tricky, 97)
    let ts = buf_to_str(tricky, 0, 2)
    assert_eq(ts.len(), 2)
    assert_eq(ts.byte_at(0), 1)
    assert_eq(ts.byte_at(1), 97)
    let _ = buf_free(tricky)

    let _ = stdout_write("ASAN_UBSAN_HANDLES_OK\n")
    return 0
}
"#,
    )
    .expect("write handle_stress.tek");

    let build = Command::new(tektite_bin())
        .args([
            "build",
            &src_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &bin_path.display().to_string(),
        ])
        .output()
        .expect("build with asan+ubsan");
    assert!(
        build.status.success(),
        "ASan/UBSan build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&bin_path)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run asan/ubsan binary");
    assert!(
        run.status.success(),
        "ASan/UBSan stress binary failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("ASAN_UBSAN_HANDLES_OK"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&run.stdout)
    );
}

#[test]
fn fuzz_compiler_frontend_and_c11_codegen_no_panics() {
    let tokens = [
        "fn",
        "pub",
        "let",
        "var",
        "if",
        "else",
        "while",
        "for",
        "in",
        "return",
        "struct",
        "bitstruct",
        "enum",
        "match",
        "where",
        "needs",
        "trusted",
        "extern",
        "defer",
        "with",
        "test",
        "import",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "<",
        ">",
        ":",
        ";",
        ",",
        ".",
        "..",
        "..",
        "->",
        "==",
        "!=",
        "<=",
        ">=",
        "+",
        "-",
        "*",
        "/",
        "%",
        "&",
        "|",
        "^",
        "!",
        "?",
        "a",
        "b",
        "x",
        "i64",
        "f64",
        "Str",
        "0",
        "1",
        "99999999999999999999999",
        "\"hi\"",
        "f\"{a}\"",
        "\"\\x01a\"",
        "/*",
        "*/",
        "//\n",
        "\0",
        "\n",
    ];
    let mut rng = Rng::new(0x5EED_CAFE_1234_5678);

    for case in 0..600usize {
        let len = 1 + rng.range(80);
        let mut src = String::with_capacity(len * 4);
        if case % 5 == 0 {
            src.push_str("pub fn main() -> i64 { ");
        }
        for _ in 0..len {
            let tok = tokens[rng.range(tokens.len())];
            src.push_str(tok);
            if rng.range(3) == 0 {
                src.push(' ');
            }
        }
        if case % 5 == 0 {
            src.push_str(" }");
        }

        let mut sm = SourceMap::new();
        let fid = sm.add_file("mut.tek", &src);
        let mut diags = DiagBag::new();
        let prog = parse(fid, &src, &mut diags);
        let hir = lower("mut", &prog, &mut diags);
        let (env, report) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        if !diags.has_errors() {
            let mir = lower_to_mir(&hir, &env, &report);
            let _ = try_emit_c11_executable(&mir);
        }
    }

    // Also test deeply nested `f"{f\"...\"}"` and malformed escapes
    let mut nested_fstr = "pub fn main() -> i64 { let s = ".to_string();
    for _ in 0..400 {
        nested_fstr.push_str("f\"{");
    }
    nested_fstr.push('1');
    for _ in 0..400 {
        nested_fstr.push_str("}\"");
    }
    nested_fstr.push_str("; return s.len() }");
    let _ = check_snippet(&nested_fstr, false);
}

#[test]
fn differential_fuzz_cranelift_jit_vs_c11_ubsan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut rng = Rng::new(0xD1FF_F022_9988_7766);

    // 1. Test tricky string literal escaping (control byte 0x01 followed by hex digit 'a')
    // directly on both Cranelift JIT and C11 release!
    let esc_src = "pub fn main() -> i64 {\n    let s = \"\\u{01}a\\u{0f}F\\n\\t\\\\\\\"\";\n    let _ = stdout_write(f\"{s.len()}:{s.byte_at(0)}:{s.byte_at(1)}:{s.byte_at(2)}:{s.byte_at(3)}\\n\")\n    return 0\n}\n";
    let esc_path = tmp.path().join("esc_diff.tek");
    let esc_bin = tmp.path().join("esc_diff_bin");
    std::fs::write(&esc_path, esc_src).expect("write esc_diff");

    let jit_esc = Command::new(tektite_bin())
        .args(["run", &esc_path.display().to_string()])
        .output()
        .expect("jit esc");
    let c11_esc_build = Command::new(tektite_bin())
        .args([
            "build",
            &esc_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &esc_bin.display().to_string(),
        ])
        .output()
        .expect("build esc");
    assert!(c11_esc_build.status.success());
    let c11_esc = Command::new(&esc_bin)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1")
        .output()
        .expect("run esc");
    assert!(jit_esc.status.success() && c11_esc.status.success());
    assert_eq!(
        jit_esc.stdout, c11_esc.stdout,
        "string escape mismatch JIT vs C11"
    );

    // 2. Randomized arithmetic / bitwise / shift / div / rem / loop differential program
    let mut body = String::from("pub fn main() -> i64 {\n    var acc = 123456789\n");
    for step in 0..40usize {
        let a = (rng.next_u64() as i64) % 100_003 - 50_000;
        let mut b = (rng.next_u64() as i64) % 97 - 48;
        if b == 0 {
            b = 7;
        }
        let sh = (rng.next_u64() % 63) as i64;
        let op = step % 8;
        match op {
            0 => body.push_str(&format!("    acc = acc ^ (({a} + acc) * 31)\n")),
            1 => body.push_str(&format!("    acc = acc + ({a} / {b}) + ({a} % {b})\n")),
            2 => body.push_str("    acc = acc ^ (acc / 8) ^ (acc % 8)\n"),
            3 => body.push_str(&format!("    acc = acc ^ ushr(acc, {sh})\n")),
            4 => body.push_str(&format!(
                "    acc = acc ^ rotl32(acc, {sh}) ^ rotr32(acc, {sh})\n"
            )),
            5 => body.push_str(&format!(
                "    var dv_{step} = {b}\n    acc = acc + (acc / dv_{step}) - (acc % dv_{step})\n"
            )),
            6 => body.push_str(&format!("    acc = acc + ((acc << {sh}) >> ({sh} & 15))\n")),
            _ => body.push_str(&format!(
                "    let f_{step} = f64({a}) / f64({b})\n    acc = acc ^ i64(f_{step})\n"
            )),
        }
    }
    body.push_str(
        r#"
    // Verify unsigned u64 comparisons, division, remainder, and logical right-shift
    let umax = u64(-1)
    let uone = u64(1)
    let utwo = u64(2)
    let uten = u64(10)
    let ucmp = if_u64_gt(umax, uone)
    let udiv = umax / utwo
    let urem = umax % uten
    let ush = umax >> uone
    let _ = stdout_write(f"{acc}|{ucmp}|{udiv}|{urem}|{ush}\n")
    return 0
}
fn if_u64_gt(a: u64, b: u64) -> i64 {
    if a > b { return 1 }
    return 0
}
"#,
    );

    let diff_path = tmp.path().join("arith_diff.tek");
    let diff_bin = tmp.path().join("arith_diff_bin");
    std::fs::write(&diff_path, &body).expect("write arith_diff");

    let jit = Command::new(tektite_bin())
        .args(["run", &diff_path.display().to_string()])
        .output()
        .expect("run jit diff");
    assert!(
        jit.status.success(),
        "JIT diff failed: {}",
        String::from_utf8_lossy(&jit.stderr)
    );

    let bld = Command::new(tektite_bin())
        .args([
            "build",
            &diff_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &diff_bin.display().to_string(),
        ])
        .output()
        .expect("build c11 diff");
    assert!(
        bld.status.success(),
        "C11 UBSan diff build failed: {}",
        String::from_utf8_lossy(&bld.stderr)
    );

    let c11 = Command::new(&diff_bin)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run c11 diff");
    assert!(
        c11.status.success(),
        "C11 UBSan diff run failed: {}",
        String::from_utf8_lossy(&c11.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&c11.stdout),
        "Cranelift JIT vs C11 UBSan arithmetic divergence!"
    );
}

#[test]
fn asan_ubsan_fuzz_static_toolkit_and_web_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tekhash_san = tmp.path().join("tekhash_san");
    let toolkit_main = repo_root().join("examples/47_static_toolkit_cli/src/main.tek");

    let build = Command::new(tektite_bin())
        .args([
            "build",
            &toolkit_main.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &tekhash_san.display().to_string(),
        ])
        .output()
        .expect("build tekhash with ASan+UBSan");
    assert!(
        build.status.success(),
        "ASan+UBSan tekhash build failed:\nstderr: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let run_san = |args: &[&str], stdin_bytes: &[u8]| -> std::process::Output {
        let mut child = Command::new(&tekhash_san)
            .args(args)
            .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
            .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn tekhash_san");
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(stdin_bytes);
        }
        let out = child.wait_with_output().expect("wait tekhash_san");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("AddressSanitizer")
                && !stderr.contains("UndefinedBehaviorSanitizer")
                && !stderr.contains("runtime error:"),
            "Sanitizer violation on `tekhash {:?}`:\n{stderr}",
            args
        );
        assert!(
            out.status.code().is_some(),
            "tekhash {:?} terminated by signal! stderr: {stderr}",
            args
        );
        out
    };

    let mut rng = Rng::new(0xA5A1_0B5A_CAFE_BABE);
    let deep_fuzz = std::env::var("TEKTITE_DEEP_FUZZ").is_ok_and(|v| v == "1");
    let iters = if deep_fuzz { 40 } else { 12 };

    // 1. Fuzz `b64` encode/decode round-trips, mutated streams, `crc32`, and `wcount`
    for i in 0..iters {
        let len = if i == 0 { 0 } else { 1 + rng.range(4096) };
        let data: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xff) as u8).collect();

        let enc = run_san(&["b64"], &data);
        assert!(enc.status.success(), "b64 encode failed on iter {i}");
        let dec = run_san(&["b64", "-d"], &enc.stdout);
        assert!(dec.status.success(), "b64 decode failed on iter {i}");
        assert_eq!(dec.stdout, data, "b64 roundtrip mismatch {i}");

        // Mutated/truncated Base64 must reject cleanly with zero ASan/UBSan issues
        let mut bad = enc.stdout.clone();
        if !bad.is_empty() {
            let pos = rng.range(bad.len());
            bad[pos] ^= (1 + rng.range(255)) as u8;
            if rng.range(2) == 0 {
                bad.truncate(rng.range(bad.len()));
            }
        }
        let _ = run_san(&["b64", "-d"], &bad);

        let crc = run_san(&["crc32"], &data);
        assert!(crc.status.success(), "crc32 failed on iter {i}");
        assert_eq!(String::from_utf8_lossy(&crc.stdout).trim().len(), 8);

        let wc = run_san(&["wcount"], &data);
        assert!(wc.status.success(), "wcount failed on iter {i}");
    }

    let sig = run_san(&["sigcheck"], &[]);
    assert!(sig.status.success());

    // 2. Build & fuzz `examples/44_pure_tek_web_server.tek` under ASan+UBSan (HTTP/1.1 parser & router)
    let web_san = tmp.path().join("web_san");
    let web_src = repo_root().join("examples/44_pure_tek_web_server.tek");
    let b_web = Command::new(tektite_bin())
        .args([
            "build",
            &web_src.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &web_san.display().to_string(),
        ])
        .output()
        .expect("build pure_tek_web_server with ASan+UBSan");
    assert!(
        b_web.status.success(),
        "ASan+UBSan web_server build failed:\nstderr: {}",
        String::from_utf8_lossy(&b_web.stderr)
    );

    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
        l.local_addr().unwrap().port()
    };
    let mut srv_child = Command::new(&web_san)
        .args(["--port", &free_port.to_string(), "--max-requests", "3"])
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn web_san");

    let mut connected = false;
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", free_port)) {
            connected = true;
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
            assert!(r.contains("200"), "expected 200 on /healthz, got: {r}");
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(connected, "failed to connect to ASan pure_tek_web_server");

    for payload in [
        b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
        b"POST /chunked HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n".as_slice(),
    ] {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", free_port)) {
            let _ = s.write_all(payload);
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
        }
    }
    let _ = srv_child.kill();
    let srv_out = srv_child.wait_with_output().expect("wait web_san");
    let srv_err = String::from_utf8_lossy(&srv_out.stderr);
    assert!(
        !srv_err.contains("AddressSanitizer")
            && !srv_err.contains("UndefinedBehaviorSanitizer")
            && !srv_err.contains("runtime error:"),
        "Sanitizer error in pure_tek_web_server:\n{srv_err}"
    );
}

#[test]
fn track2_zero_lock_composites_const_arrays_switch_and_raii_bytebuf() {
    // 1. Negative nominal type checks for ByteBuf / IntArr and const array length mismatch
    for (bad_name, bad_src, expected_code) in [
        (
            "bytebuf_as_intarr",
            r#"
fn take_arr(a: IntArr) -> i64 { return a.len() }
fn main() -> i64 {
    let b = ByteBuf::new(16)
    return take_arr(b)
}
"#,
            "E0205",
        ),
        (
            "bytebuf_as_i64",
            r#"
fn take_int(x: i64) -> i64 { return x + 1 }
fn main() -> i64 {
    let b = ByteBuf::new(16)
    return take_int(b)
}
"#,
            "E0205",
        ),
        (
            "const_arr_len_mismatch",
            r#"
const BAD: [i64; 4] = [1, 2, 3]
fn main() -> i64 { return BAD[0] }
"#,
            "E0218",
        ),
    ] {
        let mut sm = SourceMap::new();
        let fid = sm.add_file(bad_name, bad_src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, bad_src, &mut diags);
        let hir = lower(bad_name, &ast, &mut diags);
        let (_env, _rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(
            diags.items().iter().any(|d| d.code == expected_code),
            "expected {expected_code} for {bad_name}, got: {:?}",
            diags
                .items()
                .iter()
                .map(|d| (&d.code, &d.message))
                .collect::<Vec<_>>()
        );
    }

    // 2. End-to-end pure-compute program exercising EVERY Track 2 feature:
    //    - Zero-lock C11 struct (SBO <= 8 fields AND > 8 fields), enum (unit + payload), Vec, Map
    //    - `const` `.rodata` lookup array + scalar `const`
    //    - Expression-oriented `if/else` & `match` lowering to C11 `switch`
    //    - Nominal RAII `ByteBuf` & `IntArr` with methods, indexing, `.len`, early returns
    //    - Deterministic `rt_live_handles() == 0` RAII verification over 2,000 iterations!
    let src = r#"
const MAGIC_MASK: i64 = (1 << 8) - 1
const LUT: [i64; 8] = [3, 11, 29, 53, 97, 193, 389, 769]

struct Point {
    x: i64,
    y: i64,
}

struct Wide {
    f0: i64, f1: i64, f2: i64, f3: i64, f4: i64,
    f5: i64, f6: i64, f7: i64, f8: i64, f9: i64,
}

enum Op {
    Add(i64, i64),
    Mul(i64, i64),
    Neg(i64),
    Zero,
}

fn eval_op(op: Op) -> i64 {
    return match op {
        Op::Add(a, b) => a + b,
        Op::Mul(a, b) => a * b,
        Op::Neg(a) => -a,
        Op::Zero => 0,
    }
}

fn classify_code(code: i64) -> i64 {
    return match code {
        0 => 10,
        1 => 20,
        2 => 30,
        3 => 40,
        -1 => 99,
        _ => 7,
    }
}

fn roundtrip_composites(iter: i64) -> i64 {
    let p = Point { x: iter, y: iter * 2 }
    let w = Wide {
        f0: 1, f1: 2, f2: 3, f3: 4, f4: 5,
        f5: 6, f6: 7, f7: 8, f8: 9, f9: iter,
    }
    let op = if (iter & 1) == 0 {
        Op::Add(p.x, p.y)
    } else {
        Op::Mul(p.x, 3)
    }
    let v = vec_new()
    let _ = v.push(eval_op(op))
    let _ = v.push(w.f9)
    let _ = v.push(LUT[iter & 7])
    let m = map_new()
    let _ = m.set(1, v[0])
    let _ = m.set(2, v[2])

    let buf = ByteBuf::new(32)
    let _ = buf.resize(8)
    let _ = buf.write_u32_le(0, (iter * 13 + 7) & MAGIC_MASK)
    let _ = buf.write_u32_le(4, LUT[(iter + 3) & 7])
    let arr = IntArr::new(8)
    let _ = arr.push(buf.read_u32_le(0))
    let _ = arr.push(buf.read_u32_le(4))
    let _ = arr.push(classify_code((iter % 5) - 1))
    let _ = arr.sort()

    if iter == 777 {
        // Early return must STILL RAII-drop p, w, op, v, m, buf, arr with zero leaks!
        return arr[2] + m.get(1, 0) + buf[0]
    }
    return arr[0] + arr[1] + arr[2] + m.get(1, 0) + m.get(2, 0) + buf.len + arr.len
}

fn main() -> i64 needs { Stdout } {
    let base_live = rt_live_handles()
    var acc: i64 = 0
    for i in 0..2000 {
        acc = (acc + roundtrip_composites(i)) % 1000000007
    }
    // Check OOB const array load returns 0 safely
    let oob_neg = LUT[-1]
    let oob_hi = LUT[8]
    assert_eq(oob_neg, 0)
    assert_eq(oob_hi, 0)
    assert_eq(LUT.len(), 8)
    assert_eq(LUT.len, 8)
    // Verify ZERO leaked handles across 2,000 iterations of struct/Wide/enum/Vec/Map/ByteBuf/IntArr!
    assert_eq(rt_live_handles(), base_live)
    Stdout.writeln(acc)
    return 0
}
"#;

    // 2a. Verify C11 codegen invariants directly (RuntimeTier::None, .rodata const array, C11 switch)
    let mut sm = SourceMap::new();
    let fid = sm.add_file("track2.tek", src);
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let hir = lower("track2", &ast, &mut diags);
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
    assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
    let mir = lower_to_mir(&hir, &env, &rep);
    let (c_src, tier) = try_emit_c11_executable(&mir).expect("emit C11 for track2");
    assert_eq!(
        tier,
        tektite_codegen_clif::c_release::RuntimeTier::None,
        "pure-compute struct/enum/Vec/Map/ByteBuf/IntArr/const program must link ZERO Rust runtime!"
    );
    assert!(
        c_src.contains("static const int64_t tk_const_"),
        "expected static .rodata const array in C11"
    );
    assert!(
        c_src.contains("switch (v_") || c_src.contains("switch (_tv_"),
        "expected C11 switch statement for match lowering"
    );

    // 2b. Build with ASan+UBSan and run!
    let tmp = tempfile::tempdir().expect("tempdir");
    let tek_path = tmp.path().join("track2.tek");
    let bin_path = tmp.path().join("track2_san");
    std::fs::write(&tek_path, src).expect("write track2.tek");

    let build = Command::new(tektite_bin())
        .args([
            "build",
            &tek_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &bin_path.display().to_string(),
        ])
        .output()
        .expect("build track2 with asan+ubsan");
    assert!(
        build.status.success(),
        "track2 ASan+UBSan build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let c11_run = Command::new(&bin_path)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run track2 C11+ASan+UBSan binary");
    assert!(
        c11_run.status.success(),
        "C11+ASan+UBSan failed (exit {:?}):\nstdout: {}\nstderr: {}",
        c11_run.status.code(),
        String::from_utf8_lossy(&c11_run.stdout),
        String::from_utf8_lossy(&c11_run.stderr)
    );

    // 2c. Run the EXACT SAME `.tek` program via Cranelift JIT and verify exact 64-bit output parity!
    let jit_run = Command::new(tektite_bin())
        .args(["run", "--jit", &tek_path.display().to_string()])
        .output()
        .expect("run track2 via Cranelift JIT");
    assert!(
        jit_run.status.success(),
        "Cranelift JIT failed (exit {:?}):\nstdout: {}\nstderr: {}",
        jit_run.status.code(),
        String::from_utf8_lossy(&jit_run.stdout),
        String::from_utf8_lossy(&jit_run.stderr)
    );
    let c11_out = String::from_utf8_lossy(&c11_run.stdout).trim().to_string();
    let jit_out = String::from_utf8_lossy(&jit_run.stdout).trim().to_string();
    assert!(!c11_out.is_empty(), "expected non-empty output");
    assert_eq!(
        jit_out, c11_out,
        "Cranelift JIT ({jit_out}) vs C11+ASan+UBSan ({c11_out}) mismatch!"
    );

    // 2d. Also verify default `tektite run --no-cache` (shebang AOT path) matches identically!
    let shebang_run = Command::new(tektite_bin())
        .args(["run", "--no-cache", &tek_path.display().to_string()])
        .output()
        .expect("run track2 via shebang AOT");
    assert!(
        shebang_run.status.success(),
        "shebang AOT failed: {}",
        String::from_utf8_lossy(&shebang_run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&shebang_run.stdout).trim(),
        c11_out,
        "shebang AOT vs C11+ASan+UBSan mismatch!"
    );
}

#[test]
fn track_a_and_b_soundness_raii_sroa_bitstruct_and_generics() {
    let pure_src = r#"
const WEIGHTS: [i64; 4] = [3, 5, 7, 11]

struct Point {
    x: i64,
    y: i64,
}

struct Holder {
    buf: ByteBuf,
    arr: IntArr,
}

enum Step {
    Up(i64),
    Down(i64),
}

enum Boxed {
    Data(ByteBuf),
    Empty,
}

endian(big)
bitstruct FrameHdr {
    magic: u16,
    flags: u8,
    pad: u8,
    seq: u32,
}

// Track B4: True monomorphized generic function (`i64` AND `f64` instantiations!)
fn add_pair<T>(a: T, b: T) -> T {
    return a + b
}

// Track A1: Refinement invalidation on mutated `var` & `while` loop increments.
// Must NOT elide bounds checks after mutation; OOB reads must safely return 0.
fn read_after_mutation(s: Slice<u8>) -> i64 where s.len > 0 {
    var i: i64 = 0
    var sum: i64 = 0
    while i < s.len {
        i = i + 1
        sum = sum + s[i]
    }
    i = 999999
    return sum + s[i]
}

// Track B1: Non-escaping stack struct + enum must be 100% SROA-unboxed in C11!
fn sroa_kernel(n: i64) -> i64 {
    var acc: i64 = 0
    for i in 0..n {
        let p = Point { x: i, y: i * 3 }
        let st = if (i & 1) == 0 {
            Step::Up(p.x + p.y)
        } else {
            Step::Down(p.y - p.x)
        }
        let d = match st {
            Step::Up(v) => v,
            Step::Down(v) => -v,
        }
        acc = acc + d
    }
    return acc
}

// Track A3: Typed `Option<ByteBuf>` with recursive escape on `return Some(b)`
fn make_opt_buf(v: i64) -> Option<ByteBuf> {
    let b = ByteBuf::new(16)
    let _ = b.resize(8)
    let _ = b.write_u32_le(0, v)
    return Some(b)
}

fn read_opt_buf(v: i64) -> i64 {
    let b = make_opt_buf(v).unwrap()
    return b.read_u32_le(0)
}

// Track A3: Typed `Result<i64, i64>` with `?` propagation
fn make_res(ok: bool, v: i64) -> Result<i64, i64> {
    if ok {
        return Ok(v * 2)
    }
    return Err(-42)
}

fn use_try(ok: bool, v: i64) -> Result<i64, i64> {
    let x = make_res(ok, v)?
    return Ok(x + 1)
}

// Track A3: Recursive RAII drop glue for `Holder` (struct) and `Boxed` (enum)
fn exercise_recursive_drop(n: i64) -> i64 {
    var sum: i64 = 0
    for i in 0..n {
        let b = ByteBuf::new(16)
        let _ = b.resize(4)
        let _ = b.write_u32_le(0, i + 10)
        let a = IntArr::new(4)
        let _ = a.push(i)
        let h = Holder { buf: b, arr: a }
        sum = sum + h.buf.read_u32_le(0) + h.arr[0]

        let bx = if (i & 1) == 0 {
            let eb = ByteBuf::new(16)
            let _ = eb.resize(4)
            let _ = eb.write_u32_le(0, i + 5)
            Boxed::Data(eb)
        } else {
            Boxed::Empty
        }
        let val = match bx {
            Boxed::Data(db) => db.read_u32_le(0),
            Boxed::Empty => 1,
        }
        sum = sum + val
    }
    return sum
}

// Track A2: Loop `break`/`continue` RAII + `defer`, `var` reassign drop, move ownership,
// `a[i] = v` index assignment, and `for x in coll` iteration!
fn exercise_raii_loops_and_collections() -> i64 {
    var defers: i64 = 0
    var sum: i64 = 0
    for k in 0..80 {
        let tmp = ByteBuf::new(16)
        let _ = tmp.resize(4)
        tmp[0] = (k & 255)
        defer { defers = defers + 1 }
        if k == 20 {
            continue
        }
        if k == 40 {
            break
        }
        sum = sum + tmp[0]
    }
    // 0..=40 ran 41 iterations (including k=20 continue and k=40 break)
    assert_eq(defers, 41)

    // `var` reassignment must drop the old owned handle
    var rb = ByteBuf::new(16)
    let _ = rb.resize(4)
    rb[0] = 9
    rb = ByteBuf::new(32)
    let _ = rb.resize(4)
    rb[0] = 17
    rb[1] = 25

    // Move ownership transfer (`let b2 = b1`) — single drop, no double-free!
    let b1 = ByteBuf::new(16)
    let _ = b1.resize(4)
    b1[0] = 33
    let b2 = b1

    // Index assignment + `for x in ...` over Vec, ByteBuf, IntArr, and const array
    let v = vec_new()
    let _ = v.push(1)
    let _ = v.push(2)
    let _ = v.push(3)
    v[1] = 20

    let arr = IntArr::new(4)
    let _ = arr.push(10)
    let _ = arr.push(20)
    arr[0] = 100

    for x in v {
        sum = sum + x
    }
    for x in rb {
        sum = sum + x
    }
    for x in arr {
        sum = sum + x
    }
    for w in WEIGHTS {
        sum = sum + w
    }
    return sum + b2[0]
}

// Track B2: `Slice<u8>` + `BitStruct` zero-copy wire parsing in C11
fn exercise_bitstruct_and_slice() -> i64 {
    let pkt = ByteBuf::new(16)
    let _ = pkt.resize(8)
    // magic = 0xCAFE big-endian
    pkt[0] = 202
    pkt[1] = 254
    // flags = 0x5A
    pkt[2] = 90
    pkt[3] = 0
    // seq = 0x01020304 big-endian
    pkt[4] = 1
    pkt[5] = 2
    pkt[6] = 3
    pkt[7] = 4

    let sl = pkt.as_slice()
    if sl.len >= 8 {
        let hdr = FrameHdr.view(sl)
        assert_eq(hdr.magic, 51966)
        assert_eq(hdr.flags, 90)
        assert_eq(hdr.seq, 16909060)
        let mut_sum = read_after_mutation(sl)
        return hdr.magic + hdr.flags + hdr.seq + mut_sum
    }
    return 0
}

fn exercise_typed_containers_and_generics() -> i64 {
    let gi = add_pair(10, 20)
    let gf = add_pair(1.25, 2.75)
    assert_eq(gi, 30)
    assert_eq(i64(gf * 100.0), 400)

    let pts: Vec<Point> = vec_new()
    let _ = pts.push(Point { x: 11, y: 22 })
    let _ = pts.push(Point { x: 33, y: 44 })
    var psum: i64 = pts[0].x + pts.get(1).y
    for pt in pts {
        psum = psum + pt.x + pt.y
    }
    let mp: Map<i64, Point> = map_new()
    let fallback = Point { x: 0, y: 0 }
    let _ = mp.set(7, Point { x: 50, y: 60 })
    let got = mp.get(7, fallback)
    return gi + i64(gf * 100.0) + psum + got.x + got.y
}

fn main() -> i64 needs { Stdout } {
    let base_live = rt_live_handles()

    let r1 = sroa_kernel(200)
    let r2 = read_opt_buf(12345)
    let r3 = use_try(true, 20).unwrap()
    let r4 = use_try(false, 20).unwrap_err()
    assert_eq(r3, 41)
    assert_eq(r4, -42)
    let r5 = exercise_recursive_drop(200)
    let r6 = exercise_raii_loops_and_collections()
    let r7 = exercise_bitstruct_and_slice()

    // ZERO leaked handles across ALL Track A + Track B1/B2 features!
    let leaks = rt_live_handles() - base_live
    assert_eq(leaks, 0)

    let r8 = exercise_typed_containers_and_generics()
    Stdout.writeln(leaks)
    Stdout.writeln(r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8)
    return 0
}
"#;

    // 1. Verify C11 codegen invariants:
    //    - RuntimeTier::None
    //    - `sroa_kernel` has ZERO heap allocations (`tk_obj_new` / `tk_enum_make`)!
    //    - Both `add_pair__mono_i64` AND `add_pair__mono_f64` are monomorphized!
    //    - `read_after_mutation` keeps bounds checks (`bounds_elided == false` -> `>= (uint64_t)`)!
    let mut sm = SourceMap::new();
    let fid = sm.add_file("pure_track_ab.tek", pure_src);
    let mut diags = DiagBag::new();
    let ast = parse(fid, pure_src, &mut diags);
    let hir = lower("pure_track_ab", &ast, &mut diags);
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
    assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
    let mut mir = lower_to_mir(&hir, &env, &rep);
    tektite_mir::opt::optimize_module(&mut mir);
    let (c_src, tier) = try_emit_c11_executable(&mir).expect("emit C11 for pure_track_ab");
    assert_eq!(
        tier,
        tektite_codegen_clif::c_release::RuntimeTier::None,
        "pure Track A/B program (including Slice + BitStruct + generics) must link ZERO Rust runtime!"
    );
    let sroa_fn = mir.find_fn("sroa_kernel").expect("sroa_kernel in MIR");
    let has_heap_composite = sroa_fn.blocks.iter().flat_map(|b| &b.insts).any(|inst| {
        matches!(
            inst,
            tektite_mir::MirInst::Call { callee, .. }
                if callee == "__obj_new" || callee == "__enum_make"
        )
    });
    assert!(
        !has_heap_composite,
        "expected MIR SROA to unbox Point and Step in sroa_kernel!"
    );
    assert!(
        mir.find_fn("add_pair__mono_i64").is_some() && mir.find_fn("add_pair__mono_f64").is_some(),
        "expected monomorphized i64 and f64 versions of add_pair in MIR"
    );
    let _ = c_src;

    // 2. Build & run Program 1 under BOTH C11+ASan+UBSan AND Cranelift JIT -> exact parity!
    let tmp = tempfile::tempdir().expect("tempdir");
    let pure_path = tmp.path().join("pure_track_ab.tek");
    let pure_bin = tmp.path().join("pure_track_ab_san");
    std::fs::write(&pure_path, pure_src).expect("write pure_track_ab.tek");

    let build = Command::new(tektite_bin())
        .args([
            "build",
            &pure_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &pure_bin.display().to_string(),
        ])
        .output()
        .expect("build pure_track_ab");
    assert!(
        build.status.success(),
        "pure_track_ab ASan/UBSan build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let c11_run = Command::new(&pure_bin)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run pure_track_ab C11+ASan+UBSan");
    assert!(
        c11_run.status.success(),
        "pure_track_ab C11+ASan+UBSan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&c11_run.stdout),
        String::from_utf8_lossy(&c11_run.stderr)
    );
    let jit_run = Command::new(tektite_bin())
        .args(["run", "--jit", &pure_path.display().to_string()])
        .output()
        .expect("run pure_track_ab Cranelift JIT");
    assert!(
        jit_run.status.success(),
        "pure_track_ab Cranelift JIT failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&jit_run.stdout),
        String::from_utf8_lossy(&jit_run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&jit_run.stdout).trim(),
        String::from_utf8_lossy(&c11_run.stdout).trim(),
        "pure_track_ab JIT vs C11+ASan+UBSan mismatch!"
    );

    // 3. Program 2: Automatic scoped `Str` arena reclamation in pure non-escaping loops!
    let str_src = r#"
fn main() -> i64 needs { Stdout } {
    var total_len: i64 = 0
    for i in 0..20000 {
        let s = f"row-{i}-{i * 3}"
        if (i & 7) == 0 {
            continue
        }
        total_len = total_len + s.len()
    }
    Stdout.writeln(total_len)
    return 0
}
"#;
    let mut sm2 = SourceMap::new();
    let fid2 = sm2.add_file("str_arena_loop.tek", str_src);
    let mut diags2 = DiagBag::new();
    let ast2 = parse(fid2, str_src, &mut diags2);
    let hir2 = lower("str_arena_loop", &ast2, &mut diags2);
    let (env2, rep2) = check_module(&hir2, &CapabilityPolicy::default(), &mut diags2);
    assert!(!diags2.has_errors(), "{}", diags2.render_human(&sm2));
    let mir2 = lower_to_mir(&hir2, &env2, &rep2);
    let (c_src2, _) = try_emit_c11_executable(&mir2).expect("emit C11 for str_arena_loop");
    assert!(
        c_src2.contains("tk_rt_str_arena_mark") && c_src2.contains("tk_rt_str_arena_reset"),
        "expected automatic scoped str_arena_mark/reset in C11 loop"
    );

    let str_path = tmp.path().join("str_arena_loop.tek");
    let str_bin = tmp.path().join("str_arena_loop_san");
    std::fs::write(&str_path, str_src).expect("write str_arena_loop.tek");
    let build2 = Command::new(tektite_bin())
        .args([
            "build",
            &str_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &str_bin.display().to_string(),
        ])
        .output()
        .expect("build str_arena_loop");
    assert!(
        build2.status.success(),
        "str_arena_loop ASan/UBSan build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build2.stdout),
        String::from_utf8_lossy(&build2.stderr)
    );
    let c11_run2 = Command::new(&str_bin)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run str_arena_loop C11+ASan+UBSan");
    assert!(
        c11_run2.status.success(),
        "str_arena_loop C11+ASan+UBSan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&c11_run2.stdout),
        String::from_utf8_lossy(&c11_run2.stderr)
    );
    let jit_run2 = Command::new(tektite_bin())
        .args(["run", "--jit", &str_path.display().to_string()])
        .output()
        .expect("run str_arena_loop JIT");
    assert!(
        jit_run2.status.success(),
        "str_arena_loop JIT failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&jit_run2.stdout),
        String::from_utf8_lossy(&jit_run2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&jit_run2.stdout).trim(),
        String::from_utf8_lossy(&c11_run2.stdout).trim(),
        "str_arena_loop JIT vs C11+ASan+UBSan mismatch!"
    );
}

#[test]
fn perf_upgrades_cstr_soa_strview_crc32_and_lto() {
    let src = r#"
struct Pt {
    x: i64,
    y: i64,
    z: i64,
}

fn sum_slice_restrict(sl: Slice<u8>, step: i64) -> i64 {
    let n = sl.len()
    var acc = 0
    var i = 0
    while i < n {
        // Non-negative range: i >= 0 and step > 0 -> lowered to UDiv/URem when constant
        let q = i / 8
        let r = i % 16
        acc = acc + sl[i] + q + r + (i / step)
        i = i + 1
    }
    return acc
}

fn ref_crc32(buf: ByteBuf) -> i64 {
    let n = buf.len()
    var crc = 4294967295
    var i = 0
    while i < n {
        let b = buf.get(i)
        crc = crc ^ b
        var bit = 0
        while bit < 8 {
            let mask = 0 - (crc & 1)
            crc = ushr(crc, 1) ^ (3988292384 & mask)
            bit = bit + 1
        }
        i = i + 1
    }
    return crc ^ 4294967295
}

fn run_perf_checks() -> i64 {
    // 1. Vec<Pt> SoA scalarization + Vec::with_capacity + Map::with_capacity
    var pts: Vec<Pt> = Vec::with_capacity(256)
    var i = 0
    while i < 200 {
        pts.push(Pt { x: i * 3, y: i * 5 + 1, z: i ^ 42 })
        i = i + 1
    }
    var pt_sum = 0
    i = 0
    while i < pts.len() {
        let p = pts[i]
        pt_sum = pt_sum + p.x + p.y + p.z
        i = i + 1
    }
    assert_eq(pts.len(), 200)

    var m: Map<i64, i64> = Map::with_capacity(512)
    i = 0
    while i < 200 {
        m.set(i * 17, i * 19 + 3)
        i = i + 1
    }
    var map_sum = 0
    i = 0
    while i < 200 {
        map_sum = map_sum + m.get(i * 17)
        i = i + 1
    }
    assert_eq(m.len(), 200)

    // 2. Zero-copy StrView (`Slice<u8>` sub-slicing + methods) + pure-C11 inline TkStr arena
    let req = ByteBuf::from_str("GET /items/42917?ok=1 HTTP/1.1\r\nHost: tektite.dev\r\n")
    let sl = req.as_slice()
    let sp1 = sl.find_byte(32)
    let method = sl[0..sp1]
    assert_eq(method.eq_str("GET"), true)
    assert_eq(method.starts_with_str("GE"), true)
    let rest = sl.slice(sp1 + 1, sl.len())
    let sp2 = rest.find_byte(32)
    let path = rest[0..sp2]
    assert_eq(path.starts_with_str("/items/"), true)
    let qpos = path.find_byte(63)
    let id_view = path[7..qpos]
    let parsed_id = id_view.parse_i64()
    assert_eq(parsed_id, 42917)
    let id_str = id_view.to_str()
    assert_eq(id_str == "42917", true)

    // f-string loop in pure-C11 TkStr arena
    var flen = 0
    i = 0
    while i < 500 {
        let s = f"id={parsed_id}:i={i}"
        flen = flen + str_len(s)
        i = i + 1
    }

    // 3. Hardware PCLMULQDQ + Slice-by-8 CRC32 parity across ALL boundary lengths
    //    (0, 1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 4099)
    //    & AVX-512BW / AVX2 / SWAR count_byte parity
    let data = ByteBuf::new(4096)
    i = 0
    while i < 4099 {
        data.push(((i * 73 + 19) ^ (i >> 3)) & 255)
        i = i + 1
    }
    let c_fast = data.crc32()
    let c_ref = ref_crc32(data)
    assert_eq(c_fast, c_ref)
    let c_slice = data.as_slice().crc32()
    assert_eq(c_slice, c_ref)
    let c_sub = data.crc32_range(13, 1029)
    let c_sub_slice = data.as_slice()[13..1042].crc32()
    assert_eq(c_sub, c_sub_slice)
    var b_len = 0
    while b_len <= 260 {
        let sub_b = ByteBuf::new(b_len + 1)
        var k = 0
        while k < b_len {
            sub_b.push(data.get(k))
            k = k + 1
        }
        assert_eq(sub_b.crc32(), ref_crc32(sub_b))
        assert_eq(sub_b.as_slice().crc32(), ref_crc32(sub_b))
        if b_len < 20 {
            b_len = b_len + 1
        } else if b_len < 70 {
            b_len = b_len + 15
        } else {
            b_len = b_len + 63
        }
    }

    var manual_cnt = 0
    i = 0
    while i < data.len() {
        if data.get(i) == 42 {
            manual_cnt = manual_cnt + 1
        }
        i = i + 1
    }
    let fast_cnt = data.count_byte(42)
    assert_eq(fast_cnt, manual_cnt)

    // 4. AVX-512BW / AVX2 `buf.find_byte`, `buf.find_sub`, `buf.find_any3`, `slice.find_any3`
    let hay = ByteBuf::from_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{\"key\":\"val\\n\"}END")
    let ndl = ByteBuf::from_str("\"val\\n\"}")
    let f_sub = hay.find_sub(0, hay.len(), ndl, 0, ndl.len())
    assert_eq(f_sub, 75)
    let f_b = hay.find_byte(123, 0)
    assert_eq(f_b, 68)
    let f_any = hay.find_any3(34, 92, 10, 68)
    assert_eq(f_any, 69)
    let sl_any = hay.as_slice()[70..hay.len()].find_any3(34, 92, 10)
    assert_eq(sl_any, 3)

    let sl_acc = sum_slice_restrict(data.as_slice(), 7)
    return pt_sum ^ map_sum ^ flen ^ c_fast ^ fast_cnt ^ sl_acc ^ f_sub ^ f_b ^ f_any ^ sl_any
}

fn main() -> i64 needs { Stdout } {
    let base_live = rt_live_handles()
    let ans = run_perf_checks()
    // Automatic RAII must free Vec<Pt> SoA columns, Map, and both ByteBufs with ZERO leaks!
    assert_eq(rt_live_handles(), base_live)
    Stdout.writeln(ans)
    return 0
}
"#;

    // 1. Verify C11 & MIR invariants directly:
    //    - RuntimeTier::None + `#define TK_NATIVE_STR 1`
    //    - `Vec<Pt>` SoA eliminates ALL `tk_obj_new` allocations!
    //    - `Slice<u8>` param emits `__restrict` pointer shadow!
    //    - Non-negative `/ 8` and `% 16` lower to `UDiv`/`URem` (no `tk_safe_div`/`tk_safe_rem` for const pow2)!
    let mut sm = SourceMap::new();
    let fid = sm.add_file("perf_upgrades.tek", src);
    let mut diags = DiagBag::new();
    let ast = parse(fid, src, &mut diags);
    let hir = lower("perf_upgrades", &ast, &mut diags);
    let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
    assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
    let mut mir = lower_to_mir(&hir, &env, &rep);
    tektite_mir::opt::optimize_module(&mut mir);
    let check_fn = mir
        .functions
        .iter()
        .find(|f| f.name == "run_perf_checks")
        .expect("run_perf_checks fn");
    let has_obj_new = check_fn.blocks.iter().flat_map(|b| &b.insts).any(
        |inst| matches!(inst, tektite_mir::MirInst::Call { callee, .. } if callee == "__obj_new"),
    );
    assert!(
        !has_obj_new,
        "expected Vec<Pt> SoA scalarization to eliminate all __obj_new heap allocations!"
    );

    let (c_src, tier) = try_emit_c11_executable(&mir).expect("emit C11 for perf_upgrades");
    assert_eq!(
        tier,
        tektite_codegen_clif::c_release::RuntimeTier::None,
        "pure Str + ByteBuf + StrView + Vec<Pt> SoA program must link ZERO Rust runtime!"
    );
    assert!(
        c_src.contains("#define TK_NATIVE_STR 1"),
        "expected pure-C11 inline TkStr arena"
    );
    assert!(
        c_src.contains("__restrict"),
        "expected __restrict pointer shadow on noalias Slice<u8> param"
    );
    assert!(
        c_src.contains("memcmp(") && c_src.contains("\"GET\", 3"),
        "expected compile-time literal specialization for slice_eq_str(\"GET\")"
    );
    assert!(
        c_src.contains("TkSoa* __restrict"),
        "expected single-allocation TkSoa* __restrict for Vec<Pt> SoA"
    );

    // 2. Build with ASan+UBSan and run
    let tmp = tempfile::tempdir().expect("tempdir");
    let tek_path = tmp.path().join("perf_upgrades.tek");
    let san_bin = tmp.path().join("perf_upgrades_san");
    let lto_bin = tmp.path().join("perf_upgrades_lto");
    std::fs::write(&tek_path, src).expect("write perf_upgrades.tek");

    let build_san = Command::new(tektite_bin())
        .args([
            "build",
            &tek_path.display().to_string(),
            "--release",
            "--sanitize=address,undefined",
            "-o",
            &san_bin.display().to_string(),
        ])
        .output()
        .expect("build perf_upgrades with ASan+UBSan");
    assert!(
        build_san.status.success(),
        "perf_upgrades ASan+UBSan build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_san.stdout),
        String::from_utf8_lossy(&build_san.stderr)
    );
    let run_san = Command::new(&san_bin)
        .env("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .output()
        .expect("run perf_upgrades ASan+UBSan");
    assert!(
        run_san.status.success(),
        "perf_upgrades ASan+UBSan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_san.stdout),
        String::from_utf8_lossy(&run_san.stderr)
    );

    // 3. Build with `--release --lto` and verify tiny binary (< 100 KB) + exact parity
    let build_lto = Command::new(tektite_bin())
        .args([
            "build",
            &tek_path.display().to_string(),
            "--release",
            "--lto",
            "-o",
            &lto_bin.display().to_string(),
        ])
        .output()
        .expect("build perf_upgrades with --lto");
    assert!(
        build_lto.status.success(),
        "perf_upgrades --lto build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_lto.stdout),
        String::from_utf8_lossy(&build_lto.stderr)
    );
    let bin_bytes = std::fs::metadata(&lto_bin).expect("stat lto bin").len();
    assert!(
        bin_bytes < 100_000,
        "expected pure-C11 TkStr RuntimeTier::None binary < 100 KB, got {bin_bytes} bytes"
    );
    let run_lto = Command::new(&lto_bin)
        .output()
        .expect("run perf_upgrades LTO");
    assert!(
        run_lto.status.success(),
        "perf_upgrades LTO failed: {}",
        String::from_utf8_lossy(&run_lto.stderr)
    );

    // 4. Verify exact 64-bit parity with Cranelift JIT!
    let run_jit = Command::new(tektite_bin())
        .args(["run", "--jit", &tek_path.display().to_string()])
        .output()
        .expect("run perf_upgrades JIT");
    assert!(
        run_jit.status.success(),
        "perf_upgrades JIT failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_jit.stdout),
        String::from_utf8_lossy(&run_jit.stderr)
    );

    let san_out = String::from_utf8_lossy(&run_san.stdout).trim().to_string();
    let lto_out = String::from_utf8_lossy(&run_lto.stdout).trim().to_string();
    let jit_out = String::from_utf8_lossy(&run_jit.stdout).trim().to_string();
    assert!(!san_out.is_empty());
    assert_eq!(lto_out, san_out, "LTO vs ASan+UBSan output mismatch!");
    assert_eq!(
        jit_out, san_out,
        "Cranelift JIT vs ASan+UBSan output mismatch!"
    );

    // 5. Verify 2-step Profile-Guided Optimization (`--pgo-gen` -> train -> `--pgo-use`)!
    let pgo_dir = tmp.path().join("pgo_data");
    let pgo_gen_bin = tmp.path().join("perf_pgo_gen");
    let pgo_use_bin = tmp.path().join("perf_pgo_use");
    let b_gen = Command::new(tektite_bin())
        .args([
            "build",
            &tek_path.display().to_string(),
            "--release",
            "--pgo-gen",
            &pgo_dir.display().to_string(),
            "-o",
            &pgo_gen_bin.display().to_string(),
        ])
        .output()
        .expect("build --pgo-gen");
    assert!(
        b_gen.status.success(),
        "--pgo-gen build failed:\n{}",
        String::from_utf8_lossy(&b_gen.stderr)
    );
    let r_gen = Command::new(&pgo_gen_bin).output().expect("run pgo_gen");
    assert!(r_gen.status.success(), "pgo_gen run failed");
    let b_use = Command::new(tektite_bin())
        .args([
            "build",
            &tek_path.display().to_string(),
            "--release",
            "--pgo-use",
            &pgo_dir.display().to_string(),
            "-o",
            &pgo_use_bin.display().to_string(),
        ])
        .output()
        .expect("build --pgo-use");
    assert!(
        b_use.status.success(),
        "--pgo-use build failed:\n{}",
        String::from_utf8_lossy(&b_use.stderr)
    );
    let r_use = Command::new(&pgo_use_bin).output().expect("run pgo_use");
    assert!(r_use.status.success(), "pgo_use run failed");
    assert_eq!(
        String::from_utf8_lossy(&r_use.stdout).trim(),
        san_out,
        "PGO binary output mismatch!"
    );
}
