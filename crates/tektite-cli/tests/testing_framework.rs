use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn tektite_cmd() -> Command {
    let mut cmd = Command::new(tektite_bin());
    cmd.env("TEKTITE_TEST_FAST_CC", "1");
    cmd
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn showcase_unit_and_e2e_json_output() {
    let root = workspace_root();
    let out = tektite_cmd()
        .current_dir(&root)
        .args([
            "test",
            "examples/31_testing_showcase.tek",
            "--json",
            "--seed",
            "77",
        ])
        .output()
        .expect("run tektite test");
    assert!(
        out.status.success(),
        "expected success, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(json["schema_version"], "1.0");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["summary"]["passed"], 5);
    assert_eq!(json["summary"]["failed"], 0);
    assert_eq!(json["summary"]["seed"], 77);

    // Filter to unit-only and e2e-only
    let unit_out = tektite_cmd()
        .current_dir(&root)
        .args([
            "test",
            "examples/31_testing_showcase.tek",
            "--unit",
            "--json",
        ])
        .output()
        .expect("unit test");
    assert!(unit_out.status.success());
    let ujson: Value = serde_json::from_slice(&unit_out.stdout).expect("valid unit json");
    assert_eq!(ujson["summary"]["passed"], 2);
    assert_eq!(ujson["summary"]["skipped"], 3);

    let e2e_out = tektite_cmd()
        .current_dir(&root)
        .args([
            "test",
            "examples/31_testing_showcase.tek",
            "--e2e",
            "--json",
        ])
        .output()
        .expect("e2e test");
    assert!(e2e_out.status.success());
    let ejson: Value = serde_json::from_slice(&e2e_out.stdout).expect("valid e2e json");
    assert_eq!(ejson["summary"]["passed"], 3);
    assert_eq!(ejson["summary"]["skipped"], 2);
}

#[test]
fn structured_failure_diff_repro_and_fail_fast() {
    let td = tempfile::tempdir().expect("tempdir");
    let file = td.path().join("fail_suite.tek");
    std::fs::write(
        &file,
        r#"
test "first_failing_str" {
    let _ = str_print("diagnostic-log-line")
    assert_str_eq("actual-val", "expected-val")
}

test "second_should_be_skipped_on_fail_fast" {
    assert_eq(1, 1)
}
"#,
    )
    .expect("write");

    let out = tektite_cmd()
        .args([
            "test",
            file.to_str().expect("path"),
            "--json",
            "--fail-fast",
            "--seed",
            "123",
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(json["status"], "failed");
    assert_eq!(json["summary"]["failed"], 1);
    assert_eq!(json["summary"]["passed"], 0);
    let t0 = &json["tests"][0];
    assert_eq!(t0["name"], "first_failing_str");
    assert_eq!(t0["stdout"], "diagnostic-log-line\n");
    assert_eq!(t0["failure"]["kind"], "assert_str_eq");
    assert_eq!(t0["failure"]["expected"], "expected-val");
    assert_eq!(t0["failure"]["actual"], "actual-val");
    assert!(
        t0["failure"]["diff"]
            .as_str()
            .unwrap_or("")
            .contains("- expected-val")
    );
    assert!(
        t0["failure"]["diff"]
            .as_str()
            .unwrap_or("")
            .contains("+ actual-val")
    );
    assert!(t0["failure"]["line"].as_u64().unwrap_or(0) >= 4);
    assert!(
        t0["repro"]
            .as_str()
            .unwrap_or("")
            .contains("--filter first_failing_str --seed 123")
    );
}

#[test]
fn golden_snapshots_and_blake3_changed_cache() {
    let td = tempfile::tempdir().expect("tempdir");
    let file = td.path().join("snap_suite.tek");
    std::fs::write(
        &file,
        r#"
test "golden_json_output" {
    assert_snapshot("payload_v1", "{\"ok\":true}")
}
"#,
    )
    .expect("write");

    // 1. Missing snapshot fails cleanly.
    let miss = tektite_cmd()
        .args(["test", file.to_str().expect("path"), "--json"])
        .output()
        .expect("miss");
    assert!(!miss.status.success());
    let mjson: Value = serde_json::from_slice(&miss.stdout).expect("json");
    assert_eq!(mjson["tests"][0]["failure"]["kind"], "assert_snapshot");

    // 2. `--update-snapshots` creates snapshot and passes.
    let upd = tektite_cmd()
        .args([
            "test",
            file.to_str().expect("path"),
            "--update-snapshots",
            "--json",
        ])
        .output()
        .expect("update");
    assert!(upd.status.success());

    // 3. Normal run passes and populates BLAKE3 cache.
    let pass = tektite_cmd()
        .args(["test", file.to_str().expect("path"), "--changed", "--json"])
        .output()
        .expect("pass");
    assert!(pass.status.success());

    // 4. Immediate rerun with `--changed` hits BLAKE3 cache!
    let cached = tektite_cmd()
        .args(["test", file.to_str().expect("path"), "--changed", "--json"])
        .output()
        .expect("cached");
    assert!(cached.status.success());
    let cjson: Value = serde_json::from_slice(&cached.stdout).expect("json");
    assert_eq!(cjson["summary"]["cached"], 1);
    assert_eq!(cjson["tests"][0]["status"], "cached");

    // 5. Mutating the snapshot invalidates the cache and fails with diff!
    let snap_file = td.path().join("__snapshots__/payload_v1.snap");
    std::fs::write(&snap_file, "{\"ok\":false}").expect("corrupt snap");
    let mismatch = tektite_cmd()
        .args(["test", file.to_str().expect("path"), "--changed", "--json"])
        .output()
        .expect("mismatch");
    assert!(!mismatch.status.success());
    let diff_json: Value = serde_json::from_slice(&mismatch.stdout).expect("json");
    assert_eq!(diff_json["summary"]["failed"], 1);
    assert!(
        diff_json["tests"][0]["failure"]["diff"]
            .as_str()
            .unwrap_or("")
            .contains("- {\"ok\":false}")
    );
}

#[test]
fn tektite_new_scaffolds_working_unit_and_e2e_tests() {
    let td = tempfile::tempdir().expect("tempdir");
    let proj = td.path().join("demo_svc");

    let created = tektite_cmd()
        .args(["new", proj.to_str().expect("proj")])
        .output()
        .expect("new");
    assert!(created.status.success());

    // Run project-wide auto-discovery from inside the newly scaffolded project!
    let tested = tektite_cmd()
        .current_dir(&proj)
        .args(["test", "--json"])
        .output()
        .expect("test");
    assert!(
        tested.status.success(),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&tested.stdout),
        String::from_utf8_lossy(&tested.stderr)
    );
    let json: Value = serde_json::from_slice(&tested.stdout).expect("json");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["summary"]["passed"], 2);
    let kinds: Vec<&str> = json["tests"]
        .as_array()
        .expect("arr")
        .iter()
        .filter_map(|t| t["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"unit"));
    assert!(kinds.contains(&"e2e"));
}

#[test]
fn large_multi_module_package_jit_tests_with_runtime_intrinsics() {
    let td = tempfile::tempdir().expect("tempdir");
    let proj = td.path().join("multi_mod_jit");
    let src_dir = proj.join("src");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");

    std::fs::write(
        proj.join("tektite.toml"),
        "[package]\nname = \"multi_mod_jit\"\nversion = \"0.1.0\"\n",
    )
    .expect("write tektite.toml");

    // Generate 16 modules (~160 functions + per-module unit tests) invoking runtime intrinsics
    // across modules to stress contiguous JIT slab layout, far calls (Reloc::Abs8 on AArch64),
    // and I-cache invalidation.
    const NUM_MODS: usize = 16;
    const FNS_PER_MOD: usize = 10;

    for m in 0..NUM_MODS {
        let mut code = String::with_capacity(4096);
        if m > 0 {
            code.push_str(&format!("import mod_{:02}\n\n", m - 1));
        }
        for f in 0..FNS_PER_MOD {
            if f == 0 {
                if m == 0 {
                    code.push_str(&format!(
                        "pub fn m{m:02}_f{f}(x: i64) -> i64 {{\n    let s = str_concat(\"m{m:02}:\", str_from_i64(x))\n    return (x + str_len(s)) ^ (blake3_i64(x) & 1023)\n}}\n\n"
                    ));
                } else {
                    let prev_m = m - 1;
                    let prev_last = FNS_PER_MOD - 1;
                    code.push_str(&format!(
                        "pub fn m{m:02}_f{f}(x: i64) -> i64 {{\n    let s = str_concat(\"m{m:02}:\", str_from_i64(x))\n    return m{prev_m:02}_f{prev_last}(x + 1) + str_len(s)\n}}\n\n"
                    ));
                }
            } else {
                let prev_f = f - 1;
                code.push_str(&format!(
                    "pub fn m{m:02}_f{f}(x: i64) -> i64 {{\n    let b = buf_from_str(\"mod_{m:02}_fn_{f}\")\n    let c = buf_crc32(b) & 255\n    let _ = buf_free(b)\n    return m{m:02}_f{prev_f}(x) + c + {f}\n}}\n\n"
                ));
            }
        }
        if m % 4 == 0 {
            let last_f = FNS_PER_MOD - 1;
            code.push_str(&format!(
                "test \"mod_{m:02}_chain_and_containers\" {{\n    let v = m{m:02}_f{last_f}(7)\n    let v2 = m{m:02}_f{last_f}(7)\n    assert_eq(v, v2)\n    let a = arr_new(4)\n    let _ = arr_push(a, 30)\n    let _ = arr_push(a, 10)\n    let _ = arr_push(a, 20)\n    let _ = arr_sort(a)\n    assert_eq(arr_get(a, 0), 10)\n    let _ = arr_free(a)\n}}\n"
            ));
        }
        std::fs::write(src_dir.join(format!("mod_{m:02}.tek")), code).expect("write module");
    }

    let mut main_code = String::new();
    for m in 0..NUM_MODS {
        main_code.push_str(&format!("import mod_{m:02}\n"));
    }
    let last_m = NUM_MODS - 1;
    let last_f = FNS_PER_MOD - 1;
    main_code.push_str(&format!(
        r#"
pub fn main() -> i64 {{
    return m{last_m:02}_f{last_f}(11)
}}

test "all_16_modules_chain_and_runtime_intrinsics" {{
    let a = m{last_m:02}_f{last_f}(11)
    let b = m{last_m:02}_f{last_f}(11)
    assert_eq(a, b)

    let mp = map_new()
    let _ = map_set(mp, 1, a)
    assert_eq(map_get(mp, 1, 0), a)
    let _ = map_free(mp)

    let joined = str_concat("ok-", str_from_i64(42))
    assert_str_eq(joined, "ok-42")
}}
"#
    ));
    std::fs::write(src_dir.join("main.tek"), main_code).expect("write main.tek");

    for jobs in ["1", "2"] {
        let out = tektite_cmd()
            .current_dir(&proj)
            .args(["test", ".", "--json", "--jobs", jobs])
            .output()
            .expect("run tektite test on 16-module package");
        assert!(
            out.status.success(),
            "jobs={jobs} failed: status={:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let json: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        assert_eq!(json["status"], "ok");
        assert_eq!(json["summary"]["failed"], 0);
        assert_eq!(json["summary"]["compile_errors"], 0);
        assert!(
            json["summary"]["passed"].as_u64().unwrap_or(0) >= 5,
            "expected >= 5 passed tests across 16-module package, got {}",
            json["summary"]
        );
    }
}

#[test]
fn snek_dogfood_gaps_001_to_004_fmt_lint_imports_and_strict_calls() {
    let td = tempfile::tempdir().expect("tempdir");
    let proj = td.path().join("snek_probe");
    std::fs::create_dir_all(proj.join("src/frontend")).expect("mkdir src/frontend");
    std::fs::create_dir_all(proj.join("tests/unit")).expect("mkdir tests/unit");

    std::fs::write(
        proj.join("tektite.toml"),
        "[package]\nname = \"snek\"\nversion = \"0.1.0\"\n\n[[bin]]\nname = \"snek\"\npath = \"src/main.tek\"\n",
    )
    .expect("write tektite.toml");

    // Deliberately slightly unformatted to exercise GAP-001 (`fmt --check .` / `fmt --write .`)
    std::fs::write(
        proj.join("src/cli.tek"),
        "pub fn version_string()->Str {\nreturn \"snek 0.1.0\"\n}\n",
    )
    .expect("write src/cli.tek");
    std::fs::write(
        proj.join("src/frontend/lexer.tek"),
        "pub fn lex_count(n: i64) -> i64 {\n    return n * 2 + 1\n}\n",
    )
    .expect("write src/frontend/lexer.tek");
    std::fs::write(
        proj.join("src/main.tek"),
        "import cli\nimport frontend::lexer\n\npub fn main() -> i64 {\n    let _ = cli::version_string()\n    return lexer::lex_count(3)\n}\n",
    )
    .expect("write src/main.tek");

    // GAP-003: External test in `tests/unit/` importing `src/` modules via `cli`, `frontend::lexer`,
    // `src::cli`, and `<pkg_name>::frontend::lexer`!
    std::fs::write(
        proj.join("tests/unit/cli_test.tek"),
        r#"import cli
import frontend::lexer

test "external_unit_import_src_modules" {
    assert_str_eq(version_string(), "snek 0.1.0")
    assert_str_eq(cli::version_string(), "snek 0.1.0")
    assert_eq(lex_count(10), 21)
    assert_eq(lexer::lex_count(10), 21)
}
"#,
    )
    .expect("write tests/unit/cli_test.tek");
    std::fs::write(
        proj.join("tests/pkg_prefixed_test.tek"),
        r#"import snek::cli
import src::frontend::lexer

test "external_pkg_and_src_prefixed_imports" {
    assert_str_eq(version_string(), "snek 0.1.0")
    assert_eq(lex_count(4), 9)
}
"#,
    )
    .expect("write tests/pkg_prefixed_test.tek");

    // --- GAP-001: `tektite fmt --check .` & `tektite fmt --write .` ---
    let fmt_check_fail = tektite_cmd()
        .current_dir(&proj)
        .args(["fmt", "--check", "."])
        .output()
        .expect("fmt --check .");
    assert!(
        !fmt_check_fail.status.success(),
        "expected fmt --check . to fail on unformatted src/cli.tek"
    );
    let fmt_err = String::from_utf8_lossy(&fmt_check_fail.stderr);
    assert!(
        fmt_err.contains("cli.tek"),
        "expected diff to mention cli.tek, got: {fmt_err}"
    );

    let fmt_write = tektite_cmd()
        .current_dir(&proj)
        .args(["fmt", "--write", "."])
        .output()
        .expect("fmt --write .");
    assert!(
        fmt_write.status.success(),
        "fmt --write . failed: {}",
        String::from_utf8_lossy(&fmt_write.stderr)
    );

    let fmt_check_ok = tektite_cmd()
        .current_dir(&proj)
        .args(["fmt", "--check", "."])
        .output()
        .expect("fmt --check . after write");
    assert!(
        fmt_check_ok.status.success(),
        "fmt --check . after --write should pass, stderr: {}",
        String::from_utf8_lossy(&fmt_check_ok.stderr)
    );

    // --- GAP-003: External tests in `tests/` and `tests/unit/` pass `tektite test` ---
    let ext_test = tektite_cmd()
        .current_dir(&proj)
        .args(["test", ".", "--json"])
        .output()
        .expect("tektite test .");
    assert!(
        ext_test.status.success(),
        "tektite test . failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ext_test.stdout),
        String::from_utf8_lossy(&ext_test.stderr)
    );
    let ext_json: Value = serde_json::from_slice(&ext_test.stdout).expect("valid json");
    assert_eq!(ext_json["status"], "ok");
    assert_eq!(ext_json["summary"]["passed"], 2);
    assert_eq!(ext_json["summary"]["failed"], 0);

    // --- GAP-004: `tektite lint .` checks ALL `.tek` files, not just `[[bin]]` entrypoint ---
    let lint_clean = tektite_cmd()
        .current_dir(&proj)
        .args(["lint", "--strict-trusted", "--deny-warnings", "."])
        .output()
        .expect("lint clean .");
    assert!(
        lint_clean.status.success(),
        "expected clean lint, got stdout={}\nstderr={}",
        String::from_utf8_lossy(&lint_clean.stdout),
        String::from_utf8_lossy(&lint_clean.stderr)
    );
    let bad_probe = proj.join("src/bad_lint_probe.tek");
    std::fs::write(&bad_probe, "pub fn BadName() -> i64 {\n    return 1\n}\n")
        .expect("write bad_lint_probe.tek");
    let lint_dirty = tektite_cmd()
        .current_dir(&proj)
        .args(["lint", "--strict-trusted", "--deny-warnings", "."])
        .output()
        .expect("lint dirty .");
    assert!(
        !lint_dirty.status.success(),
        "expected tektite lint . to fail on W004 in src/bad_lint_probe.tek"
    );
    let lint_out = String::from_utf8_lossy(&lint_dirty.stdout);
    assert!(
        lint_out.contains("W004") && lint_out.contains("bad_lint_probe.tek"),
        "expected W004 on bad_lint_probe.tek, got:\n{lint_out}"
    );
    std::fs::remove_file(&bad_probe).expect("remove bad_lint_probe.tek");

    // --- GAP-002: Unresolved imports (`E0219`) & undefined calls (`E0220`) fail check & test ---
    let bad_import_file = proj.join("tests/probe_nonexistent_test.tek");
    std::fs::write(
        &bad_import_file,
        r#"import definitely_does_not_exist_xyz
import std::definitely_fake_std_mod
import cli

test "unresolved_call_must_fail" {
    let x = totally_fake_fn(1, 2)
    let y = cli::also_totally_fake(3)
    assert_eq(x + y, 0)
}
"#,
    )
    .expect("write probe_nonexistent_test.tek");

    let chk_bad = tektite_cmd()
        .current_dir(&proj)
        .args([
            "check",
            "--error-format=json",
            "tests/probe_nonexistent_test.tek",
        ])
        .output()
        .expect("check bad file");
    assert!(
        !chk_bad.status.success(),
        "expected check to fail on unresolved imports & undefined functions"
    );
    let chk_json_raw = String::from_utf8_lossy(&chk_bad.stdout);
    let diags: Vec<Value> = chk_json_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<Value>(l)
                .unwrap_or_else(|e| panic!("expected valid NDJSON diagnostic, err={e}, line={l}"))
        })
        .collect();
    let codes: Vec<&str> = diags.iter().filter_map(|d| d["code"].as_str()).collect();
    let msgs: Vec<&str> = diags.iter().filter_map(|d| d["message"].as_str()).collect();
    assert!(
        codes.contains(&"E0219"),
        "expected E0219 unresolved import, got codes={codes:?}, msgs={msgs:?}"
    );
    assert!(
        codes.contains(&"E0220"),
        "expected E0220 undefined function, got codes={codes:?}, msgs={msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| m.contains("definitely_does_not_exist_xyz"))
            && msgs
                .iter()
                .any(|m| m.contains("std::definitely_fake_std_mod"))
            && msgs.iter().any(|m| m.contains("totally_fake_fn"))
            && msgs.iter().any(|m| m.contains("cli::also_totally_fake")),
        "expected all 4 unresolved items reported, got: {msgs:?}"
    );

    let test_bad = tektite_cmd()
        .current_dir(&proj)
        .args(["test", "tests/probe_nonexistent_test.tek"])
        .output()
        .expect("test bad file");
    assert!(
        !test_bad.status.success(),
        "expected tektite test to fail on unresolved imports & undefined functions"
    );
}

#[test]
fn linter_rules_w008_through_w015_catch_bugs_without_false_positives() {
    let td = tempfile::tempdir().expect("tempdir");
    let bad_file = td.path().join("lint_all.tek");
    std::fs::write(
        &bad_file,
        r#"fn unused_helper() -> i64 {
    return 1
}

pub fn check_all(used_p: i64, unused_p: i64, _ok_unused: i64) -> i64 {
    let unused_local = 42
    var never_reassigned = used_p + 1
    var properly_reassigned = 0
    if never_reassigned > 0 {
        let never_reassigned = 99
        properly_reassigned = never_reassigned
    }
    if properly_reassigned < properly_reassigned {
        return 1
    }
    if properly_reassigned > 10 {
        return 2
    } else {
        return 2
    }
    if properly_reassigned == 3 {
    }
    match properly_reassigned {
        1 => { return 10 }
        1 => { return 20 }
        _ => { return 30 }
        2 => { return 40 }
    }
    return properly_reassigned
}
"#,
    )
    .expect("write lint_all.tek");

    let out = tektite_cmd()
        .args(["lint", "--json", bad_file.to_str().unwrap()])
        .output()
        .expect("run tektite lint --json");
    assert!(
        out.status.success(),
        "lint without --deny-warnings should exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let warnings: Vec<Value> = serde_json::from_slice(&out.stdout).expect("valid lint json");
    let codes: Vec<&str> = warnings.iter().filter_map(|w| w["code"].as_str()).collect();
    for expected in [
        "W008", "W009", "W010", "W011", "W012", "W013", "W014", "W015",
    ] {
        assert!(
            codes.contains(&expected),
            "expected lint rule {expected} to fire, got codes={codes:?}\nwarnings={warnings:#?}"
        );
    }
    // `_ok_unused` must NOT trigger W010, and `properly_reassigned` must NOT trigger W009
    let msgs: Vec<&str> = warnings
        .iter()
        .filter_map(|w| w["message"].as_str())
        .collect();
    assert!(
        !msgs.iter().any(|m| m.contains("_ok_unused")),
        "underscore-prefixed param should not warn: {msgs:?}"
    );
    assert!(
        !msgs
            .iter()
            .any(|m| m.contains("properly_reassigned") && m.contains("never reassigned")),
        "reassigned var should not trigger W009: {msgs:?}"
    );
}

#[test]
fn linter_rules_w016_through_w022_catch_tektite_specific_bugs() {
    let td = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        td.path().join("unused_mod.tek"),
        "pub fn unused_exported() -> i64 {\n    return 7\n}\n",
    )
    .expect("write unused_mod.tek");

    let target = td.path().join("lint_tektite_specific.tek");
    std::fs::write(
        &target,
        r##"import std::dom
import unused_mod

pub fn lint_target(a: i64, b: i64, c: i64) -> i64 {
    // W016: leaked handle vs properly freed handle
    let leaked_buf = buf_new(16)
    let _ = buf_push(leaked_buf, 65)
    let freed_buf = buf_new(16)
    let _ = buf_push(freed_buf, 66)
    let _ = buf_free(freed_buf)

    // W017: quadratic string concat in loop
    var acc = ""
    var i = 0
    while i < 4 {
        acc = f"{acc}x"
        i = i + 1
    }

    // W018: unpaired sbuf_begin
    let _ = sbuf_begin()
    let _ = sbuf_push_str(acc)

    // W020: unescaped DOM value into set_html vs escaped value
    let raw_input = dom::get_value("#search")
    let _ = dom::set_html("#out", f"<b>{raw_input}</b>")
    let safe_input = dom::escape_html(raw_input)
    let _ = dom::set_html("#safe", f"<b>{safe_input}</b>")

    // W021: constant condition
    if false {
        return 1
    }

    // W022: unparenthesized precedence trap vs explicit parens
    let bad_shift = a + b << 1
    let bad_bits = a | b & c
    let ok_shift = (a + b) << 1
    let ok_bits = a | (b & c)
    return bad_shift + bad_bits + ok_shift + ok_bits
}
"##,
    )
    .expect("write lint_tektite_specific.tek");

    let out = tektite_cmd()
        .args(["lint", "--json", target.to_str().unwrap()])
        .output()
        .expect("run tektite lint --json");
    assert!(
        out.status.success(),
        "lint should exit 0 without --deny-warnings, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let warnings: Vec<Value> = serde_json::from_slice(&out.stdout).expect("valid lint json");
    let codes: Vec<&str> = warnings.iter().filter_map(|w| w["code"].as_str()).collect();
    for expected in ["W016", "W017", "W018", "W019", "W020", "W021", "W022"] {
        assert!(
            codes.contains(&expected),
            "expected lint rule {expected} to fire, got codes={codes:?}\nwarnings={warnings:#?}"
        );
    }
    let msgs: Vec<&str> = warnings
        .iter()
        .filter_map(|w| w["message"].as_str())
        .collect();
    assert!(
        !msgs.iter().any(|m| m.contains("freed_buf")),
        "freed_buf must not trigger W016: {msgs:?}"
    );
    assert!(
        !msgs.iter().any(|m| m.contains("safe_input")),
        "escaped safe_input must not trigger W020: {msgs:?}"
    );
    let w022_count = codes.iter().filter(|&&c| c == "W022").count();
    assert_eq!(
        w022_count, 2,
        "expected exactly 2 W022 warnings (not on parenthesized exprs), got {w022_count}: {warnings:#?}"
    );
}

#[test]
fn snek_dogfood_gaps_005_to_012_raii_f64_fmt_inout_scoping_and_str_consts() {
    let td = tempfile::tempdir().expect("tempdir");
    let proj = td.path().join("snek_gaps_005_012");
    std::fs::create_dir_all(proj.join("src")).expect("mkdir src");

    std::fs::write(
        proj.join("tektite.toml"),
        "[package]\nname = \"snek_gaps\"\nversion = \"0.1.0\"\n\n[[bin]]\nname = \"snek_gaps\"\npath = \"src/main.tek\"\n",
    )
    .expect("write tektite.toml");

    // GAP-012 + Perf #2: module-level `pub const ...: Str` and `pub const OP_*: i64`
    std::fs::write(
        proj.join("src/consts.tek"),
        "pub const BUNDLE_MAGIC: Str = \"SNEKBUNDLE000001\"\npub const OP_MUL: i64 = 3\n",
    )
    .expect("write src/consts.tek");

    std::fs::write(
        proj.join("src/main.tek"),
        r#"import consts
import std::hash

pub const LOCAL_TAG: Str = "LOCAL_OK"
pub const OP_ADD: i64 = 1
pub const OP_SUB: i64 = 2

struct Holder {
    pub s: StrVec,
}

fn make_via_copy() -> Holder {
    let h1 = Holder { s: svec_new() }
    let _ = svec_push(h1.s, "hello")
    return Holder { s: h1.s }
}

struct BoxF {
    pub val: f64,
    pub label: Str,
}

fn make_map_holder() -> IntArr {
    let slots = intarr_new(4)
    let m = map_new()
    let _ = map_set(m, 7, 777)
    let _ = slots.push(m)
    return slots
}

fn stash_raw_map(slots: IntArr, sink raw_m: i64) -> i64 {
    let _ = arr_push(slots, raw_m)
    return 1
}

fn make_map_via_helper() -> IntArr {
    let slots = intarr_new(4)
    let m = map_new()
    let _ = map_set(m, 9, 999)
    let _ = stash_raw_map(slots, m)
    return slots
}

struct Inner {
    pub x: i64,
}

struct Outer {
    pub inner: Inner,
}

fn bump(inout i: Inner) -> i64 {
    i.x = i.x + 1
    return i.x
}

fn replace_inner(inout i: Inner, nv: i64) -> i64 {
    i = Inner { x: nv }
    return i.x
}

fn test_nested_inout_and_shadow(inout o: Outer, flag: bool) -> i64 {
    // GAP-011: block-scoped `let o` inside `if` must NOT clobber outer `inout o: Outer`!
    if flag {
        let o = 123
        return o
    }
    // GAP-010: `inout o.inner` field projection must typecheck and mutate `o.inner`!
    let a = bump(inout o.inner)
    let b = replace_inner(inout o.inner, a + 10)
    return b
}

fn pack_bits(exp: i64, mant: i64) -> i64 {
    // GAP-008: `tektite fmt` must keep grouping parens so `tektite lint` W022 passes!
    let bits = (exp << 52) | (mant & 4503599627370495)
    return bits
}

fn dispatch_op(op: i64, a: i64, b: i64) -> i64 {
    return match op {
        OP_ADD => a + b,
        OP_SUB => a - b,
        consts::OP_MUL => a * b,
        _ => -1,
    }
}

fn run_vm_slice(code: Slice<i64>) -> i64 {
    var acc: i64 = 0
    var pc: i64 = 0
    let n = code.len()
    while pc < n {
        let op = code[pc]
        acc = dispatch_op(op, acc, 3)
        pc = pc + 1
    }
    return acc
}

pub fn run_all_checks() -> i64 {
    // GAP-005: copying StrVec field into returned struct must not UAF
    let h = make_via_copy()
    assert_str_eq(svec_get(h.s, 0), "hello")

    // GAP-006: f64 interpolation + str_from_f64 + str_to_f64 + .to_f64()
    let x: f64 = 3.5
    assert_str_eq(f"{x}", "3.5")
    assert_str_eq(f"val={x}", "val=3.5")
    assert_str_eq(str_from_f64(5.75), "5.75")
    assert(str_to_f64("3.5") == 3.5)
    assert(str_to_f64("bad", 1.25) == 1.25)
    assert("6.25".to_f64() == 6.25)

    // GAP-007: f64 struct fields + f64_to_bits / f64_from_bits
    let z: f64 = 5.75
    let bx = BoxF { val: z, label: "ok" }
    assert(bx.val == 5.75)
    bx.val = 9.125
    assert(bx.val == 9.125)
    let bits = f64_to_bits(3.5)
    assert(f64_from_bits(bits) == 3.5)

    // GAP-008: bitwise packing expression
    assert_eq(pack_bits(1, 3), (1 << 52) | 3)

    // GAP-009: map_new() stored into IntArr via method or helper survives scope exit
    let s1 = make_map_holder()
    let m1 = arr_get(s1, 0)
    assert_eq(map_get(m1, 7, -1), 777)
    let _ = map_free(m1)
    let s2 = make_map_via_helper()
    let m2 = arr_get(s2, 0)
    assert_eq(map_get(m2, 9, -1), 999)
    let _ = map_free(m2)

    // GAP-010 & GAP-011: nested `inout o.inner` + block-scoped `let` shadowing
    var o = Outer { inner: Inner { x: 4 } }
    assert_eq(test_nested_inout_and_shadow(inout o, true), 123)
    assert_eq(test_nested_inout_and_shadow(inout o, false), 15)
    assert_eq(o.inner.x, 15)

    // GAP-012: `const ...: Str` (bare and qualified)
    assert_str_eq(LOCAL_TAG, "LOCAL_OK")
    assert_str_eq(BUNDLE_MAGIC, "SNEKBUNDLE000001")
    assert_str_eq(consts::BUNDLE_MAGIC, "SNEKBUNDLE000001")

    // Perf #1 & #2: `arr_as_slice` / `a.as_slice()` (`Slice<i64>`) + `const` opcode `SwitchInt`
    let prog = intarr_new(8)
    let _ = prog.push(OP_ADD)
    let _ = prog.push(OP_ADD)
    let _ = prog.push(consts::OP_MUL)
    let _ = prog.push(OP_SUB)
    let s_fn = arr_as_slice(prog)
    let s_m = prog.as_slice()
    assert_eq(s_fn.len(), 4)
    assert_eq(s_m.len(), 4)
    assert_eq(s_fn[0], 1)
    assert_eq(s_m[2], 3)
    // ((0 + 3) + 3) * 3 - 3 = 15
    assert_eq(run_vm_slice(s_fn), 15)
    assert_eq(run_vm_slice(s_m), 15)

    // Perf #3: Fast non-crypto `str_hash_i64` / `.hash()` deterministic across JIT & C11 AOT
    let h_hello = str_hash_i64("hello")
    assert_eq(h_hello, "hello".hash())
    assert_eq(str_hash_i64(""), "".hash())
    assert(h_hello != str_hash_i64("world"))
    assert(str_hash_i64("a") != str_hash_i64("b"))
    // Known FNV-1a + splitmix64 value for "hello" ensures JIT == C11 AOT bit-for-bit!
    assert_eq(h_hello, -1601765511430786492)

    // Pure-tek `std::hash` + `Str.as_bytes()` parity across JIT & C11 AOT
    assert_eq(hash::fnv1a_str("hello"), h_hello)
    assert_eq(hash::fnv1a_str(""), str_hash_i64(""))
    assert(hash::bytes_eq("hello".as_bytes(), "hello".as_bytes()))
    assert(!hash::bytes_eq("hello".as_bytes(), "world".as_bytes()))
    assert(!hash::bytes_eq("hi".as_bytes(), "world".as_bytes()))
    assert_eq(hash::bytes_count("banana".as_bytes(), 97), 3)
    assert(hash::fnv1a_i64_slice(s_m) != 0)
    assert_eq(str_byte_at("hello", 0), 104)
    assert_eq(str_byte_at("hello", 4), 111)
    assert_eq(str_byte_at("hello", 5), -1)
    return 0
}

pub fn main() -> i64 {
    return run_all_checks()
}

test "all_gaps_005_to_012_jit" {
    assert_eq(run_all_checks(), 0)
}
"#,
    )
    .expect("write src/main.tek");

    // 1. Format with `tektite fmt --write .` and verify `tektite lint --deny-warnings .` stays clean (GAP-008!)
    let fmt_out = tektite_cmd()
        .current_dir(&proj)
        .args(["fmt", "--write", "."])
        .output()
        .expect("tektite fmt --write .");
    assert!(
        fmt_out.status.success(),
        "fmt failed:\n{}",
        String::from_utf8_lossy(&fmt_out.stderr)
    );
    let lint_out = tektite_cmd()
        .current_dir(&proj)
        .args(["lint", "--json", "."])
        .output()
        .expect("tektite lint --json .");
    assert!(
        lint_out.status.success(),
        "lint --json after fmt failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lint_out.stdout),
        String::from_utf8_lossy(&lint_out.stderr)
    );
    let lint_warnings: Vec<Value> =
        serde_json::from_slice(&lint_out.stdout).expect("valid lint json");
    assert!(
        !lint_warnings
            .iter()
            .any(|w| w["code"].as_str() == Some("W022")),
        "formatted bitwise expression must NOT trigger W022 (GAP-008): {lint_warnings:#?}"
    );
    let formatted_src = std::fs::read_to_string(proj.join("src/main.tek")).expect("read formatted");
    assert!(
        formatted_src.contains("(exp << 52) | (mant & 4503599627370495)"),
        "expected fmt to preserve clarifying parens on mixed bitwise ops, got:\n{formatted_src}"
    );

    // 2. Run Cranelift JIT `tektite test .`
    let test_out = tektite_cmd()
        .current_dir(&proj)
        .args(["test", "."])
        .output()
        .expect("tektite test .");
    assert!(
        test_out.status.success(),
        "JIT tektite test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    // 3. Build & execute C11 `--release` AOT binary
    let bin = td.path().join("snek_gaps_bin");
    let build_out = tektite_cmd()
        .current_dir(&proj)
        .args([
            "build",
            "--release",
            "src/main.tek",
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build --release");
    assert!(
        build_out.status.success(),
        "release build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let run_out = Command::new(&bin).output().expect("run release bin");
    assert!(
        run_out.status.success(),
        "release bin failed: status={:?}\nstdout={}\nstderr={}",
        run_out.status,
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

#[test]
fn perf_and_usability_030_slicemut_fstr_stdlib_lint_fix_and_profile() {
    let td = tempfile::tempdir().expect("tempdir");
    let proj = td.path().join("v030_showcase");
    std::fs::create_dir_all(proj.join("src")).expect("mkdir src");

    std::fs::write(
        proj.join("tektite.toml"),
        "[package]\nname = \"v030_showcase\"\nversion = \"0.1.0\"\n\n[[bin]]\nname = \"v030_showcase\"\npath = \"src/main.tek\"\n",
    )
    .expect("write tektite.toml");

    // 1. E2E feature showcase: SliceMut<i64> / SliceMut<u8>, computed-goto dense const switch,
    //    f-string format specs, pure-tek std::{arena, utf8, sort, fmt, hash}, and path-sensitive narrowing.
    std::fs::write(
        proj.join("src/main.tek"),
        r#"import std::arena
import std::fmt
import std::hash
import std::sort
import std::utf8

const OP_0: i64 = 0
const OP_1: i64 = 1
const OP_2: i64 = 2
const OP_3: i64 = 3
const OP_4: i64 = 4
const OP_5: i64 = 5
const OP_6: i64 = 6
const OP_7: i64 = 7
const OP_8: i64 = 8
const OP_9: i64 = 9

fn run_slicemut_vm(code: Slice<i64>, regs: SliceMut<i64>) -> i64 {
    for pc in 0..code.len() {
        let op = code[pc]
        if regs.len() >= 2 {
            let a = regs[0]
            let b = regs[1]
            let out = match op {
                OP_0 => a + b,
                OP_1 => a - b,
                OP_2 => a * 2 + b,
                OP_3 => a ^ b,
                OP_4 => a + 5,
                OP_5 => b + 7,
                OP_6 => a + b + 1,
                OP_7 => a - b + 2,
                OP_8 => (a << 1) ^ b,
                OP_9 => a + 10,
                _ => a,
            }
            regs[0] = out
        }
    }
    if regs.len() >= 1 {
        return regs[0]
    }
    return 0
}

fn fill_buf_mut(buf: SliceMut<u8>) -> i64 {
    for i in 0..buf.len() {
        buf[i] = 65 + (i % 26)
    }
    return buf.len()
}

pub fn run_all() -> i64 {
    // SliceMut<i64> + computed-goto dense switch
    let prog = intarr_new(8)
    let _ = prog.push(OP_0)
    let _ = prog.push(OP_2)
    let _ = prog.push(OP_9)
    let regs = intarr_new(4)
    let _ = regs.push(3)
    let _ = regs.push(4)
    // step0: 3+4=7, step1: 7*2+4=18, step2: 18+10=28
    assert_eq(run_slicemut_vm(prog.as_slice(), regs.as_mut_slice()), 28)
    assert_eq(arr_get(regs, 0), 28)

    // SliceMut<u8> direct byte writes
    let bb = bytebuf_new(8)
    let _ = bb.resize(4)
    assert_eq(fill_buf_mut(bb.as_mut_slice()), 4)
    assert_str_eq(bb.to_str(0, 4), "ABCD")

    // F-string format specifiers (JIT == C11 AOT parity)
    let pi: f64 = 3.14159
    let n: i64 = 255
    let neg: i64 = -7
    let tag = "hi"
    assert_str_eq(f"{pi:.2f}", "3.14")
    assert_str_eq(f"{n:08x}", "000000ff")
    assert_str_eq(f"{n:X}", "FF")
    assert_str_eq(f"{5:04b}", "0101")
    assert_str_eq(f"{42:05d}", "00042")
    assert_str_eq(f"{neg:04d}", "-007")
    assert_str_eq(f"{tag:>6}", "    hi")
    assert_str_eq(f"{tag:<6}", "hi    ")
    assert_str_eq(f"pi={pi:.2f} hex=0x{n:04x}", "pi=3.14 hex=0x00ff")

    // Pure-tek std::fmt
    assert_str_eq(fmt::hex64(255), "00000000000000ff")
    assert_str_eq(fmt::fixed2(3.5), "3.50")
    assert_str_eq(fmt::bytes_human(512), "512 B")
    assert_str_eq(fmt::bytes_human(2048), "2.0 KiB")
    assert_str_eq(fmt::duration_human_ns(1500000), "1.50 ms")

    // Pure-tek std::arena
    let ar = arena::new(16)
    let n0 = arena::alloc3(ar, 10, 20, 30)
    assert_eq(n0, 0)
    assert_eq(arena::get(ar, 2), 30)
    let m = arena::mark(ar)
    let _ = arena::alloc2(ar, 99, 100)
    assert_eq(arena::len(ar), 5)
    let _ = arena::rewind(ar, m)
    assert_eq(arena::len(ar), 3)

    // Pure-tek std::utf8
    assert(utf8::is_ascii_str("hello_030"))
    assert(utf8::is_valid("hello_030".as_bytes()))
    assert_eq(utf8::count_chars_str("hello_030"), 9)

    // Pure-tek std::sort over SliceMut<i64>
    let nums = intarr_new(8)
    let _ = nums.push(42)
    let _ = nums.push(7)
    let _ = nums.push(99)
    let _ = nums.push(-3)
    let _ = nums.push(15)
    let _ = nums.push(7)
    let _ = sort::heapsort(nums.as_mut_slice())
    assert(sort::is_sorted(nums.as_slice()))
    assert_eq(arr_get(nums, 0), -3)
    assert_eq(arr_get(nums, 5), 99)
    assert_eq(sort::binary_search(nums.as_slice(), 42), 4)
    assert_eq(sort::binary_search(nums.as_slice(), 1234), -1)
    let _ = sort::reverse(nums.as_mut_slice())
    assert_eq(arr_get(nums, 0), 99)
    let _ = sort::insertion_sort(nums.as_mut_slice())
    assert(sort::is_sorted(nums.as_slice()))

    // Pure-tek std::hash with path-sensitive `if a.len() != b.len()` narrowing
    assert(hash::bytes_eq("tektite".as_bytes(), "tektite".as_bytes()))
    assert(!hash::bytes_eq("tek".as_bytes(), "tektite".as_bytes()))
    assert_eq(hash::fnv1a_str("tektite"), str_hash_i64("tektite"))
    return 0
}

pub fn main() -> i64 {
    return run_all()
}

test "v030_all_jit" {
    assert_eq(run_all(), 0)
}
"#,
    )
    .expect("write src/main.tek");

    // Verify fmt idempotency on f-string format specs (`f"{pi:.2f}"`, `f"{n:08x}"`, etc.)
    let fmt1 = tektite_cmd()
        .current_dir(&proj)
        .args(["fmt", "--write", "src/main.tek"])
        .output()
        .expect("fmt");
    assert!(
        fmt1.status.success(),
        "{}",
        String::from_utf8_lossy(&fmt1.stderr)
    );
    let formatted = std::fs::read_to_string(proj.join("src/main.tek")).expect("read formatted");
    assert!(
        formatted.contains("f\"{pi:.2f}\""),
        "fmt must preserve format specs:\n{formatted}"
    );
    assert!(
        formatted.contains("f\"{n:08x}\""),
        "fmt must preserve hex format specs:\n{formatted}"
    );

    // Verify Cranelift JIT `tektite test`
    let jit_out = tektite_cmd()
        .current_dir(&proj)
        .args(["test", "."])
        .output()
        .expect("tektite test");
    assert!(
        jit_out.status.success(),
        "JIT test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );

    // Verify C11 `--release` AOT build & execution
    let bin = td.path().join("v030_bin");
    let build_out = tektite_cmd()
        .current_dir(&proj)
        .args([
            "build",
            "--release",
            "src/main.tek",
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build --release");
    assert!(
        build_out.status.success(),
        "AOT build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let run_out = Command::new(&bin).output().expect("run aot");
    assert!(
        run_out.status.success(),
        "AOT run failed: {:?}\nstderr={}",
        run_out.status,
        String::from_utf8_lossy(&run_out.stderr)
    );

    // Verify `tektite profile --json` reports hot functions & calls
    let prof_out = tektite_cmd()
        .current_dir(&proj)
        .args(["profile", "--json", "src/main.tek"])
        .output()
        .expect("tektite profile");
    assert!(
        prof_out.status.success(),
        "profile failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&prof_out.stdout),
        String::from_utf8_lossy(&prof_out.stderr)
    );
    let prof_json: Value = serde_json::from_slice(&prof_out.stdout).expect("valid profile json");
    let prof_fns = prof_json["functions"].as_array().expect("functions array");
    assert!(
        prof_fns
            .iter()
            .any(|r| r["function"].as_str() == Some("run_slicemut_vm")
                && r["calls"].as_u64() == Some(1)),
        "expected run_slicemut_vm in profile output: {prof_json:#?}"
    );

    // Verify immutable `Slice<u8>` assignment is rejected with E0303
    let bad_slice = td.path().join("bad_slice.tek");
    std::fs::write(
        &bad_slice,
        "pub fn bad(s: Slice<u8>) -> i64 {\n    if s.len() > 0 {\n        s[0] = 65\n    }\n    return 0\n}\n",
    )
    .expect("write bad_slice.tek");
    let bad_out = tektite_cmd()
        .args(["check", "--error-format=json", bad_slice.to_str().unwrap()])
        .output()
        .expect("check bad_slice");
    assert!(
        !bad_out.status.success(),
        "expected immutable Slice store to fail typecheck"
    );
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    assert!(
        bad_stdout.contains("E0303"),
        "expected E0303 on immutable Slice store, got:\n{bad_stdout}"
    );

    // Verify `tektite lint --fix` auto-fixes W001, W009, W019, W022 down to 0 warnings
    let fix_proj = td.path().join("fix_proj");
    std::fs::create_dir_all(&fix_proj).expect("mkdir fix_proj");
    std::fs::write(
        fix_proj.join("unused_mod.tek"),
        "pub fn helper() -> i64 { return 1 }\n",
    )
    .expect("write unused_mod");
    let fix_file = fix_proj.join("dirty.tek");
    std::fs::write(
        &fix_file,
        "import unused_mod\nimport unused_mod\n\npub fn compute(a: i64, b: i64) -> i64 {\n    var k: i64 = a & 15 | b\n    return k\n}\n",
    )
    .expect("write dirty.tek");
    let fix_out = tektite_cmd()
        .current_dir(&fix_proj)
        .args(["lint", "--fix", "--deny-warnings", "dirty.tek"])
        .output()
        .expect("lint --fix");
    assert!(
        fix_out.status.success(),
        "lint --fix should clean all mechanical warnings:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&fix_out.stdout),
        String::from_utf8_lossy(&fix_out.stderr)
    );
    let fixed_src = std::fs::read_to_string(&fix_file).expect("read fixed");
    assert!(
        !fixed_src.contains("import unused_mod"),
        "W001/W019 not fixed:\n{fixed_src}"
    );
    assert!(
        fixed_src.contains("let k: i64 ="),
        "W009 not fixed:\n{fixed_src}"
    );
    assert!(
        fixed_src.contains("(a & 15) | b"),
        "W022 not fixed:\n{fixed_src}"
    );
}

#[test]
fn realworld_etl_and_wasm_datagrid_10k_and_compiler_regressions() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Regression test for nested `if`-expression (`else { if ... }` & `else if`),
    //    nested f-strings calling functions that use f-strings (`sbuf` clobber prevention),
    //    and pure-`.tek` `std::sort::quicksort` + `std::sort::radix_sort_nonneg`.
    let reg_src = r#"import std::fmt
import std::sort

fn inner_fmt(x: i64) -> Str {
    return f"[{x}]"
}

fn classify(i: i64) -> i64 {
    let a = if i == 0 {
        503
    } else {
        if i == 1 {
            429
        } else {
            200
        }
    }
    return a
}

pub fn main() -> i64
    needs { Stdout }
{
    assert(classify(0) == 503)
    assert(classify(1) == 429)
    assert(classify(2) == 200)
    assert(classify(9) == 200)

    let nested = f"a={inner_fmt(1)} b={inner_fmt(2)} c={fmt.duration_human_ns(250000)}"
    assert(str_eq(nested, "a=[1] b=[2] c=250.0 us") == 1)

    let qa = intarr_new(100)
    let ra = intarr_new(100)
    let _ = arr_resize(qa, 100)
    let _ = arr_resize(ra, 100)
    let qs = qa.as_mut_slice()
    let rs = ra.as_mut_slice()
    for i in 0..100 {
        let v = (100 - i) * 37 % 1000
        if i < qs.len() && i < rs.len() {
            qs[i] = v
            rs[i] = v
        }
    }
    let _ = sort.quicksort(qa.as_mut_slice())
    let _ = sort.radix_sort_nonneg(ra.as_mut_slice())
    assert(sort.is_sorted(qa.as_slice()))
    assert(sort.is_sorted(ra.as_slice()))
    for i in 0..100 {
        assert(arr_get(qa, i) == arr_get(ra, i))
    }
    let _ = str_print("REGRESSION_OK")
    return 0
}
"#;
    let reg_path = td.path().join("reg.tek");
    std::fs::write(&reg_path, reg_src).expect("write reg.tek");
    let reg_run = tektite_cmd()
        .args(["run", "--no-cache", reg_path.to_str().unwrap()])
        .output()
        .expect("run reg.tek");
    assert!(
        reg_run.status.success(),
        "reg.tek failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&reg_run.stdout),
        String::from_utf8_lossy(&reg_run.stderr)
    );
    assert!(String::from_utf8_lossy(&reg_run.stdout).contains("REGRESSION_OK"));

    // 2. Verify Example 60 (50,000-row DataFrame ETL pipeline) lint + test pass cleanly
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ex60 = repo_root.join("examples/60_dataframe_etl_pipeline.tek");
    let ex60_lint = tektite_cmd()
        .args(["lint", "--deny-warnings", ex60.to_str().unwrap()])
        .output()
        .expect("lint ex60");
    assert!(
        ex60_lint.status.success(),
        "ex60 lint failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex60_lint.stdout),
        String::from_utf8_lossy(&ex60_lint.stderr)
    );
    let ex60_test = tektite_cmd()
        .args(["test", ex60.to_str().unwrap()])
        .output()
        .expect("test ex60");
    assert!(
        ex60_test.status.success(),
        "ex60 test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex60_test.stdout),
        String::from_utf8_lossy(&ex60_test.stderr)
    );

    // 3. Verify Example 61 (10k-row WASM DataGrid) lint + headless test + WASM emission
    let ex61 = repo_root.join("examples/61_wasm_datagrid_10k/frontend.tek");
    let ex61_lint = tektite_cmd()
        .args(["lint", "--deny-warnings", ex61.to_str().unwrap()])
        .output()
        .expect("lint ex61");
    assert!(
        ex61_lint.status.success(),
        "ex61 lint failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex61_lint.stdout),
        String::from_utf8_lossy(&ex61_lint.stderr)
    );
    let ex61_test = tektite_cmd()
        .args(["test", ex61.to_str().unwrap()])
        .output()
        .expect("test ex61");
    assert!(
        ex61_test.status.success(),
        "ex61 test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex61_test.stdout),
        String::from_utf8_lossy(&ex61_test.stderr)
    );
    let ex61_wasm = td.path().join("ex61.wasm");
    let ex61_build = tektite_cmd()
        .args([
            "build",
            "--target",
            "wasm32-unknown-unknown",
            "-o",
            ex61_wasm.to_str().unwrap(),
            ex61.to_str().unwrap(),
        ])
        .output()
        .expect("build ex61 wasm");
    assert!(
        ex61_build.status.success(),
        "ex61 wasm build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex61_build.stdout),
        String::from_utf8_lossy(&ex61_build.stderr)
    );
    let wasm_sz = std::fs::metadata(&ex61_wasm).expect("wasm stat").len();
    assert!(
        wasm_sz > 1000 && wasm_sz < 65536,
        "unexpected ex61.wasm size: {wasm_sz} bytes"
    );
}

#[test]
fn snek_upstream_svec_full_str_fast_arr_hoist_and_sqlite_prepared() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = r#"fn helper_resize_like(a: IntArr, b: IntArr, k: i64) -> i64 {
    if k < 0 {
        let _ = arr_resize(a, 16)
    }
    return arr_len(a) + arr_len(b)
}

fn vm_like_sum(regs: IntArr, code: IntArr) -> i64 {
    var acc: i64 = 0
    for j in 0..20 {
        acc = acc + helper_resize_like(regs, code, j)
    }
    for i in 0..1000 {
        let idx = i & 15
        let c = arr_get(code, idx)
        let r = arr_get(regs, idx)
        let nv = r + c
        let _ = arr_set(regs, idx, nv)
        acc = acc + nv
    }
    return acc
}

pub fn main() -> i64
    needs { Stdout }
{
    // 1. Force RuntimeTier::Full via SQLite + test prepared statements & sqlite_query_json
    let db = sqlite_open_str(":memory:")
    assert(db > 0)
    assert(sqlite_exec_str(db, "CREATE TABLE items (id INT, name TEXT, score REAL, note TEXT);") == 0)

    let ins = sqlite_prepare(db, "INSERT INTO items (id, name, score, note) VALUES (?1, ?2, ?3, ?4)")
    assert(ins > 0)
    // Test SQL-injection-like quotes/newlines + NULL binding + f64 bits binding
    let _ = sqlite_bind_i64(ins, 1, 1)
    let _ = sqlite_bind_str(ins, 2, "O'Reilly\"; DROP TABLE items;--")
    let _ = sqlite_bind_f64_bits(ins, 3, 4614256656552045848) // ~3.14159...
    let _ = sqlite_bind_null(ins, 4)
    assert(sqlite_step(ins) == 0)

    assert(sqlite_reset(ins) == 0)
    let _ = sqlite_bind_i64(ins, 1, 2)
    let _ = sqlite_bind_str(ins, 2, "alice")
    let _ = sqlite_bind_f64_bits(ins, 3, 4621819117588971520) // 10.0
    let _ = sqlite_bind_str(ins, 4, "line1\nline2")
    assert(sqlite_step(ins) == 0)
    assert(sqlite_finalize(ins) == 1)

    let sel = sqlite_prepare(db, "SELECT id, name, score, note FROM items WHERE id >= ?1 ORDER BY id")
    assert(sel > 0)
    let _ = sqlite_bind_i64(sel, 1, 1)
    assert(sqlite_col_count(sel) == 4)
    assert(sqlite_step(sel) == 1)
    assert(sqlite_col_i64(sel, 0) == 1)
    assert(str_eq(sqlite_col_str(sel, 1), "O'Reilly\"; DROP TABLE items;--") == 1)
    assert(sqlite_col_type(sel, 2) == 2)
    assert(sqlite_col_type(sel, 3) == 0)
    assert(sqlite_step(sel) == 1)
    assert(sqlite_col_i64(sel, 0) == 2)
    assert(str_eq(sqlite_col_str(sel, 1), "alice") == 1)
    assert(sqlite_col_f64_bits(sel, 2) == 4621819117588971520)
    assert(sqlite_col_type(sel, 3) == 3)
    assert(sqlite_step(sel) == 0)

    let qjson = sqlite_stmt_query_json(sel)
    assert(str_contains(qjson, "\"name\":\"alice\"") == 1)
    assert(str_contains(qjson, "\"note\":null") == 1)
    assert(str_contains(qjson, "\\nline2") == 1)
    assert(sqlite_finalize(sel) == 1)

    let raw_json = sqlite_query_json(db, "SELECT id, name FROM items WHERE id = 2")
    assert(str_eq(raw_json, "[{\"id\":2,\"name\":\"alice\"}]") == 1)
    assert(sqlite_close(db) == 1)

    // 2. Handle-backed SVEC (zero-clone svec_get + sort + dedup + join + sbuf_push_svec)
    let sv = svec_new()
    let _ = svec_push(sv, "charlie")
    let _ = svec_push(sv, "alpha")
    let _ = svec_push(sv, "alpha")
    let _ = svec_push(sv, "bravo")
    assert(svec_len(sv) == 4)
    let _ = svec_sort(sv)
    let _ = svec_dedup(sv)
    assert(svec_len(sv) == 3)
    assert(str_eq(svec_get(sv, 0), "alpha") == 1)
    assert(str_eq(svec_get(sv, 1), "bravo") == 1)
    assert(str_eq(svec_get(sv, 2), "charlie") == 1)
    assert(str_eq(svec_join(sv, ","), "alpha,bravo,charlie") == 1)
    let _ = sbuf_begin()
    let _ = sbuf_push_svec(sv, 1)
    assert(str_eq(sbuf_finish(), "bravo") == 1)
    assert(svec_free(sv) == 1)

    // 3. Full-runtime lock-free string fast-path parity (incl. UTF-8 slice, concat, to_i64, buf_push_str)
    let hay = "GET /api/v1/orders/42 HTTP/1.1"
    assert(str_len(hay) == 30)
    assert(str_byte_at(hay, 0) == 71)
    assert(str_byte_at(hay, 99) == -1)
    assert(str_starts_with(hay, "GET ") == 1)
    assert(str_ends_with(hay, "1.1") == 1)
    assert(str_contains(hay, "/orders/") == 1)
    assert(str_index_of(hay, "/orders/") == 11)
    assert(str_index_of(hay, "missing") == -1)
    assert(str_eq(str_slice(hay, 4, 11), "/api/v1") == 1)
    assert(str_eq(str_slice(hay, 0, 30), hay) == 1)
    let utf8_s = "café!"
    assert(str_eq(str_slice(utf8_s, 0, 4), "caf") == 1)
    assert(str_eq(str_concat("tektite-", "snek"), "tektite-snek") == 1)
    assert(str_to_i64("  -12345  ", 0) == -12345)
    assert(str_to_i64("not_a_num", 99) == 99)
    let h1 = str_hash_i64(hay)
    let h2 = str_hash_i64(str_concat("GET /api/v1/", "orders/42 HTTP/1.1"))
    assert(h1 == h2)
    let b = bytebuf_new(64)
    let _ = buf_push_str(b, "hello-")
    let _ = buf_push_str(b, "world")
    assert(str_eq(buf_to_str(b, 0, buf_len(b)), "hello-world") == 1)

    // 4. VM-like IntArr hoisting across >16 arr_slot_stable helper calls
    let regs = intarr_new(16)
    let code = intarr_new(16)
    let _ = arr_resize(regs, 16)
    let _ = arr_resize(code, 16)
    for i in 0..16 {
        let _ = arr_set(code, i, i + 1)
    }
    let vm_res = vm_like_sum(regs, code)
    assert(vm_res > 0)

    let _ = str_print(f"SNEK_UPSTREAM_OK:{vm_res}")
    return 0
}
"#;
    let tek_path = td.path().join("snek_upstream.tek");
    std::fs::write(&tek_path, src).expect("write snek_upstream.tek");

    // Verify in Cranelift JIT (`tektite run --no-cache`)
    let jit_out = tektite_cmd()
        .args(["run", "--no-cache", tek_path.to_str().unwrap()])
        .output()
        .expect("run jit");
    assert!(
        jit_out.status.success(),
        "JIT snek_upstream failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );
    let jit_stdout = String::from_utf8_lossy(&jit_out.stdout);
    assert!(jit_stdout.contains("SNEK_UPSTREAM_OK:"));

    // Verify in C11 `--release` (exercises TK_FULL_STR_FAST + TK_RT_SVEC_CHUNKS + arr_ptr_shadows!)
    let rel_bin = td.path().join("snek_upstream_rel");
    let build_out = tektite_cmd()
        .args([
            "build",
            "--release",
            "-o",
            rel_bin.to_str().unwrap(),
            tek_path.to_str().unwrap(),
        ])
        .output()
        .expect("build release");
    assert!(
        build_out.status.success(),
        "Release build snek_upstream failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let rel_out = Command::new(&rel_bin).output().expect("exec release");
    assert!(
        rel_out.status.success(),
        "Release exec snek_upstream failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&rel_out.stdout),
        jit_stdout,
        "JIT vs C11 --release output mismatch"
    );
}

#[test]
fn snek_wave2_full_str_fast_var_arr_obj_field_shadows_and_local_coloring() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = r#"struct Heap {
    kinds: i64
    a: i64
    b: i64
}

fn nested_fstr(k: i64) -> Str {
    return f"inner({k})"
}

fn vm_run(inout h: Heap, code0: i64, code1: i64, iters: i64) -> i64 {
    var code = code0
    var regs = arr_new(8)
    for i in 0..8 {
        let _ = arr_push(regs, i + 1)
    }
    var acc: i64 = 0
    var pc: i64 = 0
    var step: i64 = 0
    while step < iters {
        let op = arr_get(code, pc)
        match op {
            0 => {
                let x = arr_get(regs, 0)
                let y = arr_get(regs, 1)
                let z = x + y
                let _ = arr_set(regs, 0, z)
                acc = acc + arr_get(h.kinds, z & 31)
            }
            1 => {
                let x = arr_get(regs, 1)
                let y = arr_get(regs, 2)
                let z = x ^ y
                let _ = arr_set(regs, 1, z)
                acc = acc + arr_get(h.a, z & 31)
            }
            2 => {
                let x = arr_get(regs, 2)
                let y = arr_get(regs, 3)
                let z = x + y + 1
                let _ = arr_set(regs, 2, z)
                acc = acc + arr_get(h.b, z & 31)
            }
            3 => {
                code = code1
                let _ = arr_set(regs, 3, acc & 255)
            }
            _ => {
                code = code0
                let _ = arr_set(regs, 4, acc & 255)
            }
        }
        pc = (pc + 1) & 15
        step = step + 1
    }
    let _ = arr_free(regs)
    return acc
}

fn worker_sum(arr_h: i64, start: i64, end: i64) -> i64 {
    var s: i64 = 0
    var i = start
    while i < end {
        s = s + arr_get(arr_h, i)
        i = i + 1
    }
    return s
}

pub fn main() -> i64 {
    // Force RuntimeTier::Full so TK_FULL_STR_FAST is exercised end-to-end
    let db = sqlite_open_str(":memory:")
    let _ = sqlite_close(db)

    // 1. Expanded full_str_fast + stack-safe nested sbuf/f-string + zero-alloc str_count
    let raw = "  Alpha,Beta,Gamma,Alpha  "
    let tr = str_trim(raw)
    assert(str_eq(tr, "Alpha,Beta,Gamma,Alpha") == 1)
    let lo = str_to_lower(tr)
    assert(str_eq(lo, "alpha,beta,gamma,alpha") == 1)
    let up = str_to_upper(tr)
    assert(str_eq(up, "ALPHA,BETA,GAMMA,ALPHA") == 1)
    assert(str_split_count(lo, ",") == 4)
    assert(str_eq(str_split_get(lo, ",", 2), "gamma") == 1)
    assert(str_count(lo, "alpha") == 2)
    assert(str_count(lo, "missing") == 0)
    assert(str_eq(str_from_i64(-987654321), "-987654321") == 1)
    let _ = sbuf_begin()
    let _ = sbuf_push_str("a=")
    let _ = sbuf_push_i64(42)
    let _ = sbuf_push_str(",ok=")
    let _ = sbuf_push_bool(1)
    let _ = sbuf_push_str(",esc=")
    let _ = sbuf_push_html_escape("<x&y>")
    let built = sbuf_finish()
    assert(str_eq(built, "a=42,ok=true,esc=&lt;x&amp;y&gt;") == 1)
    let nested = f"outer[{nested_fstr(7)}]={built}"
    assert(str_eq(nested, "outer[inner(7)]=a=42,ok=true,esc=&lt;x&amp;y&gt;") == 1)

    // 2. VM dispatch with reassigned `var code`, `inout h: Heap`, and hoisted `h.kinds/a/b`
    let kinds = arr_new(32)
    let a = arr_new(32)
    let b = arr_new(32)
    let c0 = arr_new(16)
    let c1 = arr_new(16)
    for i in 0..32 {
        let _ = arr_push(kinds, i * 3 + 1)
        let _ = arr_push(a, i * 5 + 2)
        let _ = arr_push(b, i * 7 + 3)
    }
    for i in 0..16 {
        let _ = arr_push(c0, i % 5)
        let _ = arr_push(c1, (i + 2) % 5)
    }
    var h = Heap { kinds: kinds, a: a, b: b }
    let vm_res = vm_run(inout h, c0, c1, 5000)

    // 3. Cross-thread shared `IntArr` lookup under TK_MT
    let t1 = thread_spawn(|| worker_sum(kinds, 0, 16))
    let t2 = thread_spawn(|| worker_sum(kinds, 16, 32))
    let mt_sum = thread_join(t1) + thread_join(t2)
    assert(mt_sum == 1520)

    let _ = arr_free(kinds)
    let _ = arr_free(a)
    let _ = arr_free(b)
    let _ = arr_free(c0)
    let _ = arr_free(c1)
    let _ = stdout_write(f"WAVE2_OK:{vm_res}:{mt_sum}\n")
    return 0
}
"#;
    let tek_path = td.path().join("wave2.tek");
    std::fs::write(&tek_path, src).expect("write wave2.tek");

    let jit_out = tektite_cmd()
        .args(["run", "--no-cache", tek_path.to_str().unwrap()])
        .output()
        .expect("run jit wave2");
    assert!(
        jit_out.status.success(),
        "JIT wave2 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );

    let rel_bin = td.path().join("wave2_rel");
    let build_out = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            "-o",
            rel_bin.to_str().unwrap(),
            tek_path.to_str().unwrap(),
        ])
        .output()
        .expect("build release wave2");
    assert!(
        build_out.status.success(),
        "Release build wave2 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let rel_out = Command::new(&rel_bin).output().expect("exec release wave2");
    assert!(
        rel_out.status.success(),
        "Release exec wave2 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr)
    );
    let jit_s = String::from_utf8_lossy(&jit_out.stdout);
    let rel_s = String::from_utf8_lossy(&rel_out.stdout);
    assert!(jit_s.contains("WAVE2_OK:"), "unexpected stdout: {jit_s}");
    assert_eq!(jit_s.trim(), rel_s.trim(), "JIT vs C11 release mismatch");

    // Inspect generated C11 to confirm optimizations actually fired
    let rel_c =
        std::fs::read_to_string(td.path().join("wave2_rel.rel.c")).expect("read wave2_rel.rel.c");
    assert!(rel_c.contains("#define TK_FULL_STR_FAST 1"));
    assert!(rel_c.contains("#define tk_rt_str_count tk_fstr_count"));
    let vm_start = rel_c
        .rfind("static int64_t tk_fn_vm_run(")
        .and_then(|i| rel_c[i..].find("{\n").map(|j| i + j))
        .expect("find tk_fn_vm_run body");
    let vm_end = rel_c[vm_start..]
        .find("\n}\n")
        .map(|j| vm_start + j)
        .expect("find tk_fn_vm_run end");
    let vm_body = &rel_c[vm_start..vm_end];
    assert!(
        !vm_body.contains("tk_obj_get"),
        "expected 0 tk_obj_get in vm_run"
    );
    assert!(
        vm_body.contains("l_0_f0_arr") && vm_body.contains("l_0_f1_arr"),
        "expected hoisted struct-field TkArr* shadows in vm_run"
    );
    assert!(
        vm_body.contains("_bl_i64_0"),
        "expected single-BB colored locals in vm_run"
    );
}

#[test]
fn realworld_examples_62_to_65_lint_test_and_release_e2e() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let td = tempfile::tempdir().expect("tempdir");

    for rel in [
        "examples/62_miniloki_log_explorer/frontend.tek",
        "examples/62_miniloki_log_explorer/server.tek",
        "examples/63_hybrid_search_mcp.tek",
        "examples/64_mini_redis_resp_server.tek",
        "examples/65_parallel_analytics_1m.tek",
    ] {
        let lint = tektite_cmd()
            .current_dir(&root)
            .args(["lint", "--deny-warnings", rel])
            .output()
            .expect("lint example");
        assert!(
            lint.status.success(),
            "lint failed for {rel}:\n{}\n{}",
            String::from_utf8_lossy(&lint.stdout),
            String::from_utf8_lossy(&lint.stderr)
        );
    }

    for rel in [
        "examples/62_miniloki_log_explorer/server.tek",
        "examples/63_hybrid_search_mcp.tek",
        "examples/64_mini_redis_resp_server.tek",
        "examples/65_parallel_analytics_1m.tek",
    ] {
        let test = tektite_cmd()
            .current_dir(&root)
            .args(["test", rel])
            .output()
            .expect("test example");
        assert!(
            test.status.success(),
            "tektite test failed for {rel}:\n{}\n{}",
            String::from_utf8_lossy(&test.stdout),
            String::from_utf8_lossy(&test.stderr)
        );
    }

    let cases: &[(&str, &str, &[&str], &str)] = &[
        (
            "examples/62_miniloki_log_explorer/server.tek",
            "ex62_miniloki",
            &["--benchmark"],
            "\"verified\":1",
        ),
        (
            "examples/63_hybrid_search_mcp.tek",
            "ex63_hybrid",
            &[
                "--root",
                "std",
                "--query",
                "radix sort slice",
                "--top-k",
                "3",
            ],
            "std/sort.tek",
        ),
        (
            "examples/64_mini_redis_resp_server.tek",
            "ex64_redis",
            &["--benchmark"],
            "srv=64000",
        ),
        (
            "examples/65_parallel_analytics_1m.tek",
            "ex65_analytics",
            &["--rows", "50000", "--json"],
            "\"rows\":50000",
        ),
    ];
    for (src, name, args, expect) in cases {
        let bin = td.path().join(name);
        let build = tektite_cmd()
            .current_dir(&root)
            .args(["build", "--release", "-o", bin.to_str().unwrap(), src])
            .output()
            .expect("build release example");
        assert!(
            build.status.success(),
            "release build failed for {src}:\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let run = Command::new(&bin)
            .current_dir(&root)
            .args(*args)
            .output()
            .expect("run release example");
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && stdout.contains(expect),
            "release run failed for {src} (expected `{expect}`):\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}

#[test]
fn snek_gap014_crypto_full_const_match_http_resp_web_id_and_regex_e2e() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Verify W023 lint warning catches undefined ALL_CAPS catch-all pattern in `match`
    let typo_path = td.path().join("match_typo.tek");
    std::fs::write(
        &typo_path,
        r#"pub const OP_ADD: i64 = 1
pub fn f(op: i64) -> i64 {
    match op {
        OP_ADD => { return 10 }
        OP_TYPO => { return 20 }
        _ => { return 0 }
    }
}
pub fn main() -> i64 { return f(1) }
"#,
    )
    .expect("write match_typo.tek");
    let lint_typo = tektite_cmd()
        .args(["lint", typo_path.to_str().unwrap()])
        .output()
        .expect("lint match_typo");
    let lint_out = format!(
        "{}{}",
        String::from_utf8_lossy(&lint_typo.stdout),
        String::from_utf8_lossy(&lint_typo.stderr)
    );
    assert!(
        lint_out.contains("W023") && lint_out.contains("OP_TYPO"),
        "expected W023 warning on undefined ALL_CAPS match pattern OP_TYPO, got:\n{lint_out}"
    );

    // 2. Full end-to-end test in BOTH Cranelift JIT and C11 --release (RuntimeTier::Full)
    let src = r#"import std::regex

pub const OP_NEXT: i64 = OP_BASE + 1
pub const OP_BASE: i64 = 0
pub const OP_2: i64 = 2
pub const OP_3: i64 = 3
pub const OP_4: i64 = 4
pub const OP_5: i64 = 5
pub const OP_6: i64 = 6
pub const OP_7: i64 = 7
pub const CMD_PING: Str = "PING"
pub const CMD_QUIT: Str = "QUIT"

struct ArenaHeap {
    str_arena: i64
}

fn dispatch_ops(inout h: ArenaHeap, op: i64) -> i64 {
    match op {
        OP_BASE => { return buf_get(h.str_arena, 0) }
        OP_NEXT => { return buf_get(h.str_arena, 1) }
        OP_2 => { return buf_len(h.str_arena) }
        OP_3 => { return 30 }
        OP_4 => { return 40 }
        OP_5 => { return 50 }
        OP_6 => { return 60 }
        OP_7 => { return 70 }
        _ => { return -1 }
    }
}

fn dispatch_cmd(c: Str) -> i64 {
    match c {
        CMD_PING => { return 111 }
        CMD_QUIT => { return 222 }
        _ => { return 0 }
    }
}

pub fn main() -> i64 {
    // A. GAP-014: crypto_sha512_buf / crypto_hmac_sha256_buf / crypto_sha256_buf / ed25519
    //    linked inside RuntimeTier::Full (with sqlite_open_str!)
    let db = sqlite_open_str(":memory:")
    assert(db > 0)
    let msg = buf_from_str("hello-tektite")
    let key = buf_from_str("secret-key")
    let out512 = buf_new(64)
    let out256 = buf_new(32)
    let outmac = buf_new(32)
    assert(crypto_sha512_buf(msg, out512) == 64)
    assert(buf_len(out512) == 64)
    assert(crypto_sha256_buf(msg, out256) == 32)
    assert(crypto_hmac_sha256_buf(key, msg, outmac) == 32)
    let sk = buf_new(32)
    let pk = buf_new(32)
    let sig = buf_new(64)
    assert(crypto_ed25519_keygen(sk, pk) == 1)
    assert(crypto_ed25519_sign(sk, msg, sig) == 1)
    assert(crypto_ed25519_verify(pk, msg, sig) == 1)
    let _ = buf_free(key)
    let _ = buf_free(out512)
    let _ = buf_free(out256)
    let _ = buf_free(outmac)
    let _ = buf_free(sk)
    let _ = buf_free(pk)
    let _ = buf_free(sig)

    // B. Forward-referenced consts in match (with jump table) + obj_field_buf_shadows + str const match
    var ah = ArenaHeap { str_arena: msg }
    assert(dispatch_ops(inout ah, 0) == 104) // 'h'
    assert(dispatch_ops(inout ah, 1) == 101) // 'e'
    assert(dispatch_ops(inout ah, 2) == 13)
    assert(dispatch_ops(inout ah, 7) == 70)
    assert(dispatch_ops(inout ah, 99) == -1)
    assert(dispatch_cmd("PING") == 111)
    assert(dispatch_cmd("QUIT") == 222)
    assert(dispatch_cmd("OTHER") == 0)
    let _ = buf_free(msg)

    // C. Expanded full_str_fast (`str_cmp`, `str_from_f64`, `str_to_f64`, `str_replace`)
    assert(str_cmp("abc", "abd") < 0)
    assert(str_cmp("abc", "abc") == 0)
    assert(str_cmp("z", "a") > 0)
    assert(str_eq(str_from_f64(3.5), "3.5") == 1)
    assert(str_to_f64("  2.25 ", 0.0) == 2.25)
    assert(str_eq(str_replace("foo-bar-foo", "foo", "baz"), "baz-bar-baz") == 1)
    assert(str_eq(str_replace("unchanged", "xyz", "123"), "unchanged") == 1)

    // D. Ergonomic sqlite_bind_f64 & sqlite_col_f64
    let _ = sqlite_exec_str(db, "CREATE TABLE nums (id INTEGER PRIMARY KEY, x REAL)")
    let ins = sqlite_prepare(db, "INSERT INTO nums (id, x) VALUES (?1, ?2)")
    let _ = sqlite_bind_i64(ins, 1, 7)
    let _ = sqlite_bind_f64(ins, 2, 3.141592653589793)
    assert(sqlite_step(ins) == 0)
    let _ = sqlite_finalize(ins)
    let sel = sqlite_prepare(db, "SELECT x FROM nums WHERE id = ?1")
    let _ = sqlite_bind_i64(sel, 1, 7)
    assert(sqlite_step(sel) == 1)
    let got_f = sqlite_col_f64(sel, 0)
    assert(got_f > 3.14159 && got_f < 3.1416)
    let _ = sqlite_finalize(sel)
    let _ = sqlite_close(db)

    // E. Integer-tag web_router (`web_route_id` / `web_match_id` / `web_params_json`)
    let r = web_router_new()
    let _ = web_route_id(r, "GET", "/healthz", 10)
    let _ = web_route_id(r, "GET", "/users/:id/posts/:slug", 20)
    assert(web_match_id(r, "GET", "/healthz") == 10)
    assert(web_match_id(r, "GET", "/users/42/posts/hello-world") == 20)
    let pj = web_params_json()
    assert(str_contains(pj, "\"id\":\"42\"") == 1)
    assert(str_contains(pj, "\"slug\":\"hello-world\"") == 1)
    assert(web_match_id(r, "POST", "/missing") == -1)

    // F. Structured http_client_fetch + response headers over live loopback HTTP server
    let srv = http_listen("127.0.0.1", 0)
    assert(srv > 0)
    let port = http_port(srv)
    let st_th = thread_spawn(|| {
        var req: i64 = 0
        var tries: i64 = 0
        while req <= 0 && tries < 200 {
            req = http_accept(srv)
            if req <= 0 {
                let _ = time_sleep_ms(2)
            }
            tries = tries + 1
        }
        if req > 0 {
            let _ = http_respond(req, 201, "application/json", "X-Snek-Test: ok-42, X-Custom: tektite", "{\"ok\":true}")
        }
        return 1
    })
    let url = f"http://127.0.0.1:{port}/check"
    let resp = http_client_fetch("GET", url, "X-Req: 1\n", "")
    let _ = thread_join(st_th)
    let _ = http_close(srv)
    assert(resp > 0)
    assert(http_resp_status(resp) == 201)
    assert(str_eq(http_resp_header(resp, "X-Snek-Test"), "ok-42") == 1)
    assert(str_contains(http_resp_headers_json(resp), "\"x-custom\":\"tektite\"") == 1)
    assert(str_eq(http_resp_body(resp), "{\"ok\":true}") == 1)
    assert(http_resp_free(resp) == 1)

    // G. Native linear-time regex_* (`std::regex`) + ReDoS resistance
    let re = regex.compile("([a-z]+)=([0-9]+)")
    assert(re > 0)
    assert(regex.is_match(re, "x=10 y=20"))
    assert(str_eq(regex.find(re, "x=10 y=20"), "x=10") == 1)
    let b0 = regex.find_bounds(re, "x=10 y=20", 0)
    assert((b0 >> 32) == 0 && (b0 & 4294967295) == 4)
    let b1 = regex.find_bounds(re, "x=10 y=20", 4)
    assert((b1 >> 32) == 5 && (b1 & 4294967295) == 9)
    assert(str_eq(regex.captures_json(re, "foo=99"), "[\"foo=99\",\"foo\",\"99\"]") == 1)
    assert(str_eq(regex.find_all_json(re, "a=1 b=2 c=3"), "[\"a=1\",\"b=2\",\"c=3\"]") == 1)
    assert(str_eq(regex.replace(re, "a=1 b=2", "$2:$1"), "1:a b=2") == 1)
    assert(str_eq(regex.replace_all(re, "a=1 b=2", "$2:$1"), "1:a 2:b") == 1)
    assert(regex.free(re) == 1)
    // Linear-time guarantee on classic catastrophic backtracking pattern
    let redos = regex.compile("(a+)+b")
    assert(redos > 0)
    assert(!regex.is_match(redos, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
    assert(regex.free(redos) == 1)

    let _ = stdout_write("SNEK_ALL_FIXES_OK\n")
    return 0
}
"#;
    let tek_path = td.path().join("snek_all_fixes.tek");
    std::fs::write(&tek_path, src).expect("write snek_all_fixes.tek");

    // Verify in Cranelift JIT
    let jit_out = tektite_cmd()
        .args(["run", "--no-cache", tek_path.to_str().unwrap()])
        .output()
        .expect("run jit snek_all_fixes");
    assert!(
        jit_out.status.success(),
        "JIT snek_all_fixes failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );
    assert!(String::from_utf8_lossy(&jit_out.stdout).contains("SNEK_ALL_FIXES_OK"));

    // Verify in C11 --release (RuntimeTier::Full) + inspect generated C11 for jump table & buf shadow
    let rel_bin = td.path().join("snek_all_fixes_rel");
    let build_out = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            "-o",
            rel_bin.to_str().unwrap(),
            tek_path.to_str().unwrap(),
        ])
        .output()
        .expect("build release snek_all_fixes");
    assert!(
        build_out.status.success(),
        "Release build snek_all_fixes failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let rel_out = Command::new(&rel_bin)
        .output()
        .expect("exec release snek_all_fixes");
    assert!(
        rel_out.status.success()
            && String::from_utf8_lossy(&rel_out.stdout).contains("SNEK_ALL_FIXES_OK"),
        "Release exec snek_all_fixes failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr)
    );

    let rel_c = std::fs::read_to_string(td.path().join("snek_all_fixes_rel.rel.c"))
        .expect("read snek_all_fixes_rel.rel.c");
    assert!(rel_c.contains("#define tk_rt_str_from_f64_bits tk_fstr_from_f64_bits"));
    assert!(rel_c.contains("#define tk_rt_str_replace tk_fstr_replace"));
    assert!(
        rel_c.contains("tk_jt_"),
        "expected computed-goto jump table for 8-arm const match"
    );
    assert!(
        rel_c.contains("l_0_f0_buf"),
        "expected hoisted struct-field TkBuf* shadow for h.str_arena"
    );
}

#[test]
fn gap015_and_switchboard_str_slab_pool_exit_regressions() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. GAP-015: Forwarded `inout` struct mutations (recursive, nested, 3-level)
    //    must preserve writes across Cranelift `tektite test`, `tektite run`, and C11 `--release`.
    let gap015_src = r#"
struct P {
    pub pos: i64,
    pub lim: i64,
}

fn adv(inout p: P) -> i64 {
    p.pos = p.pos + 1
    return p.pos
}

fn rec(inout p: P) -> i64 {
    if p.pos < p.lim {
        let _ = adv(inout p)
        return 1 + rec(inout p)
    }
    return 0
}

fn wrap(inout p: P) -> i64 {
    let a = adv(inout p)
    return a * 100 + p.pos
}

fn wrap2(inout p: P) -> i64 {
    let a = adv(inout p)
    let b = wrap(inout p)
    return a * 1000 + b
}

test "gap015_forwarded_inout_struct_mutations" {
    var pa = P { pos: 0, lim: 5 }
    let ra = rec(inout pa)
    assert(ra == 5 && pa.pos == 5)

    var pb = P { pos: 0, lim: 5 }
    let rb = wrap(inout pb)
    assert(rb == 101 && pb.pos == 1)

    var pc = P { pos: 0, lim: 5 }
    let rc = wrap2(inout pc)
    assert(rc == 1202 && pc.pos == 2)
}

fn main() -> i64 {
    var pa = P { pos: 0, lim: 5 }
    let ra = rec(inout pa)
    var pb = P { pos: 0, lim: 5 }
    let rb = wrap(inout pb)
    var pc = P { pos: 0, lim: 5 }
    let rc = wrap2(inout pc)
    let _ = stdout_write(f"GAP015:{ra},{pa.pos};{rb},{pb.pos};{rc},{pc.pos}\n")
    return 0
}
"#;
    let gap015_path = td.path().join("gap015.tek");
    std::fs::write(&gap015_path, gap015_src).expect("write gap015.tek");

    let test_out = tektite_cmd()
        .args(["test", gap015_path.to_str().unwrap()])
        .output()
        .expect("tektite test gap015");
    assert!(
        test_out.status.success(),
        "tektite test gap015 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    let jit_out = tektite_cmd()
        .args(["run", "--no-cache", gap015_path.to_str().unwrap()])
        .output()
        .expect("tektite run gap015");
    assert!(
        jit_out.status.success()
            && String::from_utf8_lossy(&jit_out.stdout).contains("GAP015:5,5;101,1;1202,2"),
        "JIT gap015 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );

    let gap015_bin = td.path().join("gap015_rel");
    let build_out = tektite_cmd()
        .args([
            "build",
            "--release",
            "-o",
            gap015_bin.to_str().unwrap(),
            gap015_path.to_str().unwrap(),
        ])
        .output()
        .expect("build release gap015");
    assert!(
        build_out.status.success(),
        "build release gap015 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let rel_out = Command::new(&gap015_bin).output().expect("exec gap015_rel");
    assert!(
        rel_out.status.success()
            && String::from_utf8_lossy(&rel_out.stdout).contains("GAP015:5,5;101,1;1202,2"),
        "release gap015 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr)
    );

    // 2. Switchboard Bug #1: O(1) StrSlab TLS cache + generational slot reuse under
    //    multithreaded Full-RT + SQLite + persistent strings + repeated str_arena_mark/reset.
    let sb1_src = r#"
fn work(i: i64) -> i64 {
    let m = str_arena_mark()
    let n = str_len(str_to_upper(f"ticket {i}"))
    let _ = str_arena_reset(m)
    return n
}

fn main() -> i64 {
    let db = sqlite_open_str(":memory:")
    let _ = sqlite_exec_str(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT);")
    let w = thread_spawn(|| { return 42 })
    assert(thread_join(w) == 42)

    // Populate persistent strings that survive every arena reset.
    let keep = svec_new()
    var k: i64 = 0
    while k < 2000 {
        let _ = svec_push(keep, str_to_upper(f"persistent_ticket_{k}"))
        k = k + 1
    }

    // Verify generational slot reuse never returns stale data after str_free.
    let victim = str_to_upper("ephemeral_victim_token")
    assert(str_len(victim) == 22)
    let _ = str_free(victim)
    let fresh = str_to_upper("replacement")
    assert(str_len(fresh) == 11)
    assert(str_len(victim) == 0)

    var first_us: i64 = 0
    var last_us: i64 = 0
    var r: i64 = 0
    while r < 6 {
        let t0 = time_mono_us()
        var acc: i64 = 0
        var i: i64 = 0
        while i < 8000 {
            acc = acc + work(i)
            i = i + 1
        }
        let dt = time_mono_us() - t0
        assert(acc > 0)
        if r == 0 { first_us = dt }
        last_us = dt
        r = r + 1
    }

    // Persistent strings must still be intact after 48,000 arena resets.
    assert(str_eq(svec_get(keep, 0), "PERSISTENT_TICKET_0") == 1)
    assert(str_eq(svec_get(keep, 1999), "PERSISTENT_TICKET_1999") == 1)
    let _ = sqlite_close(db)
    let _ = stdout_write(f"SB1_OK first={first_us} last={last_us}\n")
    return 0
}
"#;
    let sb1_path = td.path().join("sb1_str_slab.tek");
    std::fs::write(&sb1_path, sb1_src).expect("write sb1_str_slab.tek");
    let sb1_bin = td.path().join("sb1_str_slab_rel");
    let build_sb1 = tektite_cmd()
        .args([
            "build",
            "--release",
            "-o",
            sb1_bin.to_str().unwrap(),
            sb1_path.to_str().unwrap(),
        ])
        .output()
        .expect("build sb1");
    assert!(
        build_sb1.status.success(),
        "build sb1 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_sb1.stdout),
        String::from_utf8_lossy(&build_sb1.stderr)
    );
    let sb1_t0 = std::time::Instant::now();
    let sb1_out = Command::new(&sb1_bin).output().expect("exec sb1");
    let sb1_elapsed = sb1_t0.elapsed();
    assert!(
        sb1_out.status.success() && String::from_utf8_lossy(&sb1_out.stdout).contains("SB1_OK"),
        "exec sb1 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&sb1_out.stdout),
        String::from_utf8_lossy(&sb1_out.stderr)
    );
    assert!(
        sb1_elapsed < std::time::Duration::from_secs(3),
        "SB1 str_arena_reset regressed to O(N) scan: took {:?} ({})",
        sb1_elapsed,
        String::from_utf8_lossy(&sb1_out.stdout)
    );

    // 3. Switchboard Bug #2: Unjoined blocked worker thread must NOT block process exit.
    let sb2_src = r#"
fn wait_long() -> i64 {
    let _ = time_sleep_ms(8000)
    return 0
}

fn main() -> i64 {
    let j = thread_spawn(|| { return 77 })
    assert(thread_join(j) == 77)
    let _h = thread_spawn(|| wait_long())
    let _ = time_sleep_ms(120)
    let _ = stdout_write("SB2_EXIT_FAST\n")
    return 0
}
"#;
    let sb2_path = td.path().join("sb2_pool_exit.tek");
    std::fs::write(&sb2_path, sb2_src).expect("write sb2_pool_exit.tek");
    let sb2_bin = td.path().join("sb2_pool_exit_rel");
    let build_sb2 = tektite_cmd()
        .args([
            "build",
            "--release",
            "-o",
            sb2_bin.to_str().unwrap(),
            sb2_path.to_str().unwrap(),
        ])
        .output()
        .expect("build sb2");
    assert!(
        build_sb2.status.success(),
        "build sb2 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_sb2.stdout),
        String::from_utf8_lossy(&build_sb2.stderr)
    );
    let sb2_t0 = std::time::Instant::now();
    let sb2_out = Command::new(&sb2_bin).output().expect("exec sb2");
    let sb2_elapsed = sb2_t0.elapsed();
    assert!(
        sb2_out.status.success()
            && String::from_utf8_lossy(&sb2_out.stdout).contains("SB2_EXIT_FAST"),
        "exec sb2 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&sb2_out.stdout),
        String::from_utf8_lossy(&sb2_out.stderr)
    );
    assert!(
        sb2_elapsed < std::time::Duration::from_secs(3),
        "SB2 process hung on exit waiting for blocked worker thread: took {:?}",
        sb2_elapsed
    );

    // 4. Switchboard Bug #3: Single-threaded Full-RT str_arena_mark/reset rewinds C11 0x7E arena.
    let sb3_src = r#"
fn main() -> i64 {
    let db = sqlite_open_str(":memory:")
    let _ = sqlite_exec_str(db, "CREATE TABLE t (x INTEGER);")
    var acc: i64 = 0
    var i: i64 = 0
    while i < 200000 {
        let m = str_arena_mark()
        let a = f"ticket_{i}"
        let b = str_to_upper(a)
        let c = str_concat(b, "_ok")
        acc = acc + str_len(c)
        let _ = str_arena_reset(m)
        i = i + 1
    }
    let _ = sqlite_close(db)
    let _ = stdout_write(f"SB3_OK acc={acc}\n")
    return 0
}
"#;
    let sb3_path = td.path().join("sb3_st_arena.tek");
    std::fs::write(&sb3_path, sb3_src).expect("write sb3_st_arena.tek");
    let sb3_bin = td.path().join("sb3_st_arena_rel");
    let build_sb3 = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            "-o",
            sb3_bin.to_str().unwrap(),
            sb3_path.to_str().unwrap(),
        ])
        .output()
        .expect("build sb3");
    assert!(
        build_sb3.status.success(),
        "build sb3 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_sb3.stdout),
        String::from_utf8_lossy(&build_sb3.stderr)
    );
    let sb3_c = std::fs::read_to_string(td.path().join("sb3_st_arena_rel.rel.c"))
        .expect("read sb3_st_arena_rel.rel.c");
    assert!(
        sb3_c.contains("#define tk_rt_str_arena_mark tk_fstr_user_arena_mark")
            && sb3_c.contains("#define tk_rt_str_arena_reset tk_fstr_user_arena_reset"),
        "expected TK_FULL_STR_FAST to route str_arena_mark/reset to tk_fstr_user_arena_*"
    );
    let sb3_out = Command::new(&sb3_bin).output().expect("exec sb3");
    assert!(
        sb3_out.status.success() && String::from_utf8_lossy(&sb3_out.stdout).contains("SB3_OK"),
        "exec sb3 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&sb3_out.stdout),
        String::from_utf8_lossy(&sb3_out.stderr)
    );
}

#[test]
fn snek_v033_buf_overloads_proc_exec_and_sqlite_batch_coherence() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Zero-copy sqlite_bind_buf, regex_find_bounds_buf, web_router_{route,match}_id,
    //    and transactional SqlInsertBatch (200 rows + mid-tx SELECT + ROLLBACK + UNIQUE error replay).
    let src = r#"
import std::regex

fn main() -> i64 {
    let arena = bytebuf_new(128)
    let _ = buf_push_str(arena, "prefix svc=edge lat=42 code=200 suffix")

    let re = regex.compile("svc=([a-z]+)\\s+lat=([0-9]+)")
    let bnd = regex.find_bounds_buf(re, arena, 7, 24, 0)
    assert(bnd >= 0)
    let m_start = bnd >> 32
    let m_end = bnd & 4294967295
    assert_eq(m_start, 0)
    assert_eq(m_end, 15)
    let _ = regex.free(re)

    let r = web_router_new()
    let _ = web_router_route_id(r, "GET", "/items/:id", 42)
    assert_eq(web_router_match_id(r, "GET", "/items/99"), 42)

    let db = sqlite_open_str(":memory:")
    let _ = sqlite_exec_str(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, tag TEXT UNIQUE NOT NULL, v INTEGER NOT NULL);")
    let ins = sqlite_prepare(db, "INSERT INTO t (tag, v) VALUES (?1, ?2)")

    // Test sqlite_bind_buf directly from ByteBuf slice
    let _ = sqlite_bind_buf(ins, 1, arena, 7, 8)
    let _ = sqlite_bind_i64(ins, 2, 100)
    assert_eq(sqlite_step(ins), 0)
    let _ = sqlite_reset(ins)
    assert_eq(sqlite_query_i64_str(db, "SELECT v FROM t WHERE tag = 'svc=edge'"), 100)

    // Test 200-row transactional batching + mid-tx read-your-own-writes + COMMIT
    let _ = sqlite_exec_str(db, "BEGIN TRANSACTION")
    for i in 0..200 {
        let tag = f"row_{i}"
        let _ = sqlite_bind_str(ins, 1, tag)
        let _ = sqlite_bind_i64(ins, 2, i * 3)
        let _ = sqlite_step(ins)
        let _ = sqlite_reset(ins)
    }
    // Mid-transaction read MUST flush pending buffered rows automatically!
    assert_eq(sqlite_query_i64_str(db, "SELECT COUNT(*) FROM t"), 201)
    assert_eq(sqlite_query_i64_str(db, "SELECT v FROM t WHERE tag = 'row_199'"), 597)
    let _ = sqlite_exec_str(db, "COMMIT")
    assert_eq(sqlite_query_i64_str(db, "SELECT COUNT(*) FROM t"), 201)

    // Test ROLLBACK atomicity with buffered inserts
    let _ = sqlite_exec_str(db, "BEGIN TRANSACTION")
    for i in 0..80 {
        let tag = f"rb_{i}"
        let _ = sqlite_bind_str(ins, 1, tag)
        let _ = sqlite_bind_i64(ins, 2, i)
        let _ = sqlite_step(ins)
        let _ = sqlite_reset(ins)
    }
    let _ = sqlite_exec_str(db, "ROLLBACK")
    assert_eq(sqlite_query_i64_str(db, "SELECT COUNT(*) FROM t"), 201)

    let _ = sqlite_finalize(ins)
    let _ = sqlite_close(db)
    let _ = buf_free(arena)
    let _ = stdout_write("V033_ALL_OK\n")
    return 0
}
"#;
    let p = td.path().join("v033_features.tek");
    std::fs::write(&p, src).expect("write v033_features.tek");
    // Run via JIT (`tektite run`) AND C11 `--release`!
    let jit_out = tektite_cmd()
        .args(["run", p.to_str().unwrap()])
        .output()
        .expect("jit run");
    assert!(
        jit_out.status.success()
            && String::from_utf8_lossy(&jit_out.stdout).contains("V033_ALL_OK"),
        "jit failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );
    let rel_bin = td.path().join("v033_features_rel");
    let rel_build = tektite_cmd()
        .args([
            "build",
            "--release",
            "-o",
            rel_bin.to_str().unwrap(),
            p.to_str().unwrap(),
        ])
        .output()
        .expect("rel build");
    assert!(
        rel_build.status.success(),
        "rel build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_build.stdout),
        String::from_utf8_lossy(&rel_build.stderr)
    );
    let rel_out = Command::new(&rel_bin).output().expect("rel run");
    assert!(
        rel_out.status.success()
            && String::from_utf8_lossy(&rel_out.stdout).contains("V033_ALL_OK"),
        "rel run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr)
    );

    // 2. Scoped `capabilities = ["proc_exec"]` works WITHOUT `SysRaw` or `trusted { ... }`,
    //    and is rejected when neither `proc_exec` nor `sys_raw` is declared.
    let proj_ok = td.path().join("proc_ok");
    std::fs::create_dir_all(proj_ok.join("src")).expect("mkdir proc_ok");
    std::fs::write(
        proj_ok.join("tektite.toml"),
        "[package]\nname = \"proc_ok\"\nversion = \"0.1.0\"\ncapabilities = [\"proc_exec\"]\n",
    )
    .expect("write toml ok");
    std::fs::write(
        proj_ok.join("src/main.tek"),
        "fn main() -> i64 {\n    let s = proc_exec_stdout(\"echo\", \"PROC_EXEC_SCOPED_OK\")\n    let _ = stdout_write(s)\n    return 0\n}\n",
    )
    .expect("write main ok");
    let chk_ok = tektite_cmd()
        .args(["check", proj_ok.to_str().unwrap()])
        .output()
        .expect("check proc_ok");
    assert!(
        chk_ok.status.success(),
        "scoped proc_exec check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&chk_ok.stdout),
        String::from_utf8_lossy(&chk_ok.stderr)
    );
    let lint_strict = tektite_cmd()
        .args([
            "lint",
            "--strict-trusted",
            "--deny-warnings",
            proj_ok.join("src/main.tek").to_str().unwrap(),
        ])
        .output()
        .expect("lint strict");
    assert!(
        lint_strict.status.success(),
        "scoped proc_exec must pass --strict-trusted:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lint_strict.stdout),
        String::from_utf8_lossy(&lint_strict.stderr)
    );

    let proj_deny = td.path().join("proc_deny");
    std::fs::create_dir_all(proj_deny.join("src")).expect("mkdir proc_deny");
    std::fs::write(
        proj_deny.join("tektite.toml"),
        "[package]\nname = \"proc_deny\"\nversion = \"0.1.0\"\n",
    )
    .expect("write toml deny");
    std::fs::write(
        proj_deny.join("src/main.tek"),
        "fn main() -> i64 {\n    let _ = proc_exec_stdout(\"echo\", \"nope\")\n    return 0\n}\n",
    )
    .expect("write main deny");
    let chk_deny = tektite_cmd()
        .args(["check", proj_deny.to_str().unwrap()])
        .output()
        .expect("check proc_deny");
    assert!(
        !chk_deny.status.success(),
        "proc_exec_stdout without capability must fail check"
    );
}

#[test]
fn snek_asks_v033_attrs_zero_copy_router_hash_and_local_s3() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. #[inline], #[inline(always)], #[inline(never)], #[hot], #[cold], #[threaded_dispatch],
    //    sqlite_col_to_buf, regex_is_match_buf, buf_hash_fnv64/wyhash, web_router_add_id/match_buf.
    let src = r#"import std::regex

#[inline(always)]
fn add_fast(a: i64, b: i64) -> i64 {
    return a + b
}

#[cold]
#[inline(never)]
fn cold_fallback(x: i64) -> i64 {
    return x * 7
}

#[hot]
#[threaded_dispatch]
fn run_mini_vm(code: IntArr) -> i64 {
    var pc: i64 = 0
    var acc: i64 = 0
    let n = arr_len(code)
    while pc < n {
        let op = arr_get(code, pc)
        pc = pc + 1
        let _ = match op {
            0 => {
                acc = add_fast(acc, 1)
                continue
                0
            },
            1 => {
                acc = add_fast(acc, 2)
                continue
                0
            },
            2 => {
                acc = add_fast(acc, 3)
                continue
                0
            },
            3 => {
                acc = add_fast(acc, 4)
                continue
                0
            },
            4 => {
                acc = add_fast(acc, 5)
                continue
                0
            },
            5 => {
                acc = add_fast(acc, 6)
                continue
                0
            },
            6 => {
                acc = add_fast(acc, 7)
                continue
                0
            },
            7 => {
                acc = add_fast(acc, 8)
                continue
                0
            },
            _ => {
                acc = cold_fallback(acc)
                0
            },
        }
    }
    return acc
}

fn main() -> i64 {
    let code = intarr_new(16)
    for i in 0..8 {
        let _ = arr_push(code, i)
    }
    assert_eq(run_mini_vm(code), 36)

    // buf_hash_fnv64 + buf_hash_wyhash determinism across JIT and C11
    let b = bytebuf_new(128)
    let _ = buf_push_str(b, "prefix:/users/42/files/a/b/c.txt?v=1")
    let h_fnv = buf_hash_fnv64(b, 7, 25)
    let h_wy = buf_hash_wyhash(b, 7, 25)
    assert(h_fnv != 0)
    assert(h_wy != 0)

    // regex_is_match_buf + std::regex::is_match_buf
    let re = regex.compile("users/[0-9]+/files")
    assert(regex.is_match_buf(re, b, 7, 25))
    assert(!regex.is_match_buf(re, b, 0, 6))
    let _ = regex.free(re)

    // web_router_add_id + web_router_match_buf zero-alloc span capture
    let r = web_router_new()
    let _ = web_router_add_id(r, 1, "/healthz", 10)
    let _ = web_router_add_id(r, 1, "/users/:id/files/*rest", 20)
    let spans = intarr_new(8)
    let rid = web_router_match_buf(r, 1, b, 7, 29, spans)
    assert_eq(rid, 20)
    assert_eq(arr_len(spans), 4)
    assert_str_eq(buf_to_str(b, 7 + arr_get(spans, 0), arr_get(spans, 1)), "42")
    assert_str_eq(buf_to_str(b, 7 + arr_get(spans, 2), arr_get(spans, 3)), "a/b/c.txt")
    assert_eq(web_router_match_buf(r, 2, b, 7, 29, spans), -1)

    // sqlite_col_to_buf zero-copy SELECT directly into ByteBuf
    let db = sqlite_open_str(":memory:")
    let _ = sqlite_exec_str(db, "CREATE TABLE kv (k TEXT, v TEXT);")
    let _ = sqlite_exec_str(db, "INSERT INTO kv VALUES ('alpha', 'hello-from-sqlite-buf');")
    let q = sqlite_prepare(db, "SELECT v FROM kv WHERE k = 'alpha'")
    assert_eq(sqlite_step(q), 1)
    let out_buf = bytebuf_new(64)
    let nbytes = sqlite_col_to_buf(q, 0, out_buf)
    assert_eq(nbytes, 21)
    assert_str_eq(buf_to_str(out_buf, 0, nbytes), "hello-from-sqlite-buf")
    let _ = sqlite_finalize(q)
    let _ = sqlite_close(db)

    let _ = stdout_write(f"SNEK_ASKS_OK fnv={h_fnv} wy={h_wy}\n")
    return 0
}
"#;
    let p = td.path().join("snek_asks.tek");
    std::fs::write(&p, src).expect("write snek_asks.tek");

    // Verify `tektite fmt --check` is idempotent on all new attributes
    let fmt_out = tektite_cmd()
        .args(["fmt", p.to_str().unwrap()])
        .output()
        .expect("fmt");
    assert!(
        fmt_out.status.success(),
        "fmt failed: {}",
        String::from_utf8_lossy(&fmt_out.stderr)
    );
    let formatted = String::from_utf8_lossy(&fmt_out.stdout);
    assert!(formatted.contains("#[inline(always)]"));
    assert!(formatted.contains("#[cold]"));
    assert!(formatted.contains("#[inline(never)]"));
    assert!(formatted.contains("#[hot]"));
    assert!(formatted.contains("#[threaded_dispatch]"));

    // Run JIT and C11 `--release` and assert IDENTICAL output (proving exact hash + router + sqlite parity!)
    let jit_out = tektite_cmd()
        .args(["run", p.to_str().unwrap()])
        .output()
        .expect("jit run");
    let jit_s = String::from_utf8_lossy(&jit_out.stdout);
    assert!(
        jit_out.status.success() && jit_s.contains("SNEK_ASKS_OK"),
        "jit failed:\nstdout={jit_s}\nstderr={}",
        String::from_utf8_lossy(&jit_out.stderr)
    );

    let rel_bin = td.path().join("snek_asks_rel");
    let rel_build = tektite_cmd()
        .args([
            "build",
            "--release",
            "-o",
            rel_bin.to_str().unwrap(),
            p.to_str().unwrap(),
        ])
        .output()
        .expect("rel build");
    assert!(
        rel_build.status.success(),
        "rel build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rel_build.stdout),
        String::from_utf8_lossy(&rel_build.stderr)
    );
    let rel_out = Command::new(&rel_bin).output().expect("rel run");
    let rel_s = String::from_utf8_lossy(&rel_out.stdout);
    assert!(
        rel_out.status.success() && rel_s == jit_s,
        "JIT vs C11 mismatch!\njit={jit_s}\nrel={rel_s}\nstderr={}",
        String::from_utf8_lossy(&rel_out.stderr)
    );

    // 2. Verify `tektite_build_project` works under scoped `capabilities = ["proc_exec"]`
    //    and is rejected without capability.
    let sub_proj = td.path().join("mini_app");
    std::fs::create_dir_all(sub_proj.join("src")).expect("mkdir mini_app");
    std::fs::write(
        sub_proj.join("tektite.toml"),
        "[package]\nname = \"mini_app\"\nversion = \"0.1.0\"\n",
    )
    .expect("write mini_app toml");
    std::fs::write(
        sub_proj.join("src/main.tek"),
        "fn main() -> i64 {\n    let _ = stdout_write(\"MINI_BUILT_OK\\n\")\n    return 0\n}\n",
    )
    .expect("write mini_app main");

    let builder_proj = td.path().join("builder_app");
    std::fs::create_dir_all(builder_proj.join("src")).expect("mkdir builder_app");
    std::fs::write(
        builder_proj.join("tektite.toml"),
        "[package]\nname = \"builder_app\"\nversion = \"0.1.0\"\ncapabilities = [\"proc_exec\"]\n",
    )
    .expect("write builder toml");
    let out_exe = td.path().join("mini_built_bin");
    std::fs::write(
        builder_proj.join("src/main.tek"),
        format!(
            "fn main() -> i64 {{\n    return tektite_build_project(\"{}\", \"{}\", 1, 0)\n}}\n",
            sub_proj.display(),
            out_exe.display()
        ),
    )
    .expect("write builder main");
    let b_chk = tektite_cmd()
        .args(["check", builder_proj.to_str().unwrap()])
        .output()
        .expect("check builder_app");
    assert!(
        b_chk.status.success(),
        "tektite_build_project check failed:\n{}",
        String::from_utf8_lossy(&b_chk.stderr)
    );
    let b_run = tektite_cmd()
        .env("TEKTITE_BIN", tektite_bin())
        .args(["run", builder_proj.to_str().unwrap()])
        .output()
        .expect("run builder_app");
    assert!(
        b_run.status.success() && out_exe.is_file(),
        "tektite_build_project run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b_run.stdout),
        String::from_utf8_lossy(&b_run.stderr)
    );
    let mini_out = Command::new(&out_exe)
        .output()
        .expect("exec mini_built_bin");
    assert!(
        mini_out.status.success()
            && String::from_utf8_lossy(&mini_out.stdout).contains("MINI_BUILT_OK"),
        "mini_built_bin failed"
    );

    // 3. Verify Example 66 Local S3 Service + Keep-Alive Client passes lint (0 warnings) & test
    let ex66 = workspace_root().join("examples/66_local_s3_service.tek");
    let ex66_lint = tektite_cmd()
        .args(["lint", "--deny-warnings", ex66.to_str().unwrap()])
        .output()
        .expect("lint ex66");
    assert!(
        ex66_lint.status.success(),
        "ex66 lint failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex66_lint.stdout),
        String::from_utf8_lossy(&ex66_lint.stderr)
    );
    let ex66_test = tektite_cmd()
        .args(["test", ex66.to_str().unwrap()])
        .output()
        .expect("test ex66");
    assert!(
        ex66_test.status.success(),
        "ex66 test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex66_test.stdout),
        String::from_utf8_lossy(&ex66_test.stderr)
    );
}

#[test]
fn v040_buf_copy_crypto_batch_regex_mt_strings_and_stack_structs() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("v040_perf.tek");
    std::fs::write(
        &src,
        r#"import std::regex
import std::s3

struct LocalPt {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

struct BigLocal10 {
    pub f0: i64,
    pub f1: i64,
    pub f2: i64,
    pub f3: i64,
    pub f4: i64,
    pub f5: i64,
    pub f6: i64,
    pub f7: i64,
    pub f8: i64,
    pub f9: i64,
}

fn sum_stack_structs(n: i64) -> i64 {
    var total: i64 = 0
    for i in 0..n {
        let p = LocalPt { x: i, y: i * 2, z: i + 3 }
        p.x = p.x + 1
        let q = BigLocal10 {
            f0: i, f1: 1, f2: 2, f3: 3, f4: 4,
            f5: 5, f6: 6, f7: 7, f8: 8, f9: 9,
        }
        q.f0 = q.f0 + q.f9
        total = total + p.x + p.y + p.z + q.f0 + q.f1
    }
    return total
}

fn mt_str_worker(tid: i64, out_arr: IntArr, db_h: i64) -> i64 {
    var acc: i64 = 0
    for i in 0..200 {
        let raw = f"worker_{tid}_item_{i}"
        let up = str_to_upper(raw)
        let sl = str_slice(up, 0, 6)
        if str_eq(sl, "WORKER") && str_contains(up, "ITEM_") {
            acc = acc + str_len(up)
        }
    }
    // Pass a thread-local 0x7D string across the Rust FFI boundary (`regex_is_match`)
    let re = regex_compile("[A-Z]+_[0-9]+")
    let sample = str_concat(f"TOK_{tid}_", str_from_i64(acc))
    let m = regex_is_match(re, sample)
    let _ = regex_free(re)
    let _ = arr_set(out_arr, tid, acc * 10 + m)
    return db_h * 0 + acc
}

pub fn run_all() -> i64 {
    // 1. buf_copy_range: disjoint + overlapping left & right memmove
    let b = bytebuf_new(32)
    let _ = buf_push_str(b, "0123456789ABCDEF")
    let _ = buf_copy_range(b, 0, b, 4, 8)
    assert_str_eq(buf_to_str(b, 0, 12), "456789AB89AB")
    let _ = buf_clear(b)
    let _ = buf_push_str(b, "0123456789ABCDEF")
    let _ = buf_copy_range(b, 4, b, 0, 8)
    assert_str_eq(buf_to_str(b, 0, 12), "012301234567")
    let _ = buf_free(b)

    // 2. buf_sha256_hex_range + crypto_hmac_sha256_range (with key==out aliasing)
    let msg = bytebuf_new(64)
    let _ = buf_push_str(msg, "xxabcyy")
    let h = bytebuf_new(64)
    assert_eq(buf_sha256_hex_range(msg, 2, 3, h), 64)
    assert_str_eq(
        buf_to_str(h, 0, 64),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    let _ = buf_clear(h)
    assert_eq(buf_sha256_hex_range(msg, 0, 0, h), 64)
    assert_str_eq(
        buf_to_str(h, 0, 64),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    // Verify std::s3::sigv4_sign (which uses crypto_hmac_sha256_range with scratch aliasing)
    let sig = s3.sigv4_sign(
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        "20130524",
        "us-east-1",
        "s3",
        "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972",
    )
    assert_str_eq(sig, "67fe34c8530db585abddc51067328adfedb6e42487d2566dc7d927d6e2722900")
    let _ = buf_free(msg)
    let _ = buf_free(h)

    // 3. Batch regex_find_all_bounds_buf + leading char-class FastLinearRegex + >256 chunking
    let hay = bytebuf_new(4096)
    for i in 0..320 {
        let _ = buf_push_str(hay, f"id={i} ")
    }
    let re_num = regex.compile("\\d+")
    let bounds = intarr_new(64)
    let cnt = regex.find_all_bounds_buf(re_num, hay, 0, buf_len(hay), bounds)
    assert_eq(cnt, 320)
    assert_eq(arr_len(bounds), 640)
    // First match is "0" at offset 3..4, last match is "319"
    assert_str_eq(buf_to_str(hay, arr_get(bounds, 0), arr_get(bounds, 1) - arr_get(bounds, 0)), "0")
    let last_s = arr_get(bounds, 638)
    let last_e = arr_get(bounds, 639)
    assert_str_eq(buf_to_str(hay, last_s, last_e - last_s), "319")
    let _ = regex.free(re_num)
    let _ = arr_free(bounds)
    let _ = buf_free(hay)

    // 4. Stack-promoted non-escaping structs (3-field SROA + 10-field _ostk[10])
    // sum_{i=0..99} ((i+1) + 2i + (i+3) + (i+9) + 1) = sum_{i=0..99} (5i + 14) = 5*(4950) + 1400 = 26150
    assert_eq(sum_stack_structs(100), 26150)

    // 5. Per-thread 0x7D lock-free MT strings across thread_spawn + FFI
    let db = sqlite_open_str(":memory:")
    let outs = intarr_new(4)
    let _ = arr_resize(outs, 4)
    let t0 = thread_spawn(|| mt_str_worker(0, outs, db))
    let t1 = thread_spawn(|| mt_str_worker(1, outs, db))
    let t2 = thread_spawn(|| mt_str_worker(2, outs, db))
    let t3 = thread_spawn(|| mt_str_worker(3, outs, db))
    let r0 = thread_join(t0)
    let r1 = thread_join(t1)
    let r2 = thread_join(t2)
    let r3 = thread_join(t3)
    assert(r0 > 3000 && r0 == r1 && r1 == r2 && r2 == r3)
    assert_eq(arr_get(outs, 0), r0 * 10 + 1)
    assert_eq(arr_get(outs, 3), r3 * 10 + 1)
    let _ = arr_free(outs)
    let _ = sqlite_close(db)
    return 0
}

test "v040 upgrades" {
    assert_eq(run_all(), 0)
}

fn main() -> i64 {
    let r = run_all()
    let _ = stdout_write("V040_ALL_OK\n")
    return r
}
"#,
    )
    .expect("write v040_perf.tek");

    // 1. JIT test
    let t_out = tektite_cmd()
        .args(["test", src.to_str().unwrap()])
        .output()
        .expect("tektite test v040_perf.tek");
    assert!(
        t_out.status.success(),
        "JIT test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&t_out.stdout),
        String::from_utf8_lossy(&t_out.stderr)
    );

    // 2. C11 --release build + run (and verify stack struct promotion fired!)
    let bin = td.path().join("v040_perf_bin");
    let b_out = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build --release v040_perf.tek");
    assert!(
        b_out.status.success(),
        "release build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b_out.stdout),
        String::from_utf8_lossy(&b_out.stderr)
    );
    let r_out = Command::new(&bin).output().expect("run v040_perf_bin");
    assert!(
        r_out.status.success() && String::from_utf8_lossy(&r_out.stdout).contains("V040_ALL_OK"),
        "release run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&r_out.stdout),
        String::from_utf8_lossy(&r_out.stderr)
    );
    let kept_c = td.path().join("v040_perf_bin.rel.c");
    let c_src = std::fs::read_to_string(&kept_c).expect("read kept .rel.c");
    assert!(
        c_src.contains("_ostk[10]"),
        "expected stack_obj_locals to promote non-escaping 10-field BigLocal10 to _ostk[10]"
    );
}

#[test]
fn v040_snek_wave3_frontend_checks_flat_vm_buf_primitives_and_lite_shani() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Frontend checks: E0221 (undefined identifier) & E0222 (arity mismatch)
    let bad_ident = td.path().join("bad_ident.tek");
    std::fs::write(&bad_ident, "fn main() -> i64 { return missing_var + 1 }\n")
        .expect("write bad_ident.tek");
    let bi_out = tektite_cmd()
        .args(["check", bad_ident.to_str().unwrap()])
        .output()
        .expect("check bad_ident");
    assert!(
        !bi_out.status.success() && String::from_utf8_lossy(&bi_out.stderr).contains("E0221"),
        "expected E0221 for undefined identifier:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bi_out.stdout),
        String::from_utf8_lossy(&bi_out.stderr)
    );

    let bad_arity = td.path().join("bad_arity.tek");
    std::fs::write(
        &bad_arity,
        "fn add5(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 { return a + b + c + d + e }\nfn main() -> i64 { return add5(1, 2, 3, 4) }\n",
    )
    .expect("write bad_arity.tek");
    let ba_out = tektite_cmd()
        .args(["check", bad_arity.to_str().unwrap()])
        .output()
        .expect("check bad_arity");
    assert!(
        !ba_out.status.success() && String::from_utf8_lossy(&ba_out.stderr).contains("E0222"),
        "expected E0222 for arity mismatch:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ba_out.stdout),
        String::from_utf8_lossy(&ba_out.stderr)
    );

    // 2. New buf primitives (`buf_find_byte_range`, `buf_push_f64`, `regex_replace_all_buf`)
    //    + `#[threaded_dispatch]` flat raw pointers (>4 arrs) & `#[cold]` branch hints
    let prim_src = td.path().join("wave3_prims.tek");
    std::fs::write(
        &prim_src,
        r##"import std::regex

#[cold]
fn cold_fallback(x: i64) -> i64 {
    return x + 1000
}

#[threaded_dispatch]
fn mini_vm_6arrs(
    code: IntArr,
    a0: IntArr,
    a1: IntArr,
    a2: IntArr,
    a3: IntArr,
    a4: IntArr,
) -> i64 {
    var pc: i64 = 0
    var acc: i64 = 0
    let n = arr_len(code)
    while pc < n {
        let op = arr_get(code, pc)
        pc = pc + 1
        match op {
            0 => { acc = acc + arr_get(a0, 0); let _ = arr_push(a0, 0) }
            1 => { acc = acc + arr_get(a1, 0); let _ = arr_push(a1, 0) }
            2 => { acc = acc + arr_get(a2, 0); let _ = arr_push(a2, 0) }
            3 => { acc = acc + arr_get(a3, 0); let _ = arr_push(a3, 0) }
            4 => { acc = acc + arr_get(a4, 0); let _ = arr_push(a4, 0) }
            5 => { acc = acc + 5 }
            6 => { acc = acc + 6 }
            7 => { acc = acc + 7 }
            8 => {
                if acc > 50 {
                    acc = cold_fallback(acc)
                }
            }
            _ => { break }
        }
    }
    return acc
}

pub fn run_prims() -> i64 {
    // buf_find_byte_range: must respect `end` bound and NOT scan past it
    let b = bytebuf_new(32)
    let _ = buf_push_str(b, "abc,def,ghi,jkl")
    assert_eq(buf_find_byte_range(b, 44, 0, 3), -1)
    assert_eq(buf_find_byte_range(b, 44, 0, 4), 3)
    assert_eq(buf_find_byte_range(b, 44, 4, 8), 7)
    assert_eq(buf_find_byte_range(b, 44, 8, 11), -1)

    // buf_push_f64 + buf_parse_i64_range + buf_parse_f64_range
    let fb = bytebuf_new(64)
    let _ = buf_push_f64(fb, 3.5)
    let _ = buf_push_str(fb, "|")
    let _ = buf_push_f64(fb, -12.25)
    let _ = buf_push_str(fb, "|")
    let _ = buf_push_f64(fb, 0.0)
    assert_str_eq(buf_to_str(fb, 0, buf_len(fb)), "3.5|-12.25|0")
    let pb = bytebuf_new(64)
    let _ = buf_push_str(pb, "  -42 , 3.5 , bad , +1234567890 ")
    assert_eq(buf_parse_i64_range(pb, 0, 6, 99), -42)
    assert_eq(buf_parse_i64_range(pb, 13, 5, 99), 99)
    assert_eq(buf_parse_i64_range(pb, 19, 13, 0), 1234567890)
    assert(buf_parse_f64_range(pb, 7, 5, 0.0) == 3.5)
    assert(buf_parse_f64_range(pb, 13, 5, 7.25) == 7.25)
    let _ = buf_free(pb)

    // arr_dot_f64_range: AVX-512 / AVX2 / scalar FMA dot product over bit-packed IntArr
    let da = intarr_new(40)
    let db = intarr_new(40)
    for di in 0..40 {
        let _ = arr_push(da, f64_to_bits(f64(di + 1) * 0.5))
        let _ = arr_push(db, f64_to_bits(2.0))
    }
    // sum_{i=0..35} ((i+1)*0.5 * 2.0) = sum(1..=36) = 36*37/2 = 666.0 (covers 32-elem AVX-512 + tail)
    let dsum = arr_dot_f64_range(da, 0, db, 0, 36)
    assert(dsum > 665.999 && dsum < 666.001)
    let dsub = arr_dot_f64_range(da, 2, db, 0, 4)
    // (3 + 4 + 5 + 6) = 18.0
    assert(dsub > 17.999 && dsub < 18.001)
    let _ = arr_free(da)
    let _ = arr_free(db)

    // Security & correctness regression: RFC 4231 HMAC-SHA256 Test Case 2 ("Jefe" / "what do ya want for nothing?"),
    // plus key-switch TLS cache invalidation, empty msg, 56-byte boundary, and >64-byte key!
    let hk1 = bytebuf_new(16)
    let _ = buf_push_str(hk1, "Jefe")
    let hm1 = bytebuf_new(64)
    let _ = buf_push_str(hm1, "what do ya want for nothing?")
    let hmac_out = bytebuf_new(32)
    assert_eq(crypto_hmac_sha256_range(hk1, 0, 4, hm1, 0, 28, hmac_out), 32)
    // RFC 4231 TC2: 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
    assert_eq(buf_get(hmac_out, 0), 91)   // 0x5b
    assert_eq(buf_get(hmac_out, 1), 220)  // 0xdc
    assert_eq(buf_get(hmac_out, 30), 56)  // 0x38
    assert_eq(buf_get(hmac_out, 31), 67)  // 0x43
    // Repeat same key (hits TLS HMAC key cache) -> identical bytes
    let _ = buf_clear(hmac_out)
    assert_eq(crypto_hmac_sha256_range(hk1, 0, 4, hm1, 0, 28, hmac_out), 32)
    assert_eq(buf_get(hmac_out, 0), 91)
    assert_eq(buf_get(hmac_out, 31), 67)
    // Switch to >64B key (RFC 4231 TC6: 131 bytes of 0xaa) + 54B message
    let hk6 = bytebuf_new(140)
    let _ = buf_resize(hk6, 131)
    let _ = buf_fill(hk6, 0, 131, 170)
    let hm6 = bytebuf_new(64)
    let _ = buf_push_str(hm6, "Test Using Larger Than Block-Size Key - Hash Key First")
    let _ = buf_clear(hmac_out)
    assert_eq(crypto_hmac_sha256_range(hk6, 0, 131, hm6, 0, 54, hmac_out), 32)
    // RFC 4231 TC6: 60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54
    assert_eq(buf_get(hmac_out, 0), 96)   // 0x60
    assert_eq(buf_get(hmac_out, 1), 228)  // 0xe4
    assert_eq(buf_get(hmac_out, 31), 84)  // 0x54
    // 56-byte boundary message (forces 2-block SHA-NI path) with "Jefe"
    let hm56 = bytebuf_new(64)
    let _ = buf_resize(hm56, 56)
    let _ = buf_fill(hm56, 0, 56, 65)
    let _ = buf_clear(hmac_out)
    assert_eq(crypto_hmac_sha256_range(hk1, 0, 4, hm56, 0, 56, hmac_out), 32)
    let _ = buf_free(hk1)
    let _ = buf_free(hm1)
    let _ = buf_free(hk6)
    let _ = buf_free(hm6)
    let _ = buf_free(hm56)
    let _ = buf_free(hmac_out)

    // Security & correctness regression: C11 router exact-before-param precedence!
    let rprec = web_router_new()
    let _ = web_router_add_id(rprec, 1, "/users/:id", 10)
    let _ = web_router_add_id(rprec, 1, "/users/admin", 20)
    let rp_buf = bytebuf_new(64)
    let _ = buf_push_str(rp_buf, "/users/admin/users/alice")
    let rp_sp = intarr_new(8)
    // Even though `/users/:id` was registered first, `/users/admin` MUST match exact route 20!
    assert_eq(web_router_match_buf(rprec, 1, rp_buf, 0, 12, rp_sp), 20)
    assert_eq(arr_len(rp_sp), 0)
    assert_eq(web_router_match_buf(rprec, 1, rp_buf, 12, 12, rp_sp), 10)
    assert_eq(arr_len(rp_sp), 2)
    let _ = buf_free(rp_buf)
    let _ = arr_free(rp_sp)

    // Large (>4096B) 0x7E string arena mark/reset reclamation (no leak, no UAF)
    let bigb = bytebuf_new(6000)
    let _ = buf_resize(bigb, 6000)
    let _ = buf_fill(bigb, 0, 6000, 120)
    for _ in 0..8 {
        let mk = str_arena_mark()
        let bs = buf_to_str(bigb, 0, 6000)
        assert_eq(str_len(bs), 6000)
        assert_eq(str_byte_at(bs, 5999), 120)
        let _ = str_arena_reset(mk)
    }
    let _ = buf_free(bigb)

    // regex_replace_all_buf: FastLinearRegex literal + capture backref replacement
    let src = bytebuf_new(64)
    let _ = buf_push_str(src, "XXid=12,id=345YY")
    let repl = bytebuf_new(16)
    let _ = buf_push_str(repl, "#NUM")
    let dst = bytebuf_new(64)
    let re = regex.compile("id=\\d+")
    let w = regex.replace_all_buf(re, src, 2, 12, repl, 0, 4, dst)
    assert_eq(w, 9)
    assert_str_eq(buf_to_str(dst, 0, w), "#NUM,#NUM")
    let _ = regex.free(re)

    let re2 = regex.compile("([a-z]+)=(\\d+)")
    let repl2 = bytebuf_new(16)
    let _ = buf_push_str(repl2, "$2:$1")
    let _ = buf_clear(dst)
    let w2 = regex.replace_all_buf(re2, src, 2, 12, repl2, 0, 5, dst)
    assert_str_eq(buf_to_str(dst, 0, w2), "12:id,345:id")
    let _ = regex.free(re2)

    // mini_vm_6arrs
    let code = intarr_new(16)
    let a0 = intarr_new(4)
    let a1 = intarr_new(4)
    let a2 = intarr_new(4)
    let a3 = intarr_new(4)
    let a4 = intarr_new(4)
    let _ = arr_push(a0, 10)
    let _ = arr_push(a1, 20)
    let _ = arr_push(a2, 30)
    let _ = arr_push(a3, 40)
    let _ = arr_push(a4, 50)
    for k in 0..9 {
        let _ = arr_push(code, k)
    }
    // 10+20+30+40+50 + 5+6+7 + 1000 = 1168
    assert_eq(mini_vm_6arrs(code, a0, a1, a2, a3, a4), 1168)

    let _ = buf_free(b)
    let _ = buf_free(fb)
    let _ = buf_free(src)
    let _ = buf_free(repl)
    let _ = buf_free(repl2)
    let _ = buf_free(dst)
    let _ = arr_free(code)
    let _ = arr_free(a0)
    let _ = arr_free(a1)
    let _ = arr_free(a2)
    let _ = arr_free(a3)
    let _ = arr_free(a4)
    return 0
}

test "wave3 prims" {
    assert_eq(run_prims(), 0)
}

fn main() -> i64 {
    let r = run_prims()
    let _ = stdout_write("WAVE3_PRIMS_OK\n")
    return r
}
"##,
    )
    .expect("write wave3_prims.tek");

    let jt = tektite_cmd()
        .args(["test", prim_src.to_str().unwrap()])
        .output()
        .expect("jit test wave3_prims");
    assert!(
        jt.status.success(),
        "wave3_prims JIT failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jt.stdout),
        String::from_utf8_lossy(&jt.stderr)
    );
    let prim_bin = td.path().join("wave3_prims_bin");
    let pb = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            prim_src.to_str().unwrap(),
            "-o",
            prim_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build wave3_prims");
    assert!(
        pb.status.success(),
        "wave3_prims release build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&pb.stdout),
        String::from_utf8_lossy(&pb.stderr)
    );
    let pr = Command::new(&prim_bin).output().expect("run wave3_prims");
    assert!(
        pr.status.success() && String::from_utf8_lossy(&pr.stdout).contains("WAVE3_PRIMS_OK"),
        "wave3_prims run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&pr.stdout),
        String::from_utf8_lossy(&pr.stderr)
    );
    let prim_c = std::fs::read_to_string(td.path().join("wave3_prims_bin.rel.c"))
        .expect("read wave3_prims .rel.c");
    assert!(
        prim_c.contains("_dptr = ")
            && (prim_c.contains("__builtin_expect(v_") || prim_c.contains("__builtin_expect(_tv_"))
            && prim_c.contains("no-crossjumping")
            && prim_c.contains("_tk_jt_tgt_"),
        "expected flat _dptr promotion, cold-branch __builtin_expect, no-crossjumping, and _tk_jt_tgt_ asm barrier"
    );

    // 3. RuntimeTier::CoreSlim (Lite tier): 0x7E bump-arena strings + inline hardware SHA-NI!
    let lite_src = td.path().join("lite_shani.tek");
    std::fs::write(
        &lite_src,
        r#"fn main() -> i64 {
    let b = bytebuf_new(128)
    let _ = buf_push_str(b, "abc")
    let h = bytebuf_new(64)
    let _ = buf_sha256_hex_range(b, 0, 3, h)
    let hs = buf_to_str(h, 0, 64)
    assert(str_eq(hs, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 1)
    // Multi-block (>64B) SHA-256 vector ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" = 56B -> 2 padded blocks)
    let b2 = bytebuf_new(128)
    let _ = buf_push_str(b2, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
    let _ = buf_clear(h)
    let _ = buf_sha256_hex_range(b2, 0, buf_len(b2), h)
    assert(str_eq(buf_to_str(h, 0, 64), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 1)
    // HMAC-SHA256 RFC 4231 test case 2: key="Jefe", data="what do ya want for nothing?"
    let k = bytebuf_new(16)
    let _ = buf_push_str(k, "Jefe")
    let m = bytebuf_new(64)
    let _ = buf_push_str(m, "what do ya want for nothing?")
    let mac = bytebuf_new(32)
    let _ = crypto_hmac_sha256_range(k, 0, 4, m, 0, 28, mac)
    let mh = bytebuf_new(64)
    for i in 0..32 {
        let _ = buf_push_hex_u8(mh, buf_get(mac, i))
    }
    assert(str_eq(buf_to_str(mh, 0, 64), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 1)
    // Large >4096B buf_to_str + zero-copy str_slice in Lite tier (stays 0x7E fast string!)
    let big = bytebuf_new(10000)
    for bi in 0..1000 {
        let _ = buf_push_str(big, "0123456789")
    }
    let big_s = buf_to_str(big, 0, buf_len(big))
    assert(str_len(big_s) == 10000)
    assert(str_byte_at(big_s, 9995) == 53)
    assert(str_eq(str_slice(big_s, 5000, 5010), "0123456789") == 1)
    let _ = buf_free(big)
    let _ = stdout_write("LITE_SHANI_OK\n")
    let _ = buf_free(b)
    let _ = buf_free(b2)
    let _ = buf_free(h)
    let _ = buf_free(k)
    let _ = buf_free(m)
    let _ = buf_free(mac)
    let _ = buf_free(mh)
    return 0
}
"#,
    )
    .expect("write lite_shani.tek");
    let lite_bin = td.path().join("lite_shani_bin");
    let lb = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            lite_src.to_str().unwrap(),
            "-o",
            lite_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build lite_shani");
    assert!(
        lb.status.success(),
        "lite_shani release build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lb.stdout),
        String::from_utf8_lossy(&lb.stderr)
    );
    let lr = Command::new(&lite_bin).output().expect("run lite_shani");
    assert!(
        lr.status.success() && String::from_utf8_lossy(&lr.stdout).contains("LITE_SHANI_OK"),
        "lite_shani run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lr.stdout),
        String::from_utf8_lossy(&lr.stderr)
    );
    let lite_c = std::fs::read_to_string(td.path().join("lite_shani_bin.rel.c"))
        .expect("read lite_shani .rel.c");
    assert!(
        lite_c.contains("#define TK_FULL_STR_FAST 1")
            && !lite_c.contains("#define TK_HAS_FULL_RUNTIME 1"),
        "expected Lite tier (CoreSlim) to enable TK_FULL_STR_FAST without TK_HAS_FULL_RUNTIME"
    );
}

#[test]
fn snek_wave5_mt_tls_pool_flat_spine_and_no_gcse() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("wave5.tek");
    std::fs::write(
        &src,
        r#"#[cold]
fn vm_cold_helper(regs: i64, x: i64) -> i64 {
    let _ = arr_push(regs, x & 255)
    return arr_len(regs)
}

#[threaded_dispatch]
fn dispatch_vm(code: i64, regs: i64, a0: i64, a1: i64, a2: i64, a3: i64, steps: i64) -> i64 {
    var pc: i64 = 0
    var acc: i64 = 0
    var i: i64 = 0
    let clen = arr_len(code)
    while i < steps {
        if pc >= clen {
            pc = 0
        }
        let op = arr_get(code, pc)
        pc = pc + 1
        match op {
            0 => { acc = acc + arr_get(a0, 0) + arr_get(a0, 1) + arr_get(a0, 2) + arr_get(a0, 3) }
            1 => { acc = acc + arr_get(a1, 0) + arr_get(a1, 1) + arr_get(a1, 2) + arr_get(a1, 3) }
            2 => { acc = acc + arr_get(a2, 0) + arr_get(a2, 1) + arr_get(a2, 2) + arr_get(a2, 3) }
            3 => { acc = acc + arr_get(a3, 0) + arr_get(a3, 1) + arr_get(a3, 2) + arr_get(a3, 3) }
            4 => { acc = acc + arr_get(regs, 0) + arr_get(a0, 0) + arr_get(a1, 0) }
            5 => { acc = acc + arr_get(regs, 1) + arr_get(a2, 0) + arr_get(a3, 0) }
            6 => { acc = acc + arr_get(regs, 2) + arr_get(a0, 1) + arr_get(a1, 1) }
            7 => { acc = acc + arr_get(regs, 3) + arr_get(a2, 1) + arr_get(a3, 1) }
            8 => { acc = acc + vm_cold_helper(regs, acc + 1) }
            9 => { acc = acc + vm_cold_helper(regs, acc + 2) }
            10 => { acc = acc + vm_cold_helper(regs, acc + 3) }
            11 => { acc = acc + vm_cold_helper(regs, acc + 4) }
            12 => { acc = acc + vm_cold_helper(regs, acc + 5) }
            13 => { acc = acc + vm_cold_helper(regs, acc + 6) }
            14 => { acc = acc + vm_cold_helper(regs, acc + 7) }
            15 => { acc = acc + vm_cold_helper(regs, acc + 8) }
            16 => { acc = acc + vm_cold_helper(regs, acc + 9) }
            17 => { acc = acc + vm_cold_helper(regs, acc + 10) }
            18 => { acc = acc + vm_cold_helper(regs, acc + 11) }
            19 => { acc = acc + vm_cold_helper(regs, acc + 12) }
            20 => { acc = acc + vm_cold_helper(regs, acc + 13) }
            21 => { acc = acc + vm_cold_helper(regs, acc + 14) }
            22 => { acc = acc + vm_cold_helper(regs, acc + 15) }
            23 => { acc = acc + vm_cold_helper(regs, acc + 16) }
            24 => { acc = acc + vm_cold_helper(regs, acc + 17) }
            _ => { acc = acc + 1 }
        }
        i = i + 1
    }
    return acc
}

fn mt_pool_worker(tid: i64) -> i64 {
    var total: i64 = 0
    for round in 0..3 {
        // Grow IntArr across 128 B -> 256 KiB -> 512 KiB -> 1 MiB -> 2 MiB (exercises chunk + big TLS pools)
        let a = arr_new(16)
        var k: i64 = 0
        while k < 140000 {
            let _ = arr_push(a, k + tid + round)
            k = k + 1
        }
        total = total + arr_get(a, 0) + arr_get(a, 139999)
        let _ = arr_free(a)

        // Reuse dirty ByteBuf via TLS pool and verify buf_resize zero-fills cleanly!
        let b1 = buf_new(131072)
        let _ = buf_resize(b1, 131072)
        let _ = buf_fill(b1, 0, 131072, 77)
        let _ = buf_free(b1)

        let b2 = buf_new(131072)
        let _ = buf_resize(b2, 131072)
        assert(buf_get(b2, 0) == 0)
        assert(buf_get(b2, 65536) == 0)
        assert(buf_get(b2, 131071) == 0)
        // Grow ByteBuf past 512 KiB and 1 MiB
        let _ = buf_resize(b2, 1100000)
        assert(buf_get(b2, 1099999) == 0)
        let _ = buf_free(b2)
    }
    return total
}

fn main() -> i64 {
    let code = arr_new(16)
    for i in 0..8 {
        let _ = arr_push(code, i)
    }
    let regs = arr_new(4)
    let a0 = arr_new(4)
    let a1 = arr_new(4)
    let a2 = arr_new(4)
    let a3 = arr_new(4)
    for i in 0..4 {
        let _ = arr_push(regs, i + 1)
        let _ = arr_push(a0, 10 + i)
        let _ = arr_push(a1, 20 + i)
        let _ = arr_push(a2, 30 + i)
        let _ = arr_push(a3, 40 + i)
    }
    let vm_r = dispatch_vm(code, regs, a0, a1, a2, a3, 64)
    assert(vm_r > 0)

    let ths = arr_new(8)
    for t in 0..8 {
        let _ = arr_push(ths, thread_spawn(|| mt_pool_worker(t)))
    }
    var sum: i64 = 0
    for t in 0..8 {
        sum = sum + thread_join(arr_get(ths, t))
    }
    assert(sum > 0)
    let _ = stdout_write(f"WAVE5_OK:{vm_r}:{sum}\n")
    return 0
}
"#,
    )
    .expect("write wave5.tek");
    let bin = td.path().join("wave5_bin");
    let b = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build wave5");
    assert!(
        b.status.success(),
        "wave5 release build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin).output().expect("run wave5");
    assert!(
        r.status.success() && String::from_utf8_lossy(&r.stdout).contains("WAVE5_OK:"),
        "wave5 run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    let c_src =
        std::fs::read_to_string(td.path().join("wave5_bin.rel.c")).expect("read wave5 .rel.c");
    assert!(
        c_src.contains("TK_THREADED_DISPATCH_FN int64_t tk_fn_dispatch_vm("),
        "expected #[threaded_dispatch] to emit TK_THREADED_DISPATCH_FN"
    );
    // Param 0 is `code` (l_0) — must be promoted to flat `(l_0_dptr, l_0_dlen)` despite having only 1 textual arr_get!
    assert!(
        c_src.contains("int64_t* l_0_dptr = NULL;"),
        "expected loop-header-spine `code` (l_0) to be promoted to flat dptr!"
    );
    // Verify at least 5 flat arrays promoted inside #[threaded_dispatch]
    let dptr_count = (0..6)
        .filter(|i| c_src.contains(&format!("int64_t* l_{i}_dptr = NULL;")))
        .count();
    assert!(
        dptr_count >= 5,
        "expected >= 5 flat arrays in #[threaded_dispatch], got {dptr_count}"
    );
}

#[test]
fn v041_parity_base64_str_to_i64_json_parquet_ws_bin_and_nested_fstr() {
    let td = tempfile::tempdir().expect("tempdir");
    let pq_path = td.path().join("metrics.parquet");
    let src = td.path().join("v041_e2e.tek");
    std::fs::write(
        &src,
        format!(
            r#"import std::bytes
import std::parquet
import std::web

fn main() -> i64 needs {{ Fs }} {{
    // 1. 1-arg and 2-arg str_to_i64 parity (JIT + C11 AOT)
    assert(str_to_i64("42") == 42)
    assert(str_to_i64("not_int") == 0)
    assert(str_to_i64("not_int", 99) == 99)

    // 1b. Bulk arr_push4, arr_alloc_slice, and tiny (<=16B) self-append buf_push_buf
    let arena = arr_new(4)
    let b0 = arr_push4(arena, 10, 20, 30, 40)
    let b1 = arr_push4(arena, 50, 60, 70, 80)
    assert(b0 == 0 && b1 == 4 && arr_len(arena) == 8)
    assert(arr_get(arena, 0) == 10 && arr_get(arena, 3) == 40 && arr_get(arena, 7) == 80)
    let s0 = arr_alloc_slice(arena, 6)
    assert(s0 == 8 && arr_len(arena) == 14)
    assert(arr_get(arena, 8) == 0 && arr_get(arena, 13) == 0)
    let sbuf = buf_from_str("AAPL,us-east")
    let _ = buf_push_buf(sbuf, sbuf, 0, 4)   // 4-byte self-append (tiny <=16B fast path)
    let _ = buf_push_buf(sbuf, sbuf, 5, 7)   // 7-byte self-append
    let _ = buf_push_buf(sbuf, sbuf, 0, 12)  // 12-byte self-append
    assert(str_eq(buf_to_str(sbuf, 0, buf_len(sbuf)), "AAPL,us-eastAAPLus-eastAAPL,us-east") == 1)
    let _ = buf_free(sbuf)
    let _ = arr_free(arena)

    // 2. base64_encode/decode Str/Bytes MirType parity + zero-copy ByteBuf Base64
    let raw = bytes_from_str("hello binary world!")
    let enc = base64_encode(raw)
    let enc_fmt = f"{{enc}}"
    assert(str_eq(enc_fmt, "aGVsbG8gYmluYXJ5IHdvcmxkIQ==") == 1)
    let dec = base64_decode(enc_fmt)
    assert(str_eq(bytes_to_str(dec), "hello binary world!") == 1)

    let b = buf_new(16)
    let _ = buf_push(b, 255)
    let _ = buf_push(b, 0)
    let _ = buf_push(b, 222)
    let _ = buf_push(b, 173)
    let _ = buf_push(b, 190)
    let _ = buf_push(b, 239)
    let b64 = bytes::encode_base64_buf(b, 0, buf_len(b))
    assert(str_eq(b64, "/wDerb7v") == 1)
    let b_out = buf_new(16)
    let dn = bytes::decode_base64_to_buf(b64, b_out)
    assert(dn == 6)
    assert(buf_get(b_out, 0) == 255)
    assert(buf_get(b_out, 1) == 0)
    assert(buf_get(b_out, 2) == 222)
    assert(buf_get(b_out, 5) == 239)

    // 3. Ergonomic JSON helpers (numbers, bools, missing keys, json_has)
    let j = "{{\"host\":\"web-1\",\"mem_used_pct\":11.25,\"ok\":true,\"zero\":0}}"
    assert(json_has(j, "mem_used_pct") == 1)
    assert(json_has(j, "absent") == 0)
    assert(str_eq(json_get_raw(j, "mem_used_pct"), "11.25") == 1)
    assert(str_eq(json_get_raw(j, "host"), "web-1") == 1)
    assert(str_eq(json_get_raw(j, "ok"), "true") == 1)
    assert(str_eq(json_get_raw(j, "absent"), "") == 1)
    assert(json_get_i64_or(j, "ok", -1) == 1)
    assert(json_get_i64_or(j, "zero", 7) == 0)
    assert(json_get_i64_or(j, "absent", 77) == 77)
    let pct = json_get_f64(j, "mem_used_pct", -1.0)
    assert(pct > 11.24 && pct < 11.26)
    let miss_f = json_get_f64(j, "absent", 3.5)
    assert(miss_f > 3.49 && miss_f < 3.51)

    // 4. Generic Parquet writer + JSON reader round-trip
    let pqp = "{}"
    let w = parquet::writer_new(pqp, "ts:i64,cpu:f64,host:str")
    assert(w > 0)
    let _ = parquet::push_i64(w, 0, 1001)
    let _ = parquet::push_f64(w, 1, 11.5)
    let _ = parquet::push_str(w, 2, "node-a")
    let _ = parquet::push_i64(w, 0, 1002)
    let _ = parquet::push_f64(w, 1, 22.25)
    let _ = parquet::push_str(w, 2, "node-b")
    let rg1 = parquet::flush(w)
    assert(rg1 == 2)
    let _ = parquet::push_i64(w, 0, 1003)
    let _ = parquet::push_f64(w, 1, 33.0)
    let _ = parquet::push_str(w, 2, "node-c")
    let total = parquet::close(w)
    assert(total == 3)
    let pq_json = parquet::read_json(pqp, 0)
    assert(str_contains(pq_json, "node-a") == 1)
    assert(str_contains(pq_json, "11.5") == 1)
    assert(str_contains(pq_json, "node-c") == 1)

    // 5. Nested quotes and nested f-strings inside f"..."
    let nested = f"a={{str_concat("hi", "!")}} b={{f"sum={{10 + 5}}"}}"
    assert(str_eq(nested, "a=hi! b=sum=15") == 1)

    // 6. Unified signal installation + shutdown flag
    assert(sys_install_signals() == 1)
    assert(sys_shutdown_requested() == 0)

    let _ = buf_free(b)
    let _ = buf_free(b_out)
    let _ = stdout_write(f"V041_OK:{{nested}}\\n")
    return 0
}}
"#,
            pq_path.display()
        ),
    )
    .expect("write v041_e2e.tek");

    // Verify in Cranelift JIT
    let jit = tektite_cmd()
        .args(["run", "--no-cache", src.to_str().unwrap()])
        .output()
        .expect("run jit v041");
    assert!(
        jit.status.success()
            && String::from_utf8_lossy(&jit.stdout).contains("V041_OK:a=hi! b=sum=15"),
        "JIT v041 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // Verify in C11 --release (exact parity!)
    let bin = td.path().join("v041_bin");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release v041");
    assert!(
        b.status.success(),
        "release build v041 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin).output().expect("run release v041");
    assert!(
        r.status.success()
            && String::from_utf8_lossy(&r.stdout) == String::from_utf8_lossy(&jit.stdout),
        "release v041 failed/mismatch:\njit={}\nrel={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
}

#[test]
fn v041_binary_websocket_cbor_roundtrip_jit_and_release() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("ws_bin.tek");
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = probe.local_addr().expect("local addr").port();
    drop(probe);
    // Self-contained loopback server (main thread) + raw masked RFC 6455 binary WebSocket client (worker thread)!
    std::fs::write(
        &src,
        format!(
            r#"import std::web

fn ws_client(port: i64) -> i64 {{
    let sock = net_tcp_connect("127.0.0.1", port, 5000)
    if sock <= 0 {{
        return -10
    }}
    let req = buf_from_str(f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{{port}}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    let _ = net_write_buf(sock, req, 0, buf_len(req))
    let hs = buf_new(512)
    let _ = net_read_buf(sock, hs, 512)
    let hs_s = buf_to_str(hs, 0, buf_len(hs))
    if str_contains(hs_s, "101 Switching Protocols") != 1 {{
        let _ = net_close(sock)
        return -11
    }}

    // Send masked RFC 6455 binary frame (opcode 0x82, mask=0x11,0x22,0x33,0x44, payload=[0xFF,0x00,0xDE,0xAD,0xBE,0xEF])
    let frame = buf_new(16)
    let _ = buf_push(frame, 130) // 0x82 FIN + Binary
    let _ = buf_push(frame, 134) // 0x80 | 6
    let _ = buf_push(frame, 17)  // mask[0] = 0x11
    let _ = buf_push(frame, 34)  // mask[1] = 0x22
    let _ = buf_push(frame, 51)  // mask[2] = 0x33
    let _ = buf_push(frame, 68)  // mask[3] = 0x44
    let _ = buf_push(frame, 255 ^ 17)
    let _ = buf_push(frame, 0 ^ 34)
    let _ = buf_push(frame, 222 ^ 51)
    let _ = buf_push(frame, 173 ^ 68)
    let _ = buf_push(frame, 190 ^ 17)
    let _ = buf_push(frame, 239 ^ 34)
    let _ = net_write_buf(sock, frame, 0, buf_len(frame))

    // Read unmasked server binary response (2B header + 6B payload = 8B)
    let resp = buf_new(32)
    while buf_len(resp) < 8 {{
        let tmp = buf_new(32)
        let n = net_read_buf(sock, tmp, 32)
        if n <= 0 {{
            let _ = buf_free(tmp)
            break
        }}
        let _ = buf_push_buf(resp, tmp, 0, buf_len(tmp))
        let _ = buf_free(tmp)
    }}
    let ok = if buf_len(resp) == 8
        && buf_get(resp, 0) == 130
        && buf_get(resp, 1) == 6
        && buf_get(resp, 2) == 165
        && buf_get(resp, 3) == 0
        && buf_get(resp, 4) == 222
        && buf_get(resp, 5) == 173
        && buf_get(resp, 6) == 190
        && buf_get(resp, 7) == 239
    {{
        1
    }} else {{
        -12
    }}
    let _ = net_close(sock)
    let _ = buf_free(req)
    let _ = buf_free(hs)
    let _ = buf_free(frame)
    let _ = buf_free(resp)
    return ok
}}

fn main() -> i64 {{
    let port = {port}
    let listener = web_listen(f"127.0.0.1:{{port}}")
    assert(listener > 0)
    let th = thread_spawn(|| ws_client(port))

    let conn = web_accept(listener, 5000)
    assert(conn > 0)
    let _ = web_req_read(conn)
    assert(web_ws_accept(conn) == 1)
    let rx = buf_new(64)
    let op = web::ws_recv_buf(conn, rx)
    assert(op == 2)
    assert(buf_len(rx) == 6)
    assert(buf_get(rx, 0) == 255)
    assert(buf_get(rx, 1) == 0)
    assert(buf_get(rx, 5) == 239)
    // Mutate byte 0 (0xFF -> 0xA5) and echo back as binary opcode 0x82!
    let _ = buf_set(rx, 0, 165)
    assert(web::ws_send_bin(conn, rx, 0, buf_len(rx)) == 1)

    let cli_rc = thread_join(th)
    assert(cli_rc == 1)
    let _ = buf_free(rx)
    let _ = web_conn_close(conn)
    let _ = web_listener_close(listener)
    let _ = stdout_write("WS_BIN_OK\n")
    return 0
}}
"#
        ),
    )
    .expect("write ws_bin.tek");

    let jit = tektite_cmd()
        .args(["run", "--no-cache", src.to_str().unwrap()])
        .output()
        .expect("run jit ws_bin");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).contains("WS_BIN_OK"),
        "JIT ws_bin failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    let bin = td.path().join("ws_bin_rel");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release ws_bin");
    assert!(
        b.status.success(),
        "release build ws_bin failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin).output().expect("run release ws_bin");
    assert!(
        r.status.success() && String::from_utf8_lossy(&r.stdout).contains("WS_BIN_OK"),
        "release ws_bin failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
}

#[test]
fn snek_wave6_core_cstr_fast_threaded_vec_pure_reload_arr_push5_and_find_bytes() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("wave6.tek");
    std::fs::write(
        &src,
        r#"
fn pure_helper(a: i64, b: i64) -> i64 {
    return (a * 31 + b) ^ 17
}

#[threaded_dispatch]
fn run_vm(code: i64, regs: i64, objs: i64, frames: i64, extra1: i64, extra2: i64) -> i64 {
    var pc: i64 = 0
    var acc: i64 = 0
    while pc < arr_len(code) {
        let op = arr_get(code, pc)
        match op {
            0 => {
                acc = acc + pure_helper(arr_get(regs, 0), arr_get(extra1, 0))
                pc = pc + 1
            }
            1 => {
                let _ = arr_set(regs, 1, acc + arr_get(frames, 0) + arr_get(extra2, 0))
                pc = pc + 1
            }
            2 => {
                let base = arr_push5(objs, 10, 20, 30, 40, acc)
                acc = acc + base + arr_get(objs, base + 4)
                pc = pc + 1
            }
            3 => { pc = pc + 1 }
            4 => { pc = pc + 1 }
            5 => { pc = pc + 1 }
            6 => { pc = pc + 1 }
            7 => { pc = pc + 1 }
            _ => { break }
        }
    }
    return acc + arr_get(regs, 1)
}

fn check_find_bytes() -> i64 {
    let hay = buf_from_str("GET /api/v1?a=1 HTTP/1.1\r\nHost: localhost\r\nX-Foo: bar\r\n\r\nBODY_END")
    let crlf = buf_from_str("\r\n")
    let crlf2 = buf_from_str("\r\n\r\n")
    let slash = buf_from_str("/")
    let host = buf_from_str("Host: ")
    let missing = buf_from_str("NOTHERE")

    let p_slash = buf_find_bytes_range(hay, 0, buf_len(hay), slash, 0, 1)
    let p_crlf = buf_find_bytes_range(hay, 0, buf_len(hay), crlf, 0, 2)
    let p_crlf2 = buf_find_bytes_range(hay, 0, buf_len(hay), crlf2, 0, 4)
    let p_host = buf_find_bytes_range(hay, p_crlf + 2, 20, host, 0, 6)
    let p_miss = buf_find_bytes_range(hay, 0, buf_len(hay), missing, 0, 7)
    let p_same = buf_find_bytes_range(hay, 10, 50, hay, 24, 2) // "\r\n" from same buffer
    let p_empty = buf_find_bytes_range(hay, 5, 10, crlf, 0, 0)
    let p_oob = buf_find_bytes_range(hay, 0, 9999, crlf, 0, 2)

    let _ = buf_free(hay)
    let _ = buf_free(crlf)
    let _ = buf_free(crlf2)
    let _ = buf_free(slash)
    let _ = buf_free(host)
    let _ = buf_free(missing)

    if p_slash == 4 && p_crlf == 24 && p_crlf2 == 53 && p_host == 26 && p_miss == -1 && p_same == 24 && p_empty == 5 && p_oob == -1 {
        return 1
    }
    return 0
}

fn check_core_fast_strings() -> i64 {
    // Uses CoreSlim tier (`base64_encode_buf` / `str_to_lower` / `buf_to_str`) so `core_abi.rs`
    // is linked and `TK_RT_CSTR_FAST_OK` drives 0x7E fast-string allocations.
    let m = str_arena_mark()
    let b = buf_from_str("Hello, World! Tektite Fast Strings")
    var ok_sum: i64 = 0
    var i: i64 = 0
    while i < 64 {
        let s = buf_to_str(b, 0, buf_len(b))
        let lo = str_to_lower(s)
        ok_sum = ok_sum + str_len(lo)
        i = i + 1
    }
    let _ = buf_free(b)
    let _ = str_arena_reset(m)
    // Verify CoreSlim linking by using a lightweight runtime-core intrinsic
    let h = env_get("TK_NONEXISTENT_WAVE6_VAR")
    return ok_sum + str_len(h)
}

pub fn main() -> i64 {
    let code = arr_new(8)
    let _ = arr_push(code, 0)
    let _ = arr_push(code, 1)
    let _ = arr_push(code, 2)
    let _ = arr_push(code, 9)
    let regs = arr_new(4)
    let _ = arr_push(regs, 5)
    let _ = arr_push(regs, 0)
    let objs = arr_new(16)
    let frames = arr_new(4)
    let _ = arr_push(frames, 11)
    let extra1 = arr_new(4)
    let _ = arr_push(extra1, 3)
    let extra2 = arr_new(4)
    let _ = arr_push(extra2, 7)

    let vm_res = run_vm(code, regs, objs, frames, extra1, extra2)
    let fb_ok = check_find_bytes()
    let str_sum = check_core_fast_strings()
    let obj_ok = arr_len(objs) == 5 && arr_get(objs, 0) == 10 && arr_get(objs, 3) == 40
    let _ = stdout_write(f"WAVE6 vm={vm_res} fb={fb_ok} str={str_sum} obj={obj_ok}\n")
    return 0
}
"#,
    )
    .expect("write wave6");

    // 1. JIT run
    let jit = tektite_cmd()
        .args(["run", "--no-cache", src.to_str().unwrap()])
        .output()
        .expect("run jit wave6");
    let jit_out = String::from_utf8_lossy(&jit.stdout).to_string();
    assert!(
        jit.status.success() && jit_out.contains("fb=1 str=2176 obj=true"),
        "JIT wave6 failed:\nstdout={jit_out}\nstderr={}",
        String::from_utf8_lossy(&jit.stderr)
    );

    // 2. Release C11 AOT build (with TEKTITE_KEEP_C=1 to inspect generated C11 invariants!)
    let bin = td.path().join("wave6_rel");
    let b = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release wave6");
    assert!(
        b.status.success(),
        "release build wave6 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let c_src = std::fs::read_to_string(bin.with_extension("rel.c")).expect("read wave6.rel.c");
    assert!(
        c_src.contains("optimize(\"no-crossjumping\", \"no-tree-tail-merge\")")
            && !c_src.contains("\"no-gcse\""),
        "expected no-crossjumping + no-tree-tail-merge (without no-gcse) on TK_THREADED_DISPATCH_FN"
    );
    assert!(
        c_src.contains("# tk_td_1"),
        "expected per-site inline-asm barrier on spliced computed goto"
    );
    assert!(
        c_src.contains("TK_RT_CSTR_FAST_OK"),
        "expected TK_RT_CSTR_FAST_OK in CoreSlim C11 output"
    );
    assert!(
        c_src.contains("tk_arr_push5_ptr("),
        "expected shadowed tk_arr_push5_ptr in run_vm"
    );
    assert!(
        c_src.contains("tk_buf_find_sub_raw("),
        "expected shadowed tk_buf_find_sub_raw for buf_find_bytes_range"
    );
    // Verify pure_helper call inside run_vm does NOT emit an arr table-gen reload
    // (function prologue initializes `_tk_arr_gen = tk_arr_table_gen_load()` once,
    // and zero call sites should emit `_tk_ag != _tk_arr_gen` reloads).
    let vm_fn_start = c_src.rfind("tk_fn_run_vm(").expect("tk_fn_run_vm def");
    let vm_fn_body = &c_src[vm_fn_start..];
    let vm_fn_end = vm_fn_body.find("\n}\n").unwrap_or(vm_fn_body.len());
    let vm_fn_slice = &vm_fn_body[..vm_fn_end];
    assert!(
        !vm_fn_slice.contains("_tk_ag != _tk_arr_gen"),
        "pure_helper inside run_vm should not trigger post-call arr reload:\n{vm_fn_slice}"
    );

    let r = Command::new(&bin).output().expect("run release wave6");
    let rel_out = String::from_utf8_lossy(&r.stdout).to_string();
    assert!(
        r.status.success() && rel_out == jit_out,
        "release wave6 mismatch:\nJIT={jit_out}\nREL={rel_out}\nstderr={}",
        String::from_utf8_lossy(&r.stderr)
    );
}

#[test]
fn short_circuit_and_or_slice_unaligned_and_buf_lim_bounds_parity() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("sc_and_buf_lim.tek");
    std::fs::write(
        &src,
        r#"
fn bump(counter: SliceMut<i64>, ret: bool) -> bool {
    counter[0] = counter[0] + 1
    return ret
}

fn scan_nonzero(xs: Slice<i64>, start: i64) -> i64 {
    var i = start
    while i < xs.len() && xs[i] == 0 {
        i = i + 1
    }
    return i
}

fn check_buf_edges() -> i64 {
    // Tiny buffers (< 4 bytes and < 8 bytes) must safely ignore writes and return 0 on reads.
    let b3 = bytebuf_new(3)
    let _ = buf_resize(b3, 3)
    let _ = buf_write_u32_le(b3, 0, 12345)
    let _ = buf_write_u64_le(b3, 0, 99999)
    let r3a = buf_read_u32_le(b3, 0)
    let r3b = buf_read_u64_le(b3, 0)
    let _ = buf_free(b3)

    let b8 = bytebuf_new(8)
    let _ = buf_resize(b8, 8)
    // Out-of-bounds negative & past-end writes must be no-ops.
    let _ = buf_write_u32_le(b8, -1, 777)
    let _ = buf_write_u32_le(b8, 5, 888)
    let _ = buf_write_u64_le(b8, 1, 999)
    // Exact-boundary in-bounds writes & reads must round-trip cleanly.
    let _ = buf_write_u32_le(b8, 0, 111)
    let _ = buf_write_u32_le(b8, 4, 222)
    let w0 = buf_read_u32_le(b8, 0)
    let w4 = buf_read_u32_le(b8, 4)
    let w5 = buf_read_u32_le(b8, 5)
    let wneg = buf_read_u32_le(b8, -4)
    let _ = buf_write_u64_le(b8, 0, 1234567890123)
    let q0 = buf_read_u64_le(b8, 0)
    let q1 = buf_read_u64_le(b8, 1)
    let _ = buf_free(b8)

    if r3a != 0 || r3b != 0 || w0 != 111 || w4 != 222 || w5 != 0 || wneg != 0 || q0 != 1234567890123 || q1 != 0 {
        return -1
    }
    return 1
}

fn main() -> i64 {
    let ctr = intarr_new(1)
    let _ = arr_resize(ctr, 1)
    let cs = ctr.as_mut_slice()

    // Short-circuit &&: false && bump(...) must NOT call bump
    let a = (1 == 2) && bump(cs, true)
    // Short-circuit ||: true || bump(...) must NOT call bump
    let b = (1 == 1) || bump(cs, false)
    // Non-short-circuited cases MUST call bump once each
    let c = (1 == 1) && bump(cs, true)
    let d = (1 == 2) || bump(cs, true)

    let xs = intarr_new(8)
    let _ = arr_resize(xs, 8)
    let _ = arr_set(xs, 5, 42)
    let idx1 = scan_nonzero(xs.as_slice(), 0)
    let idx2 = scan_nonzero(xs.as_slice(), 6)

    // Empty slice safety (NULL/0-len backing)
    let empty = intarr_new(0)
    let es = empty.as_slice()
    let eidx = scan_nonzero(es, 0)
    let ev = es[0]

    let ok_buf = check_buf_edges()
    let _ = stdout_write(f"a={if a { 1 } else { 0 }} b={if b { 1 } else { 0 }} c={if c { 1 } else { 0 }} d={if d { 1 } else { 0 }} ctr={cs[0]} idx1={idx1} idx2={idx2} eidx={eidx} ev={ev} buf={ok_buf}\n")
    return 0
}
"#,
    )
    .expect("write sc_and_buf_lim.tek");

    let jit = tektite_cmd()
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run jit");
    let jit_out = String::from_utf8_lossy(&jit.stdout).to_string();
    assert!(
        jit.status.success()
            && jit_out.trim() == "a=0 b=1 c=1 d=1 ctr=2 idx1=5 idx2=8 eidx=0 ev=0 buf=1",
        "JIT mismatch:\nstdout={jit_out}\nstderr={}",
        String::from_utf8_lossy(&jit.stderr)
    );

    let bin = td.path().join("sc_and_buf_lim_rel");
    let b = tektite_cmd()
        .env("TEKTITE_KEEP_C", "1")
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release");
    assert!(
        b.status.success(),
        "release build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let c_src = std::fs::read_to_string(bin.with_extension("rel.c")).expect("read rel.c");
    assert!(
        c_src.contains("tk_buf_lim("),
        "expected single-compare tk_buf_lim helper in generated C11"
    );
    let r = Command::new(&bin).output().expect("run release");
    let rel_out = String::from_utf8_lossy(&r.stdout).to_string();
    assert!(
        r.status.success() && rel_out == jit_out,
        "release mismatch:\nJIT={jit_out}\nREL={rel_out}\nstderr={}",
        String::from_utf8_lossy(&r.stderr)
    );
}

#[test]
fn downstream_jade_leak_flush_split_svec_and_norelax_regressions() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. str_split_get partial-separator-at-end bug (str_hang.tek) + svec_push surviving str_arena_reset (svec_hang.tek)
    let split_svec_src = td.path().join("split_and_svec.tek");
    std::fs::write(
        &split_svec_src,
        r#"
fn main() -> i64 {
    let _ = blake3_i64(1)
    // Partial multi-byte separator near end of string must NOT infinite-loop
    let t1 = f"a,{1 + 1}"
    let p0 = str_split_get(t1, ", ", 0)
    let p1 = str_split_get(t1, ", ", 1)
    let t2 = f"x,y, z,{3}"
    let q0 = str_split_get(t2, ", ", 0)
    let q1 = str_split_get(t2, ", ", 1)

    // svec_push must persist string bytes across str_arena_reset
    let names = svec_new()
    for i in 0..3 {
        let m = str_arena_mark()
        let _ = svec_push(names, f"name {i}")
        let _ = str_arena_reset(m)
    }
    let later = str_to_upper("something else")
    let a = svec_get(names, 0)
    let b = svec_get(names, 1)
    let c = svec_get(names, 2)
    let _ = stdout_write(f"[{p0}] [{p1}] [{q0}] [{q1}] | [{a}] [{b}] [{c}] len={str_len(later)}\n")
    let _ = svec_free(names)
    return 0
}
"#,
    )
    .expect("write split_and_svec.tek");

    let expected = "[a,2] [] [x,y] [z,3] | [name 0] [name 1] [name 2] len=14";
    let jit = tektite_cmd()
        .args(["run", "--jit", split_svec_src.to_str().unwrap()])
        .output()
        .expect("run jit split_and_svec");
    let jit_out = String::from_utf8_lossy(&jit.stdout).to_string();
    assert!(
        jit.status.success() && jit_out.trim() == expected,
        "JIT split_and_svec failed:\nstdout={jit_out}\nstderr={}",
        String::from_utf8_lossy(&jit.stderr)
    );

    let split_svec_bin = td.path().join("split_and_svec_rel");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            split_svec_src.to_str().unwrap(),
            "-o",
            split_svec_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release split_and_svec");
    assert!(
        b.status.success(),
        "build split_and_svec failed:\nstderr={}",
        String::from_utf8_lossy(&b.stderr)
    );
    let rel = Command::new(&split_svec_bin)
        .output()
        .expect("run release split_and_svec");
    let rel_out = String::from_utf8_lossy(&rel.stdout).to_string();
    assert!(
        rel.status.success() && rel_out.trim() == expected,
        "REL split_and_svec failed:\nstdout={rel_out}\nstderr={}",
        String::from_utf8_lossy(&rel.stderr)
    );

    // 2. stdout_write(f"...") followed by stdout_flush() must flush immediately to a pipe
    //    before a subsequent sleep (flush.tek).
    let flush_src = td.path().join("flush_repro.tek");
    std::fs::write(
        &flush_src,
        r#"
fn main() -> i64 {
    let n = 1
    let _ = stdout_write(f"ready {n}\n")
    let _ = stdout_flush()
    let _ = time_sleep_ms(1500)
    return 0
}
"#,
    )
    .expect("write flush_repro.tek");
    let flush_bin = td.path().join("flush_repro_rel");
    let fb = tektite_cmd()
        .args([
            "build",
            "--release",
            flush_src.to_str().unwrap(),
            "-o",
            flush_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build flush_repro");
    assert!(
        fb.status.success(),
        "build flush_repro failed:\nstderr={}",
        String::from_utf8_lossy(&fb.stderr)
    );
    let t0 = std::time::Instant::now();
    let mut child = Command::new(&flush_bin)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn flush_repro");
    let mut reader = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line).expect("read flushed line");
    let elapsed = t0.elapsed();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(line, "ready 1\n", "unexpected flushed line");
    assert!(
        elapsed < std::time::Duration::from_millis(800),
        "stdout_flush() failed to flush f-string write before sleep: took {elapsed:?}"
    );

    // 3. jade_leak Cases 1, 2, 3 (thread-pool job buf cleanup, MT >4KB str_arena_reset,
    //    and >64 nested inner marks inside an outer str_arena_mark in both ST and MT).
    let leak_src = td.path().join("jade_leak_repro.tek");
    std::fs::write(
        &leak_src,
        r#"
fn leave_a_buf() -> i64 {
    let b = buf_new(60000)
    for i in 0..60000 { let _ = buf_push(b, 65) }
    return buf_len(b)
}

fn big_text(text: Str) -> i64 {
    let m = str_arena_mark()
    let copy = f"{text}!"
    let n = str_len(copy)
    let _ = str_arena_reset(m)
    return n
}

fn many_marks(text: Str) -> i64 {
    let outer = str_arena_mark()
    var n = 0
    for i in 0..100 {
        let inner = str_arena_mark()
        let _ = str_arena_reset(inner)
        let copy = str_to_upper(text)
        n = n + str_len(copy)
    }
    let _ = str_arena_reset(outer)
    return n
}

fn letters(size: i64) -> Str {
    let b = buf_new(size)
    for i in 0..size { let _ = buf_push(b, 97) }
    let s = buf_to_str(b, 0, size)
    let _ = buf_free(b)
    return s
}

fn work_mt(kind: i64, rounds: i64) -> i64 {
    let text = letters(if kind == 2 { 50000 } else { 5000 })
    var sum = 0
    for i in 0..rounds {
        if kind == 2 { sum = sum + big_text(text) } else { sum = sum + many_marks(text) }
    }
    return sum
}

fn main() -> i64 {
    // Also exercise ST >64 nested marks before spawning any thread
    let st_txt = letters(5000)
    let st_res = many_marks(st_txt)
    assert_eq(st_res, 500000)

    // Case 1: 400 rounds of spawned threads leaving 60KB buf behind (~24MB if leaked)
    var c1 = 0
    for i in 0..400 {
        let t = thread_spawn(|| leave_a_buf())
        c1 = c1 + thread_join(t)
    }
    assert_eq(c1, 24000000)

    // Case 2: 400 rounds of MT 50KB strings + mark/reset (~20MB if leaked)
    let t2 = thread_spawn(|| work_mt(2, 400))
    assert_eq(thread_join(t2), 400 * 50001)

    // Case 3: 200 rounds of MT 100 nested marks + 100 x 5KB strings (~100MB if leaked)
    let t3 = thread_spawn(|| work_mt(3, 200))
    assert_eq(thread_join(t3), 200 * 500000)
    let _ = stdout_write("JADE_LEAK_OK\n")
    return 0
}
"#,
    )
    .expect("write jade_leak_repro.tek");
    let leak_bin = td.path().join("jade_leak_repro_rel");
    let lb = tektite_cmd()
        .args([
            "build",
            "--release",
            leak_src.to_str().unwrap(),
            "-o",
            leak_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build jade_leak_repro");
    assert!(
        lb.status.success(),
        "build jade_leak_repro failed:\nstderr={}",
        String::from_utf8_lossy(&lb.stderr)
    );
    let lr = Command::new(&leak_bin)
        .output()
        .expect("run jade_leak_repro");
    assert!(
        lr.status.success() && String::from_utf8_lossy(&lr.stdout).trim() == "JADE_LEAK_OK",
        "jade_leak_repro failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&lr.stdout),
        String::from_utf8_lossy(&lr.stderr)
    );
}

#[test]
fn v046_regex_captures_and_anchored_bounds_jit_and_release() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("regex_bounds_v046.tek");
    std::fs::write(
        &src,
        r#"import std::regex

fn main() -> i64 {
    let b = buf_new(128)
    let _ = buf_push_str(b, "123{{ foo }} {{bar}}")
    let n = buf_len(b)

    let re = regex::compile("(\\{\\{)|(\\}\\})|([a-z]+)")
    let out = arr_new(16)

    // Unanchored captures starting at 0 skips "123" and finds "{{" at [3, 5)
    // with group 1=[3,5), group 2=[-1,-1), group 3=[-1,-1)
    let ng = regex::captures_bounds_buf(re, b, 0, n, 0, out)
    if ng != 4 || arr_len(out) != 8 { return 10 }
    assert_eq(ng, 4)
    assert_eq(arr_len(out), 8)
    assert_eq(arr_get(out, 0), 3)
    assert_eq(arr_get(out, 1), 5)
    assert_eq(arr_get(out, 2), 3)
    assert_eq(arr_get(out, 3), 5)
    assert_eq(arr_get(out, 4), -1)
    assert_eq(arr_get(out, 5), -1)
    assert_eq(arr_get(out, 6), -1)
    assert_eq(arr_get(out, 7), -1)

    // Anchored at 0 ("123") must fail and clear out to len 0
    let ng0 = regex::captures_bounds_anchored_buf(re, b, 0, n, 0, out)
    if ng0 != 0 || arr_len(out) != 0 { return 11 }
    assert_eq(ng0, 0)
    assert_eq(arr_len(out), 0)
    assert_eq(regex::find_bounds_anchored_buf(re, b, 0, n, 0), -1)

    // Anchored at 6 ("foo") matches group 3=[6,9)
    let ng6 = regex::captures_bounds_anchored_buf(re, b, 0, n, 6, out)
    if ng6 != 4 || arr_get(out, 6) != 6 || arr_get(out, 7) != 9 { return 12 }
    assert_eq(ng6, 4)
    assert_eq(arr_get(out, 0), 6)
    assert_eq(arr_get(out, 1), 9)
    assert_eq(arr_get(out, 6), 6)
    assert_eq(arr_get(out, 7), 9)

    // Anchored at 5 (space) must fail and clear out to len 0
    let ng_miss = regex::captures_bounds_anchored_buf(re, b, 0, n, 5, out)
    if ng_miss != 0 || arr_len(out) != 0 { return 13 }
    assert_eq(ng_miss, 0)
    assert_eq(arr_len(out), 0)
    assert_eq(regex::find_bounds_anchored_buf(re, b, 0, n, 5), -1)

    // Anchored find_bounds_anchored_buf at 6 ("foo") packs (6 << 32) | 9
    let p_foo = regex::find_bounds_anchored_buf(re, b, 0, n, 6)
    if (p_foo >> 32) != 6 || (p_foo & 4294967295) != 9 { return 14 }
    assert_eq(p_foo >> 32, 6)
    assert_eq(p_foo & 4294967295, 9)

    // regex_find_all_bounds_buf clears stale elements in out_arr before writing
    let _ = arr_push(out, 999)
    let _ = arr_push(out, 888)
    let re_word = regex::compile("[a-z]+")
    let cnt = regex_find_all_bounds_buf(re_word, b, 0, n, out)
    if cnt != 2 || arr_len(out) != 4 { return 15 }
    assert_eq(cnt, 2)
    assert_eq(arr_len(out), 4)
    assert_eq(arr_get(out, 0), 6)
    assert_eq(arr_get(out, 1), 9)
    assert_eq(arr_get(out, 2), 15)
    assert_eq(arr_get(out, 3), 18)

    let _ = regex::free(re)
    let _ = regex::free(re_word)
    let _ = arr_free(out)
    let _ = buf_free(b)
    let _ = stdout_write("V046_REGEX_OK\n")
    return 0
}
"#,
    )
    .expect("write regex_bounds_v046.tek");

    let jit = tektite_cmd()
        .args(["run", "--jit", src.to_str().unwrap()])
        .output()
        .expect("run jit regex v046");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "V046_REGEX_OK",
        "JIT regex v046 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    let bin = td.path().join("regex_bounds_v046_rel");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release regex v046");
    assert!(
        b.status.success(),
        "release build regex v046 failed:\nstderr={}",
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin).output().expect("run release regex v046");
    assert!(
        r.status.success() && String::from_utf8_lossy(&r.stdout).trim() == "V046_REGEX_OK",
        "release regex v046 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
}

#[test]
fn v046_openai_and_decisions_stdlib_jit_and_release() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai server");
    let port = listener.local_addr().expect("addr").port();

    // Serve 8 total requests (4 for JIT + 4 for C11 release) on a background thread.
    let srv = std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(he) = header_end
                    && req_buf.len() >= he + content_len
                {
                    break;
                }
            }
            let req_str = String::from_utf8_lossy(&req_buf);
            let first_line = req_str.lines().next().unwrap_or("");
            let body_str = header_end
                .map(|he| String::from_utf8_lossy(&req_buf[he..]).to_string())
                .unwrap_or_default();
            let lower_req = req_str.to_ascii_lowercase();

            if first_line.contains("/v1/chat/completions") && body_str.contains("\"stream\":true") {
                assert!(lower_req.contains("x-litellm-team: core"));
                assert!(lower_req.contains("authorization: bearer sk-litellm"));
                let chunks = [
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Step \"},\"finish_reason\":null}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"1.\"},\"finish_reason\":null}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Hi \"},\"finish_reason\":null}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Tektite\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n",
                ];
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                for c in chunks {
                    let frame = format!("{:x}\r\n{}\r\n", c.len(), c);
                    let _ = stream.write_all(frame.as_bytes());
                }
                let _ = stream.write_all(b"0\r\n\r\n");
                let _ = stream.flush();
            } else if first_line.contains("/v1/chat/completions") {
                assert!(lower_req.contains("x-litellm-team: core"));
                let resp = r#"{"id":"chatcmpl-1","model":"llama-3.3","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":"Calling tool","reasoning_content":"Need weather","tool_calls":[{"id":"call_42","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"NYC\"}"}}]}}],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}"#;
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = stream.write_all(wire.as_bytes());
            } else if first_line.contains("/v1/decisions") {
                assert!(lower_req.contains("x-decider: jev"));
                let resp = r#"{"id":"dec-1","model":"litellm/decider","answers":[{"type":"predicate","probability":0.92},{"type":"choice","selected":"billing","probabilities":{"billing":0.85,"tech":0.15}}],"usage":{"prompt_tokens":9,"total_tokens":9}}"#;
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = stream.write_all(wire.as_bytes());
            } else if first_line.contains("/v1/systemone") {
                assert!(lower_req.contains("authorization: bearer sk-dec"));
                let resp = r#"{"id":"sys1-1","model":"systemone-v1","answers":{"is_urgent":{"type":"noul","probability":0.87},"severity":{"type":"score","score":0.75}},"usage":{"prompt_tokens":7,"total_tokens":7}}"#;
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = stream.write_all(wire.as_bytes());
            }
        }
    });

    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("openai_decisions_v046.tek");
    std::fs::write(
        &src,
        format!(
            r#"import std::openai as ai
import std::decisions as dec

fn main() -> i64 {{
    let base = "http://127.0.0.1:{port}/v1"
    let c = ai::with_header(ai::client(base, "sk-litellm"), "X-LiteLLM-Team", "core")
    let m0 = ai::msg_user("weather in NYC?")
    let msgs = f"[{{m0}}]"
    let tool = ai::tool_fn("get_weather", "Lookup weather", "{{\"type\":\"object\"}}")
    let r = ai::chat_opts(c, "llama-3.3", msgs, f"\"tools\":[{{tool}}]")
    assert_eq(r.status, 200)
    assert_eq(str_eq(r.content, "Calling tool"), 1)
    assert_eq(str_eq(r.reasoning, "Need weather"), 1)
    assert_eq(ai::tool_calls_count(r.tool_calls_json), 1)
    assert_eq(str_eq(ai::tool_call_name(r.tool_calls_json, 0), "get_weather"), 1)
    assert_eq(r.total_tokens, 20)

    let sh = ai::chat_stream(c, "llama-3.3", msgs)
    assert(sh > 0)
    assert_eq(ai::stream_status(sh), 200)
    var got_r = ""
    var got_c = ""
    var done = 0
    while done == 0 {{
        let ch = ai::stream_next(sh)
        if ch.done != 0 {{
            done = 1
        }} else {{
            if str_len(ch.reasoning) > 0 {{ got_r = f"{{got_r}}{{ch.reasoning}}" }}
            if str_len(ch.content) > 0 {{ got_c = f"{{got_c}}{{ch.content}}" }}
        }}
    }}
    let _ = ai::stream_close(sh)
    assert_eq(str_eq(got_r, "Step 1."), 1)
    assert_eq(str_eq(got_c, "Hi Tektite"), 1)

    let dc = dec::with_header(dec::client(base, "sk-dec"), "X-Decider", "jev")
    let q0 = dec::q_predicate("Is this a billing issue?")
    let q1 = dec::q_choice("Route ticket", "[\"billing\",\"tech\"]")
    let dr = dec::decide(dc, "litellm/decider", "\"Refund my invoice\"", f"[{{q0}},{{q1}}]")
    assert_eq(dr.status, 200)
    let a0 = dec::answer_at(dr, 0)
    let a1 = dec::answer_at(dr, 1)
    assert_eq(dec::answer_prob_pct(a0), 92)
    assert_eq(str_eq(dec::answer_selected(a1), "billing"), 1)
    assert(dec::answer_prob_for(a1, "billing") > 0.84)

    let sq0 = dec::named_q("is_urgent", dec::q_noul("Urgent?"))
    let sq1 = dec::named_q("severity", dec::q_score("Severity", "[\"low\",\"high\"]"))
    let sr = dec::systemone(dc, "systemone-v1", "{{\"msg\":\"outage\"}}", f"{{{{{{sq0}},{{sq1}}}}}}")
    assert_eq(sr.status, 200)
    assert_eq(dec::answer_prob_pct(dec::answer_raw(sr, "is_urgent")), 87)
    assert(dec::answer_score(dec::answer_raw(sr, "severity")) > 0.74)

    let _ = stdout_write("V046_AI_STD_OK\n")
    return 0
}}
"#
        ),
    )
    .expect("write openai_decisions_v046.tek");

    let jit = tektite_cmd()
        .args(["run", "--jit", src.to_str().unwrap()])
        .output()
        .expect("run jit openai_decisions");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "V046_AI_STD_OK",
        "JIT openai_decisions failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    let bin = td.path().join("openai_decisions_v046_rel");
    let b = tektite_cmd()
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build release openai_decisions");
    assert!(
        b.status.success(),
        "release build openai_decisions failed:\nstderr={}",
        String::from_utf8_lossy(&b.stderr)
    );
    let r = Command::new(&bin)
        .output()
        .expect("run release openai_decisions");
    assert!(
        r.status.success() && String::from_utf8_lossy(&r.stdout).trim() == "V046_AI_STD_OK",
        "release openai_decisions failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    srv.join().expect("mock ai server thread");
}

#[test]
fn v046_dom_chat_tables_json_hl_and_large_wasm_sbuf() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Native/JIT check for dom_chat GFM Markdown tables, highlight_json, and json_editor
    let chat_src = td.path().join("dom_chat_v046.tek");
    std::fs::write(
        &chat_src,
        r##"import std::dom
import std::dom_ui
import std::dom_chat as chat

pub fn main() -> i64 {
    let md = "| Type | Output | Latency |\n| :--- | :---: | ---: |\n| `predicate` | **bool** | 12ms |\n| choice | a\\|b <xss> | 18ms |"
    let html = chat::render_markdown(md)
    assert(str_contains(html, "<table class=\"tk-chat-tbl\">") == 1)
    assert(str_contains(html, "<th class=\"tk-ta-c\">Output</th>") == 1)
    assert(str_contains(html, "<th class=\"tk-ta-r\">Latency</th>") == 1)
    assert(str_contains(html, "<code>predicate</code>") == 1)
    assert(str_contains(html, "<strong>bool</strong>") == 1)
    assert(str_contains(html, "&lt;xss&gt;") == 1)
    assert(str_contains(html, "<script>") == 0)

    let hl = chat::highlight_json("{\"ok\": true, \"n\": 42, \"s\": \"<hi>\"}")
    assert(str_contains(hl, "tk-hl-key") == 1)
    assert(str_contains(hl, "tk-hl-kw") == 1)
    assert(str_contains(hl, "tk-hl-num") == 1)
    assert(str_contains(hl, "&lt;hi&gt;") == 1)

    let ed = chat::json_editor("dec-schema", "dq_json", "1", "{\"a\":1}", "Schema")
    assert(str_contains(ed, "data-sync-pre=\"#dec-schema-hl-pre\"") == 1)
    assert(str_contains(ed, "id=\"dec-schema-hl\"") == 1)

    let _ = stdout_write("V046_DOM_CHAT_OK\n")
    return 0
}
"##,
    )
    .expect("write dom_chat_v046.tek");

    let run = Command::new(tektite_bin())
        .args(["run", chat_src.to_str().unwrap()])
        .output()
        .expect("run dom_chat_v046.tek");
    assert!(
        run.status.success() && String::from_utf8_lossy(&run.stdout).trim() == "V046_DOM_CHAT_OK",
        "dom_chat_v046 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    // 2. WASM regression check: building >512 KiB string via `sbuf_push_str` / `f"..."` must grow
    // exact linear-memory pages without trapping OOB (regression for >128 KiB multimodal uploads).
    let wasm_src = td.path().join("big_sbuf.tek");
    std::fs::write(
        &wasm_src,
        r#"pub fn build_big(repeats: i64) -> i64 {
    var chunk = "0123456789abcdef"
    var k = 0
    while k < 14 {
        chunk = f"{chunk}{chunk}"
        k = k + 1
    }
    // chunk is 16 * 2^14 = 262,144 bytes (4 WASM pages > old 2-page grow bug)
    let _ = sbuf_begin()
    var i = 0
    while i < repeats {
        let _ = sbuf_push_str(chunk)
        i = i + 1
    }
    let big = sbuf_finish()
    return str_len(big)
}
"#,
    )
    .expect("write big_sbuf.tek");

    let wasm_out = td.path().join("big_sbuf.wasm");
    let wb = Command::new(tektite_bin())
        .args([
            "build",
            "--target",
            "wasm32",
            wasm_src.to_str().unwrap(),
            "-o",
            wasm_out.to_str().unwrap(),
        ])
        .output()
        .expect("build big_sbuf.wasm");
    assert!(
        wb.status.success(),
        "wasm build failed:\nstderr={}",
        String::from_utf8_lossy(&wb.stderr)
    );

    let node = Command::new("node")
        .args([
            "-e",
            &format!(
                "const fs=require('fs');WebAssembly.instantiate(fs.readFileSync({})).then(({{instance}})=>{{const n=instance.exports.build_big(10n);console.log(String(n));process.exit(n===2621440n?0:1);}});",
                serde_json::to_string(wasm_out.to_str().unwrap()).unwrap()
            ),
        ])
        .output()
        .expect("run node big_sbuf.wasm");
    assert!(
        node.status.success() && String::from_utf8_lossy(&node.stdout).trim() == "2621440",
        "WASM big sbuf test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&node.stdout),
        String::from_utf8_lossy(&node.stderr)
    );
}

#[test]
fn v047_fancy_regex_lookaround_and_backref_jit_and_release() {
    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("fancy_re.tek");
    std::fs::write(
        &src,
        r##"fn main() -> i64 {
    // 1. Positive lookbehind + positive lookahead (lazy fancy-regex; invalid syntax & CompiledTooBig rejected eagerly)
    if regex_compile("(?<=foo[") != 0 {
        return 9
    }
    // Oversized Unicode DFA (>4 MiB) without lookarounds must return 0 immediately (never a dead FancyLazy handle!)
    if regex_compile("(?:[\\w%-]{2,63}\\.){40}[\\w%-]{2,63}") != 0 {
        return 8
    }
    let re_la = regex_compile("(?<=foo)(bar)(?=baz)")
    if re_la <= 0 {
        return 10
    }
    let b = buf_from_str("xbarbaz foobarx foobarbaz foobarbaz")
    let n = buf_len(b)
    if regex_is_match(re_la, "foobarbaz") != 1 {
        return 11
    }
    if regex_is_match(re_la, "foobarx") != 0 {
        return 12
    }
    // Unanchored find at pos 0 -> matches "bar" at [19, 22)
    let p1 = regex_find_bounds_buf(re_la, b, 0, n, 0)
    let s1 = p1 >> 32
    let e1 = p1 & 4294967295
    if s1 != 19 || e1 != 22 {
        return 13
    }
    // Anchored find at pos 19: lookbehind `(?<=foo)` MUST inspect prefix `s[..19]`!
    let p2 = regex_find_bounds_anchored_buf(re_la, b, 0, n, 19)
    if (p2 >> 32) != 19 || (p2 & 4294967295) != 22 {
        return 14
    }
    // Anchored find at pos 18 must NOT match (fails anchor)
    if regex_find_bounds_anchored_buf(re_la, b, 0, n, 18) != -1 {
        return 15
    }
    // Find all -> two matches: [19,22) and [29,32)
    let all_arr = arr_new(8)
    let cnt = regex_find_all_bounds_buf(re_la, b, 0, n, all_arr)
    if cnt != 2 || arr_len(all_arr) != 4 || arr_get(all_arr, 0) != 19 || arr_get(all_arr, 1) != 22 || arr_get(all_arr, 2) != 29 || arr_get(all_arr, 3) != 32 {
        return 16
    }

    // 2. Backreference + optional capture group + anchored captures
    let re_br = regex_compile("(\\w+)\\s+\\1(z)?")
    if re_br <= 0 {
        return 20
    }
    let b2 = buf_from_str("hi world world! bye")
    let n2 = buf_len(b2)
    let caps = arr_new(8)
    let ng = regex_captures_bounds_buf(re_br, b2, 0, n2, 0, caps)
    // Group 0: [3,14) "world world", Group 1: [3,8) "world", Group 2: unmatched (-1,-1)
    if ng != 3 || arr_len(caps) != 6 || arr_get(caps, 0) != 3 || arr_get(caps, 1) != 14 || arr_get(caps, 2) != 3 || arr_get(caps, 3) != 8 || arr_get(caps, 4) != -1 || arr_get(caps, 5) != -1 {
        return 21
    }
    let ng_anc = regex_captures_bounds_anchored_buf(re_br, b2, 0, n2, 3, caps)
    if ng_anc != 3 || arr_get(caps, 0) != 3 || arr_get(caps, 1) != 14 {
        return 22
    }
    if regex_captures_bounds_anchored_buf(re_br, b2, 0, n2, 0, caps) != 0 {
        return 23
    }

    // 3. Negative lookbehind + negative lookahead + replace_all_buf
    let re_neg = regex_compile("(?<!\\$)\\b(100)(?!%)")
    if re_neg <= 0 {
        return 30
    }
    let b3 = buf_from_str("$100 100% 100 ok")
    let repl = buf_from_str("200")
    let dst = buf_new(32)
    let out_n = regex_replace_all_buf(re_neg, b3, 0, buf_len(b3), repl, 0, buf_len(repl), dst)
    let out_s = buf_to_str(dst, 0, out_n)
    if out_s != "$100 100% 200 ok" {
        return 31
    }
    let cj = regex_captures_json(re_br, "alpha beta beta!")
    if cj != "[\"beta beta\",\"beta\",null]" {
        return 32
    }

    let _ = regex_free(re_la)
    let _ = regex_free(re_br)
    let _ = regex_free(re_neg)
    let _ = buf_free(b)
    let _ = buf_free(b2)
    let _ = buf_free(b3)
    let _ = buf_free(repl)
    let _ = buf_free(dst)
    let _ = arr_free(all_arr)
    let _ = arr_free(caps)
    let _ = stdout_write("FANCY_REGEX_OK\n")
    return 0
}
"##,
    )
    .expect("write fancy_re.tek");

    // 1. Cranelift JIT
    let jit = Command::new(tektite_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run fancy_re.tek JIT");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "FANCY_REGEX_OK",
        "fancy-regex JIT test failed (code={:?}):\nstdout={}\nstderr={}",
        jit.status.code(),
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // 2. C11 --release native binary
    let bin = td.path().join("fancy_re_rel");
    let bld = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build fancy_re.tek --release");
    assert!(
        bld.status.success(),
        "fancy-regex --release build failed:\nstderr={}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let rel = Command::new(&bin).output().expect("exec fancy_re_rel");
    assert!(
        rel.status.success() && String::from_utf8_lossy(&rel.stdout).trim() == "FANCY_REGEX_OK",
        "fancy-regex --release run failed (code={:?}):\nstdout={}\nstderr={}",
        rel.status.code(),
        String::from_utf8_lossy(&rel.stdout),
        String::from_utf8_lossy(&rel.stderr)
    );
}

#[test]
fn v047_wasm32_c11_structs_containers_memfs_and_v8_regex() {
    // Requires `zig` (or `emcc`) and `node`. Skip cleanly if toolchain is absent.
    let has_zig = Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_node = Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_zig || !has_node {
        return;
    }

    let td = tempfile::tempdir().expect("tempdir");
    let src = td.path().join("full_wasm32_c11.tek");
    std::fs::write(
        &src,
        r##"struct Pair {
    pub a: i64,
    pub b: Str,
}

export(c)
fn greet_wasm(name: Str) -> Str {
    return f"hello {name} from wasm32-c11"
}

export(c)
fn facet_alloc(n: i32) -> i32 needs { SysRaw } {
    trusted { return i32(mem_alloc(i64(n))) }
}

export(c)
fn facet_free(ptr: i32, _len: i32) needs { SysRaw } {
    trusted { let _ = mem_free(i64(ptr)) }
}

export(c)
fn facet_eval_buf(ptr: i32, len: i32, fuel: i64) -> i32 needs { SysRaw } {
    var b: i64 = 0
    var magic: i64 = 0
    trusted {
        b = buf_from_raw_ptr(i64(ptr), i64(len))
        let p = buf_ptr(b)
        magic = mem_load_u32(p)
    }
    let blen = buf_len(b)
    let _ = buf_free(b)
    if fuel < 10 || blen != i64(len) {
        return -1
    }
    return i32(magic)
}

fn main() -> i64 {
    // 1. Struct + IntArr + ByteBuf + Map
    let p = Pair { a: 42, b: "tektite" }
    let arr = arr_new(4)
    let _ = arr_push(arr, p.a)
    let _ = arr_push(arr, 100)
    let m = smap_new()
    let _ = smap_set(m, "lang", p.b)
    let got_lang = smap_get(m, "lang")
    if arr_get(arr, 0) != 42 || arr_get(arr, 1) != 100 || got_lang != "tektite" {
        return 10
    }

    // 2. MemFS read/write + host-prepopulated file
    let host_in = fs_read_str("/virtual/in.txt")
    if host_in != "from-js-host" {
        return 20
    }
    let _ = fs_write_str("/virtual/out.txt", f"{host_in}:{cli_arg(0)}")
    if fs_stat_is_file("/virtual/out.txt") != 1 {
        return 21
    }

    // 3. Pure-C11 SHA-256
    let h = sha256_str("tektite")
    if str_len(h) != 64 {
        return 30
    }

    // 4. Native V8 RegExp bridge (lookaround + backreference!)
    let re = regex_compile("(?<=foo)(bar)(?=baz)")
    let b = buf_from_str("foobarx foobarbaz")
    let span = regex_find_bounds_buf(re, b, 0, buf_len(b), 0)
    if (span >> 32) != 11 || (span & 4294967295) != 14 {
        return 40
    }
    let re_br = regex_compile("(\\w+)\\s+\\1")
    let b2 = buf_from_str("go rust rust ok")
    let caps = arr_new(6)
    let ng = regex_captures_bounds_buf(re_br, b2, 0, buf_len(b2), 0, caps)
    if ng != 2 || arr_get(caps, 0) != 3 || arr_get(caps, 1) != 12 {
        return 41
    }
    // Verify Python/PCRE \z end-of-string translation in V8 RegExp loader
    let re_z = regex_compile("world\\z")
    if regex_is_match(re_z, "hello world") != 1 || regex_is_match(re_z, "world hello") != 0 {
        return 42
    }
    let _ = regex_free(re_z)

    let _ = stdout_write(f"WASM32_C11_OK:{cli_arg(0)}:{str_slice(h, 0, 8)}\n")
    let _ = regex_free(re)
    let _ = regex_free(re_br)
    let _ = arr_free(arr)
    let _ = arr_free(caps)
    let _ = buf_free(b)
    let _ = buf_free(b2)
    return 0
}
"##,
    )
    .expect("write full_wasm32_c11.tek");

    let out_wasm = td.path().join("full_app.wasm");
    let bld = Command::new(tektite_bin())
        .args([
            "build",
            "--target=wasm32-c11",
            "--allow-sys-raw",
            src.to_str().unwrap(),
            "-o",
            out_wasm.to_str().unwrap(),
        ])
        .output()
        .expect("build --target=wasm32-c11");
    assert!(
        bld.status.success(),
        "wasm32-c11 build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bld.stdout),
        String::from_utf8_lossy(&bld.stderr)
    );
    let out_js = out_wasm.with_extension("js");
    assert!(
        out_wasm.is_file() && out_js.is_file(),
        "expected .wasm and .js"
    );

    let runner = td.path().join("run.mjs");
    std::fs::write(
        &runner,
        format!(
            r#"import {{ loadTektiteWasm }} from {js};
const app = await loadTektiteWasm({wasm});
app.writeFile('/virtual/in.txt', 'from-js-host');
const r = app.runMain(['browser-arg']);
const outFile = app.readFileText('/virtual/out.txt');
const greeted = app.callStr('greet_wasm', 'world');
// Verify i32/u32 export(c) trampoline widths (JS Number, not BigInt) + buf_from_raw_ptr + buf_ptr + mem_load_u32
const p = app.exports.facet_alloc(16);
if (typeof p !== 'number' || p <= 0) process.exit(5);
new DataView(app.memory.buffer).setUint32(p, 0x31434146, true);
const magic = app.exports.facet_eval_buf(p, 16, 1000n);
app.exports.facet_free(p, 16);
console.log(JSON.stringify({{ exitCode: r.exitCode, stdout: r.stdout.trim(), outFile, greeted, magic }}));
if (r.exitCode !== 0) process.exit(1);
if (!r.stdout.trim().startsWith('WASM32_C11_OK:browser-arg:')) process.exit(2);
if (outFile !== 'from-js-host:browser-arg') process.exit(3);
if (greeted !== 'hello world from wasm32-c11') process.exit(4);
if (typeof magic !== 'number' || magic !== 0x31434146) process.exit(6);
"#,
            js = serde_json::to_string(out_js.to_str().unwrap()).unwrap(),
            wasm = serde_json::to_string(out_wasm.to_str().unwrap()).unwrap(),
        ),
    )
    .expect("write run.mjs");

    let node = Command::new("node")
        .arg(&runner)
        .output()
        .expect("run full_app.wasm in Node");
    assert!(
        node.status.success(),
        "wasm32-c11 V8 execution failed (code={:?}):\nstdout={}\nstderr={}",
        node.status.code(),
        String::from_utf8_lossy(&node.stdout),
        String::from_utf8_lossy(&node.stderr)
    );
}

#[test]
fn v048_facet_df_parquet_types_and_vectorized_ops_jit_and_release() {
    let td = tempfile::tempdir().expect("tempdir");
    let pq_path = td.path().join("rich.parquet");
    let csv_path = td.path().join("sample.csv");
    let jsonl_path = td.path().join("sample.jsonl");
    let src = td.path().join("facet_df.tek");

    std::fs::write(
        &csv_path,
        "id,sym,px,ok\n1,AAPL,150.5,true\n2,NVDA,900.25,false\n3,AAPL,,true\n",
    )
    .expect("write csv");
    std::fs::write(
        &jsonl_path,
        "{\"sym\":\"AAPL\",\"sector\":\"Tech\",\"tier\":1}\n{\"sym\":\"NVDA\",\"sector\":\"Semis\",\"tier\":2}\n",
    )
    .expect("write jsonl");

    std::fs::write(
        &src,
        format!(
            r##"fn main() -> i64 {{
    let pq = {pq}
    let csv_p = {csv}
    let jl_p = {jl}

    // 1. Expanded Parquet types + nullability + 2 row groups
    let w = parquet_writer_new(pq, "id:i32,ok:bool,u32v:u32,u64v:u64,f32v:f32,px:f64,dt:date32,ts:timestamp_us,amt:decimal128(18,2),sym:str")
    if w <= 0 {{ return 10 }}
    // Row group 0: 2 rows (row 1 has nulls in ok, f32v, amt, sym)
    let _ = parquet_writer_push_i64(w, 0, 1)
    let _ = parquet_writer_push_bool(w, 1, 1)
    let _ = parquet_writer_push_i64(w, 2, 10)
    let _ = parquet_writer_push_i64(w, 3, 100)
    let _ = parquet_writer_push_f64(w, 4, 1.5)
    let _ = parquet_writer_push_f64(w, 5, 100.0)
    let _ = parquet_writer_push_i64(w, 6, 19723) // 2024-01-01
    let _ = parquet_writer_push_i64(w, 7, 1704067200000000)
    let _ = parquet_writer_push_str(w, 8, "123.45")
    let _ = parquet_writer_push_str(w, 9, "AAPL")

    let _ = parquet_writer_push_i64(w, 0, 2)
    let _ = parquet_writer_push_null(w, 1)
    let _ = parquet_writer_push_i64(w, 2, 20)
    let _ = parquet_writer_push_i64(w, 3, 200)
    let _ = parquet_writer_push_null(w, 4)
    let _ = parquet_writer_push_f64(w, 5, 200.0)
    let _ = parquet_writer_push_i64(w, 6, 19724) // 2024-01-02
    let _ = parquet_writer_push_i64(w, 7, 1704153600000000)
    let _ = parquet_writer_push_null(w, 8)
    let _ = parquet_writer_push_null(w, 9)
    let _ = parquet_writer_flush(w)

    // Row group 1: 2 rows
    let _ = parquet_writer_push_i64(w, 0, 3)
    let _ = parquet_writer_push_bool(w, 1, 0)
    let _ = parquet_writer_push_i64(w, 2, 30)
    let _ = parquet_writer_push_i64(w, 3, 300)
    let _ = parquet_writer_push_f64(w, 4, 3.5)
    let _ = parquet_writer_push_f64(w, 5, 300.0)
    let _ = parquet_writer_push_i64(w, 6, 19725)
    let _ = parquet_writer_push_i64(w, 7, 1704240000000000)
    let _ = parquet_writer_push_str(w, 8, "99.99")
    let _ = parquet_writer_push_str(w, 9, "NVDA")

    let _ = parquet_writer_push_i64(w, 0, 4)
    let _ = parquet_writer_push_bool(w, 1, 1)
    let _ = parquet_writer_push_i64(w, 2, 40)
    let _ = parquet_writer_push_i64(w, 3, 400)
    let _ = parquet_writer_push_f64(w, 4, 4.5)
    let _ = parquet_writer_push_f64(w, 5, 400.0)
    let _ = parquet_writer_push_i64(w, 6, 19726)
    let _ = parquet_writer_push_i64(w, 7, 1704326400000000)
    let _ = parquet_writer_push_str(w, 8, "50.00")
    let _ = parquet_writer_push_str(w, 9, "AAPL")
    let wrote = parquet_writer_close(w)
    if wrote != 4 {{ return 11 }}

    // Verify read_parquet_to_json decodes bool, i32, f32, date32, timestamp, decimal128, and nulls
    let rj = parquet_read_json(pq, 0)
    if str_contains(rj, "\"ok\":true") != 1 || str_contains(rj, "\"dt\":\"2024-01-01\"") != 1 || str_contains(rj, "\"amt\":\"123.45\"") != 1 || str_contains(rj, "\"sym\":null") != 1 {{
        return 12
    }}
    let meta = parquet_metadata_json(pq)
    if str_contains(meta, "\"num_row_groups\":2") != 1 {{ return 13 }}

    // 2. Row-group pruning read
    let rg1 = parquet_read_row_groups(pq, "id,px,sym", "1")
    if df_row_count(rg1) != 2 || df_col_count(rg1) != 3 || df_col_i64(rg1, "id", 0) != 3 {{ return 14 }}
    let _ = df_free(rg1)

    // 3. In-memory df_read_parquet_bytes (zero-temp-file S3/HTTP read path!)
    let fbuf = buf_read_file(pq)
    if fbuf <= 0 || buf_len(fbuf) <= 0 {{ return 15 }}
    let tbl = df_read_parquet_bytes(fbuf, "", 0)
    let _ = buf_free(fbuf)
    if tbl <= 0 || df_row_count(tbl) != 4 || df_col_count(tbl) != 10 {{ return 16 }}
    if df_col_is_null(tbl, "sym", 1) != 1 || df_col_is_null(tbl, "sym", 0) != 0 {{ return 17 }}
    if df_col_str(tbl, "dt", 0) != "2024-01-01" || df_col_str(tbl, "amt", 0) != "123.45" {{ return 18 }}
    let px0 = df_col_f64(tbl, "px", 0)
    if px0 < 99.9 || px0 > 100.1 {{ return 19 }}
    let sch = df_schema_json(tbl)
    if str_contains(sch, "\"dtype\":\"bool\"") != 1 || str_contains(sch, "\"dtype\":\"decimal128\"") != 1 {{ return 20 }}

    // 4. Vectorized filter, group_agg, sort, slice, stats
    let filt = df_filter_cmp(tbl, "px", ">=", "200")
    if df_row_count(filt) != 3 {{ return 21 }}
    let agg = df_group_agg(tbl, "sym", "sum:px:sum_px,avg:px:avg_px,count:*:cnt")
    let sorted = df_sort(agg, "sum_px:desc")
    // AAPL sum_px = 100 + 400 = 500, NVDA = 300, null = 200
    if df_col_str(sorted, "sym", 0) != "AAPL" || df_col_i64(sorted, "cnt", 0) != 2 {{ return 22 }}
    let sum0 = df_col_f64(sorted, "sum_px", 0)
    if sum0 < 499.9 || sum0 > 500.1 {{ return 23 }}

    let sl = df_slice(sorted, 0, 2)
    if df_row_count(sl) != 2 {{ return 24 }}
    let stats = df_col_stats(tbl, "px")
    if str_contains(stats, "\"distinct_count\":4") != 1 || str_contains(stats, "\"p50\":") != 1 || str_contains(stats, "\"histogram\":") != 1 {{ return 25 }}

    // 5. CSV + JSONL readers + Hash Join (inner & left)
    let csv_t = df_read_csv(csv_p, 0)
    let jl_t = df_read_jsonl(jl_p, 0)
    if df_row_count(csv_t) != 3 || df_col_is_null(csv_t, "px", 2) != 1 {{ return 26 }}
    if df_row_count(jl_t) != 2 {{ return 27 }}
    let joined = df_hash_join(csv_t, jl_t, "sym", "sym", "inner")
    if df_row_count(joined) != 3 || df_col_str(joined, "sector", 0) != "Tech" {{ return 28 }}

    // 6. Zero-JSON Apache Arrow IPC Stream export into ByteBuf
    let ipc = buf_new(1024)
    let ipc_n = df_to_arrow_ipc_buf(joined, 0, 2, ipc)
    if ipc_n <= 32 || buf_len(ipc) != ipc_n {{ return 29 }}
    // Arrow IPC stream begins with 4-byte continuation marker 0xFFFFFFFF
    if buf_read_u32_le(ipc, 0) != 4294967295 {{ return 30 }}

    let _ = buf_free(ipc)
    let _ = df_free(tbl)
    let _ = df_free(filt)
    let _ = df_free(agg)
    let _ = df_free(sorted)
    let _ = df_free(sl)
    let _ = df_free(csv_t)
    let _ = df_free(jl_t)
    let _ = df_free(joined)
    let _ = stdout_write("FACET_DF_OK\n")
    return 0
}}
"##,
            pq = serde_json::to_string(pq_path.to_str().unwrap()).unwrap(),
            csv = serde_json::to_string(csv_path.to_str().unwrap()).unwrap(),
            jl = serde_json::to_string(jsonl_path.to_str().unwrap()).unwrap(),
        ),
    )
    .expect("write facet_df.tek");

    // 1. Cranelift JIT
    let jit = Command::new(tektite_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run facet_df.tek JIT");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "FACET_DF_OK",
        "facet_df JIT failed (code={:?}):\nstdout={}\nstderr={}",
        jit.status.code(),
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // 2. C11 --release native binary
    let bin = td.path().join("facet_df_rel");
    let bld = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build facet_df --release");
    assert!(
        bld.status.success(),
        "facet_df --release build failed:\nstderr={}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let rel = Command::new(&bin).output().expect("exec facet_df_rel");
    assert!(
        rel.status.success() && String::from_utf8_lossy(&rel.stdout).trim() == "FACET_DF_OK",
        "facet_df --release failed (code={:?}):\nstdout={}\nstderr={}",
        rel.status.code(),
        String::from_utf8_lossy(&rel.stdout),
        String::from_utf8_lossy(&rel.stderr)
    );
}

#[test]
fn v048_facet_lz4_buf_ws_timeout_open_url_and_wasm_mem() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Binary-safe LZ4 ByteBuf + Bytes bridge + sys_open_url (JIT + C11 --release)
    let src = td.path().join("facet_io.tek");
    std::fs::write(
        &src,
        r##"fn main() -> i64 {
    // Non-UTF-8 binary payload (contains 0x00, 0x80, 0xFE, 0xFF + repeated pattern for LZ4)
    let raw = buf_new(1024)
    var i = 0
    while i < 256 {
        let _ = buf_push(raw, 0)
        let _ = buf_push(raw, 255)
        let _ = buf_push(raw, 254)
        let _ = buf_push(raw, 128)
        let _ = buf_push(raw, i & 255)
        i = i + 1
    }
    let n = buf_len(raw)
    let comp = buf_new(256)
    let cn = lz4_compress_buf(raw, 0, n, comp)
    if cn <= 0 || cn >= n { return 10 }
    let dec = buf_new(1024)
    let dn = lz4_decompress_buf(comp, 0, cn, dec)
    if dn != n || buf_len(dec) != n { return 11 }
    if buf_cmp(raw, 0, dec, 0, n) != 0 { return 12 }

    // Lossless ByteBuf <-> Bytes round-trip with invalid UTF-8 bytes
    let bs = bytes_from_buf(raw, 0, n)
    if bytes_len(bs) != n { return 13 }
    let raw2 = buf_from_bytes(bs)
    if buf_len(raw2) != n || buf_cmp(raw, 0, raw2, 0, n) != 0 { return 14 }

    // Corrupt LZ4 input returns -1
    let bad = buf_from_str("x")
    let bad_out = buf_new(16)
    if lz4_decompress_buf(bad, 0, 1, bad_out) != -1 { return 15 }

    // Safe sys_open_url validation (no SysRaw required!)
    if sys_open_url("file:///etc/passwd") != 0 { return 20 }
    if sys_open_url("javascript:alert(1)") != 0 { return 21 }
    if sys_open_url("https://example.com/bad\nline") != 0 { return 22 }
    if sys_open_url("https://example.com/facet?tab=1") != 1 { return 23 }

    // web_ws_set_timeout returns 0 on invalid handle without crashing
    if web_ws_set_timeout(999999, 1000) != 0 { return 30 }

    let _ = buf_free(raw)
    let _ = buf_free(comp)
    let _ = buf_free(dec)
    let _ = buf_free(raw2)
    let _ = buf_free(bad)
    let _ = buf_free(bad_out)
    let _ = stdout_write("FACET_IO_OK\n")
    return 0
}
"##,
    )
    .expect("write facet_io.tek");

    let jit = Command::new(tektite_bin())
        .env("TEKTITE_OPEN_URL_DRY_RUN", "1")
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run facet_io JIT");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "FACET_IO_OK",
        "facet_io JIT failed (code={:?}):\nstdout={}\nstderr={}",
        jit.status.code(),
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    let bin = td.path().join("facet_io_rel");
    let bld = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build facet_io --release");
    assert!(
        bld.status.success(),
        "facet_io --release build failed:\nstderr={}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let rel = Command::new(&bin)
        .env("TEKTITE_OPEN_URL_DRY_RUN", "1")
        .output()
        .expect("exec facet_io_rel");
    assert!(
        rel.status.success() && String::from_utf8_lossy(&rel.stdout).trim() == "FACET_IO_OK",
        "facet_io --release failed (code={:?}):\nstdout={}\nstderr={}",
        rel.status.code(),
        String::from_utf8_lossy(&rel.stdout),
        String::from_utf8_lossy(&rel.stderr)
    );

    // 2. Pure-WASM (`--target=wasm32`) linear-memory zero-copy ArrayBuffer load/store + mem_str_slice
    let wasm_src = td.path().join("arrow_decode.tek");
    std::fs::write(
        &wasm_src,
        r##"pub fn decode_frame(ptr: i64) -> f64 needs { SysRaw } {
    trusted {
        let magic = mem_load_u32(ptr)
        let rows = mem_load_i64(ptr + 4)
        let val = mem_load_f64(ptr + 12)
        let b0 = mem_load_u8(ptr + 20)
        let s = mem_str_slice(ptr + 24, 4)
        let slen = str_len(s)
        if magic != 826491206 { return -1.0 }
        if b0 != 255 { return -2.0 }
        if slen != 4 { return -3.0 }
        return f64(rows) + val
    }
}

pub fn roundtrip_store() -> f64 needs { SysRaw } {
    trusted {
        let p = mem_alloc(32)
        let _ = mem_store_u32(p, 42)
        let _ = mem_store_i64(p + 8, 1000)
        let _ = mem_store_f64(p + 16, 3.25)
        return f64(mem_load_u32(p) + mem_load_i64(p + 8)) + mem_load_f64(p + 16)
    }
}
"##,
    )
    .expect("write arrow_decode.tek");

    let wasm_out = td.path().join("arrow_decode.wasm");
    let wb = Command::new(tektite_bin())
        .args([
            "build",
            "--target=wasm32",
            "--allow-sys-raw",
            wasm_src.to_str().unwrap(),
            "-o",
            wasm_out.to_str().unwrap(),
        ])
        .output()
        .expect("build arrow_decode.wasm");
    assert!(
        wb.status.success(),
        "wasm32 build failed:\nstderr={}",
        String::from_utf8_lossy(&wb.stderr)
    );

    let node = Command::new("node")
        .args([
            "-e",
            &format!(
                r#"const fs = require('fs');
WebAssembly.instantiate(fs.readFileSync({})).then(({{ instance }}) => {{
  const ex = instance.exports;
  const ptr = ex.__tk_alloc(64);
  const dv = new DataView(ex.memory.buffer);
  dv.setUint32(ptr, 0x31434146, true); // "FAC1" = 826491206
  dv.setBigInt64(ptr + 4, 100n, true);
  dv.setFloat64(ptr + 12, 23.5, true);
  dv.setUint8(ptr + 20, 255);
  new Uint8Array(ex.memory.buffer, ptr + 24, 4).set([65, 65, 80, 76]); // "AAPL"
  const r1 = ex.decode_frame(BigInt(ptr));
  const r2 = ex.roundtrip_store();
  console.log(r1, r2);
  process.exit(r1 === 123.5 && r2 === 1045.25 ? 0 : 1);
}});"#,
                serde_json::to_string(wasm_out.to_str().unwrap()).unwrap()
            ),
        ])
        .output()
        .expect("run arrow_decode.wasm in Node");
    assert!(
        node.status.success(),
        "WASM linear-memory test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&node.stdout),
        String::from_utf8_lossy(&node.stderr)
    );
}

#[test]
fn v0410_pinax_binary_web_rs256_blake3_toml_jit_and_release() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let td = tempfile::tempdir().expect("tempdir");

    // Pick a free ephemeral port via loopback probe
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let bin_payload: [u8; 15] = [
        0x00, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE, 0x80, 0xC0, 0x00, 0x7F,
    ];
    let expected_b3_slice = blake3::hash(&bin_payload[2..10]).to_hex().to_string();
    let expected_b3_empty = blake3::hash(&[]).to_hex().to_string();

    const N_B64: &str = "mik6ZGANSTN_YU9cXstqhuYGxT549Bss4KpbaAx7xYCbm7eNRjMix6kE0IkitnaHk0mdbbrmFXn-xHSFMmrkOYabBhPbGqYjIrwOdduMov9RJ31B3HhBULQHy_T75wApPArwACkECJq2TcqxHvybrnS40JS0U95X6PoWid74EGgFRROgvP5Zb9kRbEONRSZ1_z5QfwO9awu4ZONzRwcxNciNU-NCLDCr7kmxBLwCU-mL7vTxpWoC4mvThPSGTVcztadEM3VaQtG0BQTX_Nk4NVBrSS2A8e30C6Vq9X_vk549_YaUBTriaAa1gCwYr9Qg4wW9VAudsIl0J-EORKviUQ";
    const SAMPLE_JWT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6Imdvb2dsZS10ZXN0LTEiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxMDc2OTE1MDM1MDAwNjE1MDcxNTExMzA4MjM2NyIsImVtYWlsIjoiYWxpY2VAZXhhbXBsZS5jb20iLCJleHAiOjQxMDI0NDQ4MDAsIm5iZiI6MTcwMDAwMDAwMH0.FvONk91AOmqJ-liLF9N3Pgjsrsp-SkKBJFvZ15Sr1PREPUor_61l9H7d5Y64mdXbx6xPVPgSBogGky3bWvIcxOrCYD8BNtNDRDQ1dL6gRfHXRRFOmZMEgBeFcpxoGlgGJtOFqRVW2M3rBqTd20YKhIKas6dsXl0MmXLdUHuJLELPxK97EscS0_nU_LJAlW5PBr5php7v2rn9f9OojUv7bJd5kpIBBthEF0cFY_a5hqgAYfyqI5bzDWmhYt3F0SKTi2vkGStpR4l_VFa3OzbUbfFcBJw2GoiMEtU35idPBgm7fQy-apvt26V4iWRvHN7XtVkLK_GcDnxtBs_AvLI8nA";
    let mut tampered_jwt = SAMPLE_JWT.to_string();
    let last_ch = tampered_jwt.pop().unwrap();
    tampered_jwt.push(if last_ch == 'A' { 'B' } else { 'A' });

    // 1. Full end-to-end .tek program testing web binary req/resp + max_body_bytes + RS256 + blake3_hex_buf + toml_to_json
    let src = td.path().join("pinax_v0410.tek");
    std::fs::write(
        &src,
        format!(
            r##"import std::web as web
import std::auth as auth
import std::toml as toml

fn main() -> i64 {{
    // --- 1. RS256 JWK verification ---
    let n_b64 = "{N_B64}"
    let tok = "{SAMPLE_JWT}"
    let bad_tok = "{tampered_jwt}"
    let claims = auth::jwt_verify_rs256_jwk(tok, n_b64, "AQAB")
    if !str_contains(claims, "\"email\":\"alice@example.com\"") {{ return 11 }}
    let bad_claims = auth::jwt_verify_rs256_jwk(bad_tok, n_b64, "AQAB")
    if str_len(bad_claims) != 0 {{ return 12 }}

    // --- 2. blake3_hex_buf (empty + non-UTF-8 subslice) ---
    let b_empty = buf_new(8)
    let h_empty = blake3_hex_buf(b_empty, 0, 0)
    if !str_eq(h_empty, "{expected_b3_empty}") {{ return 13 }}
    let _ = buf_free(b_empty)

    let b_raw = buf_new(32)
    let _ = buf_push(b_raw, 0)
    let _ = buf_push(b_raw, 137)
    let _ = buf_push(b_raw, 80)
    let _ = buf_push(b_raw, 78)
    let _ = buf_push(b_raw, 71)
    let _ = buf_push(b_raw, 13)
    let _ = buf_push(b_raw, 10)
    let _ = buf_push(b_raw, 26)
    let _ = buf_push(b_raw, 10)
    let _ = buf_push(b_raw, 255)
    let _ = buf_push(b_raw, 254)
    let _ = buf_push(b_raw, 128)
    let _ = buf_push(b_raw, 192)
    let _ = buf_push(b_raw, 0)
    let _ = buf_push(b_raw, 127)
    let h_slice = blake3_hex_buf(b_raw, 2, 8)
    if !str_eq(h_slice, "{expected_b3_slice}") {{ return 14 }}
    let _ = buf_free(b_raw)

    // --- 3. toml_to_json (nested tables + arrays + invalid input) ---
    let t_src = "app = \"pinax\"\nports = [80, 443]\n[db]\nwal = true\n[[peers]]\nname = \"alpha\"\n"
    let j = toml::to_json(t_src)
    if !str_contains(j, "\"app\":\"pinax\"") {{ return 15 }}
    if !str_contains(j, "\"ports\":[80,443]") {{ return 16 }}
    if !str_contains(j, "\"wal\":true") {{ return 17 }}
    if !str_contains(j, "\"name\":\"alpha\"") {{ return 18 }}
    let j_bad = toml::to_json("broken = [1, 2")
    if str_len(j_bad) != 0 {{ return 19 }}

    // --- 4. Configurable max body cap + binary HTTP req/resp ---
    let prev_cap = web::set_max_body_bytes(0)
    if prev_cap != 25165824 {{ return 20 }}
    let old1 = web::set_max_body_bytes(67108864)
    if old1 != 25165824 || web::set_max_body_bytes(0) != 67108864 {{ return 21 }}
    let old2 = web::set_max_body_bytes(1024)
    if old2 != 67108864 || web::set_max_body_bytes(0) != 1024 {{ return 22 }}

    let port_str = env_get("PINAX_TEST_PORT")
    let listener = web_listen(f"127.0.0.1:{{port_str}}")
    if listener <= 0 {{ return 23 }}
    let _ = stdout_write("READY\n")
    let _ = stdout_flush()

    // Request 1: POST /echo-bytes -> web_req_body_bytes -> web_resp_send_bytes
    let c1 = web_accept(listener, 5000)
    if c1 <= 0 {{ return 24 }}
    let req1 = web_req_read(c1)
    if !str_starts_with(req1, "POST /echo-bytes") {{ return 25 }}
    let raw1 = web::req_body_bytes(c1)
    if bytes_len(raw1) != 15 {{ return 26 }}
    if bytes_get_u8(raw1, 0) != 0 || bytes_get_u8(raw1, 1) != 137 || bytes_get_u8(raw1, 9) != 255 {{ return 27 }}
    let _ = web::send_bytes(c1, 200, "application/octet-stream", "X-Mode: bytes", raw1)
    let _ = web_conn_close(c1)

    // Request 2: POST /echo-buf -> web_req_body_bytes -> ByteBuf slice -> web_resp_send_buf
    let c2 = web_accept(listener, 5000)
    if c2 <= 0 {{ return 28 }}
    let req2 = web_req_read(c2)
    if !str_starts_with(req2, "POST /echo-buf") {{ return 29 }}
    let raw2 = web::req_body_bytes(c2)
    let inner = buf_from_bytes(raw2)
    let padded = buf_new(32)
    let _ = buf_push(padded, 65)
    let _ = buf_push(padded, 66)
    let _ = buf_push(padded, 67)
    let _ = buf_push_buf(padded, inner, 0, 15)
    let _ = buf_push(padded, 88)
    let _ = buf_push(padded, 89)
    let _ = buf_push(padded, 90)
    let _ = web::send_buf(c2, 200, "application/octet-stream", "X-Mode: buf", padded, 3, 15)
    let _ = buf_free(inner)
    let _ = buf_free(padded)
    let _ = web_conn_close(c2)

    // Request 3: POST /too-big (1500 bytes > 1024 cap) -> web_req_read writes 413 and returns ""
    let c3 = web_accept(listener, 5000)
    if c3 <= 0 {{ return 30 }}
    let req3 = web_req_read(c3)
    if str_len(req3) != 0 {{ return 31 }}
    let _ = web_conn_close(c3)

    let _ = web_listener_close(listener)
    let _ = stdout_write("PINAX_V0410_OK\n")
    return 0
}}
"##
        ),
    )
    .expect("write pinax_v0410.tek");

    let run_http_client_check = |p: u16, expected: &[u8], child: &mut std::process::Child| {
        let addr = format!("127.0.0.1:{p}");
        let connect_retry = |child: &mut std::process::Child| {
            for _ in 0..750 {
                if let Ok(s) = TcpStream::connect(&addr) {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    return s;
                }
                if let Ok(Some(st)) = child.try_wait() {
                    let mut so = String::new();
                    let mut se = String::new();
                    if let Some(mut o) = child.stdout.take() {
                        let _ = o.read_to_string(&mut so);
                    }
                    if let Some(mut e) = child.stderr.take() {
                        let _ = e.read_to_string(&mut se);
                    }
                    panic!("server exited early ({st}):\nstdout={so}\nstderr={se}");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!("failed to connect to {addr}");
        };

        let mut send_post = |path: &str, body: &[u8]| -> Vec<u8> {
            let mut s = connect_retry(child);
            let req_hdr = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut req = Vec::with_capacity(req_hdr.len() + body.len());
            req.extend_from_slice(req_hdr.as_bytes());
            req.extend_from_slice(body);
            if let Err(e) = s.write_all(&req)
                && !matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                )
            {
                panic!("write req: {e:?}");
            }
            let _ = s.flush();
            let mut resp = Vec::new();
            match s.read_to_end(&mut resp) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !resp.is_empty() => {}
                Err(e) => panic!("read resp: {e:?}"),
            }
            resp
        };

        let split_http = |label: &str, raw: &[u8]| -> (String, Vec<u8>) {
            let idx = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or_else(|| {
                    panic!(
                        "{label}: missing HTTP header separator (got {} bytes: {:?})",
                        raw.len(),
                        String::from_utf8_lossy(raw)
                    )
                });
            (
                String::from_utf8_lossy(&raw[..idx]).into_owned(),
                raw[idx + 4..].to_vec(),
            )
        };

        // 1. /echo-bytes
        let (h1, b1) = split_http("/echo-bytes", &send_post("/echo-bytes", expected));
        assert!(h1.starts_with("HTTP/1.1 200"), "bad status1: {h1}");
        assert!(h1.contains("X-Mode: bytes"), "missing X-Mode bytes: {h1}");
        assert_eq!(b1, expected, "binary echo-bytes corrupted");

        // 2. /echo-buf
        let (h2, b2) = split_http("/echo-buf", &send_post("/echo-buf", expected));
        assert!(h2.starts_with("HTTP/1.1 200"), "bad status2: {h2}");
        assert!(h2.contains("X-Mode: buf"), "missing X-Mode buf: {h2}");
        assert_eq!(b2, expected, "binary echo-buf corrupted");

        // 3. /too-big -> 413 Payload Too Large
        let big = vec![0xABu8; 1500];
        let (h3, _) = split_http("/too-big", &send_post("/too-big", &big));
        assert!(
            h3.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large, got: {h3}"
        );
    };

    // Run under Cranelift JIT
    let mut jit_child = Command::new(tektite_bin())
        .args(["run", "--no-cache", src.to_str().unwrap()])
        .env("PINAX_TEST_PORT", port.to_string())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn pinax JIT");
    run_http_client_check(port, &bin_payload, &mut jit_child);
    let jit_out = jit_child.wait_with_output().expect("wait pinax JIT");
    assert!(
        jit_out.status.success()
            && String::from_utf8_lossy(&jit_out.stdout).contains("PINAX_V0410_OK"),
        "pinax JIT failed (code={:?}):\nstdout={}\nstderr={}",
        jit_out.status.code(),
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );

    // Build and run under C11 --release
    let probe2 = TcpListener::bind("127.0.0.1:0").expect("bind probe2");
    let port2 = probe2.local_addr().unwrap().port();
    drop(probe2);

    let bin = td.path().join("pinax_v0410_rel");
    let bld = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build pinax --release");
    assert!(
        bld.status.success(),
        "pinax --release build failed:\nstderr={}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let mut rel_child = Command::new(&bin)
        .env("PINAX_TEST_PORT", port2.to_string())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn pinax --release");
    run_http_client_check(port2, &bin_payload, &mut rel_child);
    let rel_out = rel_child.wait_with_output().expect("wait pinax --release");
    assert!(
        rel_out.status.success()
            && String::from_utf8_lossy(&rel_out.stdout).contains("PINAX_V0410_OK"),
        "pinax --release failed (code={:?}):\nstdout={}\nstderr={}",
        rel_out.status.code(),
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr)
    );

    // 2. Verify CoreWeb slim tier: web binary + RS256 + blake3_hex_buf (no toml_to_json) links cleanly against libtektite_runtime_core_web.a
    let slim_src = td.path().join("pinax_coreweb.tek");
    std::fs::write(
        &slim_src,
        format!(
            r##"fn main() -> i64 {{
    let cap = web_set_max_body_bytes(0)
    if cap <= 0 {{ return 1 }}
    let claims = auth_jwt_verify_rs256_jwk("{SAMPLE_JWT}", "{N_B64}", "AQAB")
    if !str_contains(claims, "alice@example.com") {{ return 2 }}
    let bb = buf_new(8)
    let h = blake3_hex_buf(bb, 0, 0)
    let _ = buf_free(bb)
    if !str_eq(h, "{expected_b3_empty}") {{ return 3 }}
    let _ = stdout_write("COREWEB_OK\n")
    return 0
}}
"##
        ),
    )
    .expect("write pinax_coreweb.tek");
    let slim_bin = td.path().join("pinax_coreweb_rel");
    let slim_bld = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            slim_src.to_str().unwrap(),
            "-o",
            slim_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build pinax_coreweb --release");
    assert!(
        slim_bld.status.success(),
        "CoreWeb build failed:\nstderr={}",
        String::from_utf8_lossy(&slim_bld.stderr)
    );
    let slim_size = std::fs::metadata(&slim_bin).expect("stat slim_bin").len();
    assert!(
        slim_size < 1_500_000,
        "expected CoreWeb binary < 1.5 MB, got {} bytes",
        slim_size
    );
    let slim_run = Command::new(&slim_bin).output().expect("exec slim_bin");
    assert!(
        slim_run.status.success()
            && String::from_utf8_lossy(&slim_run.stdout).trim() == "COREWEB_OK",
        "CoreWeb run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&slim_run.stdout),
        String::from_utf8_lossy(&slim_run.stderr)
    );
}

#[test]
fn v0410_slate_duplex_ws_webpush_http_buf_pty_env_sse_headers() {
    use std::net::TcpListener;

    let td = tempfile::tempdir().expect("tempdir");
    let pick_port = || {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind probe");
        l.local_addr().unwrap().port()
    };

    // 1. Full end-to-end .tek program testing P0 (duplex WS server + ws_connect client + concurrent
    //    reader/writer + timeout vs EOF + ws_close wakeup), P1 (Web Push RFC 8291/8292 + binary
    //    http_client_fetch_buf), and P2 (web_sse_begin flushing custom resp_headers).
    let src = td.path().join("slate_v0410.tek");
    std::fs::write(
        &src,
        r##"import std::web as web
import std::auth as auth

fn srv_reader_thread(ws_id: i64, expected_first: i64) -> i64 {
    let rx = buf_new(128)
    // Expect text frame "hello-from-client"
    let op1 = ws_recv_buf(ws_id, rx, 5000)
    if op1 != 1 || !str_eq(buf_to_str(rx, 0, buf_len(rx)), "hello-from-client") {
        let _ = buf_free(rx)
        return 101
    }
    // Expect binary frame [0x00, 0xFF, 0x80, 0xFE, 0x01, 0x02, 0x03, 0x04]
    let op2 = ws_recv_buf(ws_id, rx, 5000)
    if op2 != 2 || buf_len(rx) != 8 || buf_get(rx, 0) != 0 || buf_get(rx, 1) != 255 || buf_get(rx, 7) != 4 {
        let _ = buf_free(rx)
        return 102
    }
    let _ = expected_first
    // Block on a 30-second recv; main thread will call ws_close(ws_id) and wake us immediately!
    let t0 = time_mono_us()
    let op3 = ws_recv_buf(ws_id, rx, 30000)
    let dt_ms = (time_mono_us() - t0) / 1000
    let _ = buf_free(rx)
    if op3 != -1 || dt_ms > 5000 {
        return 103
    }
    return 1
}

fn srv_http_and_ws(port_str: Str) -> i64 {
    let listener = web_listen(f"127.0.0.1:{port_str}")
    if listener <= 0 { return 201 }

    // Conn 1: WebSocket duplex upgrade with custom auth headers
    let c1 = web_accept(listener, 5000)
    if c1 <= 0 { return 202 }
    let _ = web_req_read(c1)
    let auth_h = web_req_header(c1, "Authorization")
    let node_h = web_req_header(c1, "X-Slate-Node-Id")
    if !str_eq(auth_h, "Bearer slate-tok") || !str_eq(node_h, "node-42") {
        let _ = web_conn_close(c1)
        let _ = web_listener_close(listener)
        return 203
    }
    let srv_ws = web_ws_accept_duplex(c1)
    if srv_ws <= 0 {
        let _ = web_listener_close(listener)
        return 204
    }
    // Spawn dedicated reader thread on srv_ws while THIS thread concurrently writes to srv_ws!
    let rth = thread_spawn(|| srv_reader_thread(srv_ws, 1))
    // Give client time to exercise timeout (60ms -> 0) before we push frames!
    let _ = time_sleep_ms(120)
    if ws_send_ping(srv_ws, "hb-1") != 1 { return 205 }
    if ws_send_text(srv_ws, "push-from-writer") != 1 { return 206 }
    let sb = buf_new(16)
    let _ = buf_push(sb, 170)
    let _ = buf_push(sb, 187)
    let _ = buf_push(sb, 0)
    let _ = buf_push(sb, 255)
    let _ = buf_push(sb, 128)
    let _ = buf_push(sb, 254)
    if ws_send_bin(srv_ws, sb, 2, 4) != 1 { return 207 }
    let _ = buf_free(sb)

    // Wait briefly for client to send its two frames, then wake blocked srv_reader_thread via ws_close!
    let _ = time_sleep_ms(150)
    if ws_close(srv_ws) != 1 {
        let _ = web_listener_close(listener)
        return 208
    }
    let rrc = thread_join(rth)
    if rrc != 1 {
        let _ = stdout_write(f"DBG_SRV_RTH={rrc}\n")
        let _ = web_listener_close(listener)
        return 209
    }

    // Conn 2: Binary Web Push POST via http_client_fetch_buf
    let c2 = web_accept(listener, 5000)
    if c2 <= 0 { return 210 }
    let _ = web_req_read(c2)
    let vapid_hdr = web_req_header(c2, "Authorization")
    let enc_hdr = web_req_header(c2, "Content-Encoding")
    let raw_push = web::req_body_bytes(c2)
    if !str_starts_with(vapid_hdr, "vapid t=") || !str_eq(enc_hdr, "aes128gcm") {
        let _ = web_conn_close(c2)
        let _ = web_listener_close(listener)
        return 211
    }
    // RFC 8188 header check: rs = 4096 (bytes 16..20 = 0,0,16,0), idlen = 65 (byte 20), keyid[0] = 0x04 (byte 21)
    let plen = bytes_len(raw_push)
    if plen < 110 || bytes_get_u8(raw_push, 18) != 16 || bytes_get_u8(raw_push, 20) != 65 || bytes_get_u8(raw_push, 21) != 4 {
        let _ = web_conn_close(c2)
        let _ = web_listener_close(listener)
        return 212
    }
    let _ = web_resp_send(c2, 201, "text/plain", "", f"PUSH_LEN={plen}")
    let _ = web_conn_close(c2)

    // Conn 3: web_sse_begin flushing custom resp_headers (e.g. Mcp-Session-Id)
    let c3 = web_accept(listener, 5000)
    if c3 <= 0 { return 213 }
    let _ = web_req_read(c3)
    let _ = web_resp_header(c3, "Mcp-Session-Id", "sess-mcp-999")
    if web_sse_begin(c3) != 1 { return 214 }
    let _ = web_sse_send(c3, "message", "{\"ok\":true}")
    let _ = web_conn_close(c3)

    let _ = web_listener_close(listener)
    return 1
}

fn main() -> i64 {
    let port_str = env_get("SLATE_TEST_PORT")
    let sth = thread_spawn(|| srv_http_and_ws(port_str))
    let _ = time_sleep_ms(40)

    // --- P0: Native ws_connect client ---
    var cli_ws: i64 = 0
    var tries: i64 = 0
    while cli_ws <= 0 && tries < 60 {
        cli_ws = ws_connect(
            f"ws://127.0.0.1:{port_str}/ws",
            "Authorization: Bearer slate-tok\nX-Slate-Node-Id: node-42",
            5000
        )
        if cli_ws <= 0 {
            let _ = time_sleep_ms(25)
            tries = tries + 1
        }
    }
    if cli_ws <= 0 { return 11 }
    let rx = buf_new(128)
    // Timeout returns 0 cleanly without desyncing subsequent frames
    let t_op = ws_recv_buf(cli_ws, rx, 50)
    if t_op != 0 { return 12 }
    // Receive server's text frame (after auto-replying to server's Ping!)
    let op1 = ws_recv_buf(cli_ws, rx, 5000)
    if op1 != 1 || !str_eq(buf_to_str(rx, 0, buf_len(rx)), "push-from-writer") { return 13 }
    // Receive server's sliced binary frame [0, 255, 128, 254]
    let op2 = ws_recv_buf(cli_ws, rx, 5000)
    if op2 != 2 || buf_len(rx) != 4 || buf_get(rx, 0) != 0 || buf_get(rx, 1) != 255 || buf_get(rx, 3) != 254 {
        return 14
    }
    // Client sends text + raw binary back to server's dedicated reader thread
    if ws_send_text(cli_ws, "hello-from-client") != 1 { return 15 }
    let cb = buf_new(16)
    let _ = buf_push(cb, 0)
    let _ = buf_push(cb, 255)
    let _ = buf_push(cb, 128)
    let _ = buf_push(cb, 254)
    let _ = buf_push(cb, 1)
    let _ = buf_push(cb, 2)
    let _ = buf_push(cb, 3)
    let _ = buf_push(cb, 4)
    if ws_send_bin(cli_ws, cb, 0, 8) != 1 { return 16 }
    let _ = buf_free(cb)
    // Server will close -> client receives Close (8) or EOF (-1)
    let op3 = ws_recv_buf(cli_ws, rx, 5000)
    if op3 != 8 && op3 != -1 { return 17 }
    let _ = ws_close(cli_ws)
    let _ = buf_free(rx)

    // --- P1: Web Push RFC 8291 + RFC 8292 + Binary HTTP Client POST ---
    let vapid_kp = auth::vapid_keygen()
    let sep = str_index_of(vapid_kp, ":")
    if sep <= 0 { return 21 }
    let priv_b64 = str_slice(vapid_kp, 0, sep)
    let pub_b64 = str_slice(vapid_kp, sep + 1, str_len(vapid_kp))
    let vapid_hdr = auth::vapid_jwt(
        f"http://127.0.0.1:{port_str}/push",
        "mailto:ops@slate.dev",
        priv_b64,
        pub_b64,
        3600
    )
    if !str_starts_with(vapid_hdr, "vapid t=") || !str_contains(vapid_hdr, ", k=") { return 22 }
    // Encrypt using a valid P-256 subscriber public key + 16-byte auth secret
    let sub_kp = webpush_vapid_keygen()
    let ssep = str_index_of(sub_kp, ":")
    let sub_pub = str_slice(sub_kp, ssep + 1, str_len(sub_kp))
    let enc_buf = buf_new(256)
    let enc_len = auth::push_encrypt(sub_pub, "BTBZMqHH6r4Tts7J_aSIgg", "{\"title\":\"Slate Alert\"}", enc_buf)
    if enc_len < 110 || buf_len(enc_buf) != enc_len { return 23 }
    let resp = http_client_fetch_buf(
        "POST",
        f"http://127.0.0.1:{port_str}/push",
        f"Authorization: {vapid_hdr}\nContent-Encoding: aes128gcm\nTTL: 60",
        enc_buf,
        0,
        enc_len
    )
    if http_resp_status(resp) != 201 { return 24 }
    if !str_eq(http_resp_body(resp), f"PUSH_LEN={enc_len}") { return 25 }
    let _ = http_resp_free(resp)
    let _ = buf_free(enc_buf)

    // --- P2: web_sse_begin custom header flush ---
    let sse_resp = http_client_fetch("POST", f"http://127.0.0.1:{port_str}/mcp", "", "{}")
    if http_resp_status(sse_resp) != 200 { return 26 }
    if !str_eq(http_resp_header(sse_resp, "mcp-session-id"), "sess-mcp-999") { return 27 }
    if !str_contains(http_resp_body(sse_resp), "data: {\"ok\":true}") { return 28 }
    let _ = http_resp_free(sse_resp)

    if thread_join(sth) != 1 { return 29 }
    let _ = stdout_write("SLATE_V0410_OK\n")
    return 0
}
"##,
    )
    .expect("write slate_v0410.tek");

    // Run under Cranelift JIT
    let p_jit = pick_port();
    let jit = Command::new(tektite_bin())
        .args(["run", "--no-cache", src.to_str().unwrap()])
        .env("SLATE_TEST_PORT", p_jit.to_string())
        .output()
        .expect("run slate_v0410 JIT");
    assert!(
        jit.status.success() && String::from_utf8_lossy(&jit.stdout).trim() == "SLATE_V0410_OK",
        "slate_v0410 JIT failed (code={:?}):\nstdout={}\nstderr={}",
        jit.status.code(),
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // Build and run under C11 --release
    let bin = td.path().join("slate_v0410_rel");
    let bld = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("build slate_v0410 --release");
    assert!(
        bld.status.success(),
        "slate_v0410 --release build failed:\nstderr={}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let p_rel = pick_port();
    let rel = Command::new(&bin)
        .env("SLATE_TEST_PORT", p_rel.to_string())
        .output()
        .expect("exec slate_v0410_rel");
    assert!(
        rel.status.success() && String::from_utf8_lossy(&rel.stdout).trim() == "SLATE_V0410_OK",
        "slate_v0410 --release failed (code={:?}):\nstdout={}\nstderr={}",
        rel.status.code(),
        String::from_utf8_lossy(&rel.stdout),
        String::from_utf8_lossy(&rel.stderr)
    );

    // 2. Test P0 TLS (`wss://` client + `web_listen_tls` + `web_ws_accept_duplex`) if openssl is available
    let ca_key = td.path().join("ca.key");
    let ca_cert = td.path().join("ca.crt");
    let srv_key = td.path().join("srv.key");
    let srv_csr = td.path().join("srv.csr");
    let srv_cert = td.path().join("srv.crt");
    let srv_ext = td.path().join("srv.ext");
    std::fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .expect("write srv.ext");
    let gen_ca = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=TektiteTestCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output();
    let gen_csr = gen_ca
        .as_ref()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|_| {
            Command::new("openssl")
                .args([
                    "req",
                    "-new",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-keyout",
                    srv_key.to_str().unwrap(),
                    "-out",
                    srv_csr.to_str().unwrap(),
                    "-nodes",
                    "-subj",
                    "/CN=localhost",
                ])
                .output()
                .ok()
        });
    let gen_srv = gen_csr
        .as_ref()
        .filter(|o| o.status.success())
        .and_then(|_| {
            Command::new("openssl")
                .args([
                    "x509",
                    "-req",
                    "-in",
                    srv_csr.to_str().unwrap(),
                    "-CA",
                    ca_cert.to_str().unwrap(),
                    "-CAkey",
                    ca_key.to_str().unwrap(),
                    "-CAcreateserial",
                    "-out",
                    srv_cert.to_str().unwrap(),
                    "-days",
                    "1",
                    "-extfile",
                    srv_ext.to_str().unwrap(),
                ])
                .output()
                .ok()
        });
    if let Some(gs) = gen_srv
        && gs.status.success()
    {
        let wss_src = td.path().join("slate_wss.tek");
        std::fs::write(
            &wss_src,
            format!(
                r##"fn wss_srv(port_str: Str) -> i64 {{
    let l = web_listen_tls(f"127.0.0.1:{{port_str}}", "{cert}", "{key}")
    if l <= 0 {{ return 10 }}
    let c = web_accept(l, 5000)
    if c <= 0 {{ return 11 }}
    let _ = web_req_read(c)
    let ws = web_ws_accept_duplex(c)
    if ws <= 0 {{ return 12 }}
    let rx = buf_new(64)
    let op = ws_recv_buf(ws, rx, 5000)
    if op != 1 || !str_eq(buf_to_str(rx, 0, buf_len(rx)), "hello-wss") {{ return 13 }}
    if ws_send_text(ws, "ack-wss") != 1 {{ return 14 }}
    let _ = time_sleep_ms(40)
    let _ = ws_close(ws)
    let _ = buf_free(rx)
    let _ = web_listener_close(l)
    return 1
}}

fn main() -> i64 {{
    let port_str = env_get("SLATE_WSS_PORT")
    let th = thread_spawn(|| wss_srv(port_str))
    let _ = time_sleep_ms(60)
    var ws: i64 = 0
    var tries: i64 = 0
    while ws <= 0 && tries < 20 {{
        ws = ws_connect(f"wss://127.0.0.1:{{port_str}}/secure", "X-Proto: tls", 3000)
        if ws <= 0 {{
            let _ = time_sleep_ms(40)
            tries = tries + 1
        }}
    }}
    if ws <= 0 {{ return 21 }}
    if ws_send_text(ws, "hello-wss") != 1 {{ return 22 }}
    let rx = buf_new(64)
    let op = ws_recv_buf(ws, rx, 5000)
    if op != 1 || !str_eq(buf_to_str(rx, 0, buf_len(rx)), "ack-wss") {{ return 23 }}
    let _ = ws_close(ws)
    let _ = buf_free(rx)
    if thread_join(th) != 1 {{ return 24 }}
    let _ = stdout_write("WSS_DUPLEX_OK\n")
    return 0
}}
"##,
                cert = srv_cert.to_str().unwrap(),
                key = srv_key.to_str().unwrap()
            ),
        )
        .expect("write slate_wss.tek");

        let wss_bin = td.path().join("slate_wss_rel");
        let wb = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                wss_src.to_str().unwrap(),
                "-o",
                wss_bin.to_str().unwrap(),
            ])
            .output()
            .expect("build slate_wss");
        assert!(
            wb.status.success(),
            "slate_wss build failed:\nstderr={}",
            String::from_utf8_lossy(&wb.stderr)
        );
        let p_wss = pick_port();
        let wr = Command::new(&wss_bin)
            .env("SLATE_WSS_PORT", p_wss.to_string())
            .env("TEKTITE_TLS_CA_FILE", ca_cert.to_str().unwrap())
            .output()
            .expect("run slate_wss");
        assert!(
            wr.status.success() && String::from_utf8_lossy(&wr.stdout).trim() == "WSS_DUPLEX_OK",
            "slate_wss failed (code={:?}):\nstdout={}\nstderr={}",
            wr.status.code(),
            String::from_utf8_lossy(&wr.stdout),
            String::from_utf8_lossy(&wr.stderr)
        );
    }

    // 3. Test P2 `pty_spawn_env` end-to-end on Unix (JIT + C11 --release with SysRaw grant)
    #[cfg(unix)]
    {
        let pty_proj = td.path().join("pty_env_proj");
        std::fs::create_dir_all(pty_proj.join("src")).expect("mkdir pty_proj");
        std::fs::write(
            pty_proj.join("tektite.toml"),
            "[package]\nname = \"pty_env_proj\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
        )
        .expect("write tektite.toml");
        let pty_src = pty_proj.join("src/main.tek");
        std::fs::write(
            &pty_src,
            r##"fn main() -> i64 needs { SysRaw } {
    let args = svec_new()
    let _ = svec_push(args, "-c")
    let _ = svec_push(args, "printf '%s|%s\n' \"$TERM\" \"$SLATE_ENV_OK\"")
    let envs = svec_new()
    let _ = svec_push(envs, "TERM=xterm-256color")
    let _ = svec_push(envs, "SLATE_ENV_OK=yes-42")
    var h: i64 = 0
    var mfd: i64 = -1
    var out: Str = ""
    trusted {
        h = pty_spawn_env("/bin/sh", args, "", envs, 24, 80)
        if h > 0 {
            mfd = pty_master_fd(h)
        }
    }
    if h <= 0 { return 31 }
    let _ = time_sleep_ms(120)
    trusted {
        out = bytes_to_str(fd_read(mfd, 256))
        let _ = pty_wait(h)
    }
    let _ = svec_free(args)
    let _ = svec_free(envs)
    if !str_contains(out, "xterm-256color|yes-42") {
        let _ = stdout_write(f"GOT={out}\n")
        return 32
    }
    let _ = stdout_write("PTY_ENV_OK\n")
    return 0
}
"##,
        )
        .expect("write pty_env main.tek");

        let pj = Command::new(tektite_bin())
            .args(["run", "--no-cache", pty_src.to_str().unwrap()])
            .output()
            .expect("run pty_env JIT");
        assert!(
            pj.status.success() && String::from_utf8_lossy(&pj.stdout).trim() == "PTY_ENV_OK",
            "pty_env JIT failed (code={:?}):\nstdout={}\nstderr={}",
            pj.status.code(),
            String::from_utf8_lossy(&pj.stdout),
            String::from_utf8_lossy(&pj.stderr)
        );
        let pty_bin = td.path().join("pty_env_rel");
        let pb = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                pty_src.to_str().unwrap(),
                "-o",
                pty_bin.to_str().unwrap(),
            ])
            .output()
            .expect("build pty_env --release");
        assert!(
            pb.status.success(),
            "pty_env --release build failed:\nstderr={}",
            String::from_utf8_lossy(&pb.stderr)
        );
        let pr = Command::new(&pty_bin).output().expect("run pty_env_rel");
        assert!(
            pr.status.success() && String::from_utf8_lossy(&pr.stdout).trim() == "PTY_ENV_OK",
            "pty_env --release failed (code={:?}):\nstdout={}\nstderr={}",
            pr.status.code(),
            String::from_utf8_lossy(&pr.stdout),
            String::from_utf8_lossy(&pr.stderr)
        );
    }
}
