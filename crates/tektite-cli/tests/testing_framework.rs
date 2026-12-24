use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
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
    let out = Command::new(tektite_bin())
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
    let unit_out = Command::new(tektite_bin())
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

    let e2e_out = Command::new(tektite_bin())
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

    let out = Command::new(tektite_bin())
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
    let miss = Command::new(tektite_bin())
        .args(["test", file.to_str().expect("path"), "--json"])
        .output()
        .expect("miss");
    assert!(!miss.status.success());
    let mjson: Value = serde_json::from_slice(&miss.stdout).expect("json");
    assert_eq!(mjson["tests"][0]["failure"]["kind"], "assert_snapshot");

    // 2. `--update-snapshots` creates snapshot and passes.
    let upd = Command::new(tektite_bin())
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
    let pass = Command::new(tektite_bin())
        .args(["test", file.to_str().expect("path"), "--changed", "--json"])
        .output()
        .expect("pass");
    assert!(pass.status.success());

    // 4. Immediate rerun with `--changed` hits BLAKE3 cache!
    let cached = Command::new(tektite_bin())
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
    let mismatch = Command::new(tektite_bin())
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

    let created = Command::new(tektite_bin())
        .args(["new", proj.to_str().expect("proj")])
        .output()
        .expect("new");
    assert!(created.status.success());

    // Run project-wide auto-discovery from inside the newly scaffolded project!
    let tested = Command::new(tektite_bin())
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
        let out = Command::new(tektite_bin())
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
    let fmt_check_fail = Command::new(tektite_bin())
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

    let fmt_write = Command::new(tektite_bin())
        .current_dir(&proj)
        .args(["fmt", "--write", "."])
        .output()
        .expect("fmt --write .");
    assert!(
        fmt_write.status.success(),
        "fmt --write . failed: {}",
        String::from_utf8_lossy(&fmt_write.stderr)
    );

    let fmt_check_ok = Command::new(tektite_bin())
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
    let ext_test = Command::new(tektite_bin())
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
    let lint_clean = Command::new(tektite_bin())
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
    let lint_dirty = Command::new(tektite_bin())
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

    let chk_bad = Command::new(tektite_bin())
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

    let test_bad = Command::new(tektite_bin())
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

    let out = Command::new(tektite_bin())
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

    let out = Command::new(tektite_bin())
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
