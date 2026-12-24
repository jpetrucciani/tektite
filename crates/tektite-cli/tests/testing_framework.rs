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
    let fmt_out = Command::new(tektite_bin())
        .current_dir(&proj)
        .args(["fmt", "--write", "."])
        .output()
        .expect("tektite fmt --write .");
    assert!(
        fmt_out.status.success(),
        "fmt failed:\n{}",
        String::from_utf8_lossy(&fmt_out.stderr)
    );
    let lint_out = Command::new(tektite_bin())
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
    let test_out = Command::new(tektite_bin())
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
    let build_out = Command::new(tektite_bin())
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
