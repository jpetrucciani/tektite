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
    let fmt1 = Command::new(tektite_bin())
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
    let jit_out = Command::new(tektite_bin())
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
    let prof_out = Command::new(tektite_bin())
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
    let bad_out = Command::new(tektite_bin())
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
    let fix_out = Command::new(tektite_bin())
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
    let reg_run = Command::new(tektite_bin())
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
    let ex60_lint = Command::new(tektite_bin())
        .args(["lint", "--deny-warnings", ex60.to_str().unwrap()])
        .output()
        .expect("lint ex60");
    assert!(
        ex60_lint.status.success(),
        "ex60 lint failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex60_lint.stdout),
        String::from_utf8_lossy(&ex60_lint.stderr)
    );
    let ex60_test = Command::new(tektite_bin())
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
    let ex61_lint = Command::new(tektite_bin())
        .args(["lint", "--deny-warnings", ex61.to_str().unwrap()])
        .output()
        .expect("lint ex61");
    assert!(
        ex61_lint.status.success(),
        "ex61 lint failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ex61_lint.stdout),
        String::from_utf8_lossy(&ex61_lint.stderr)
    );
    let ex61_test = Command::new(tektite_bin())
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
    let ex61_build = Command::new(tektite_bin())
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
    let jit_out = Command::new(tektite_bin())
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
    let build_out = Command::new(tektite_bin())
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

    let jit_out = Command::new(tektite_bin())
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
    let build_out = Command::new(tektite_bin())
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
        let lint = Command::new(tektite_bin())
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
        let test = Command::new(tektite_bin())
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
        let build = Command::new(tektite_bin())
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
    let lint_typo = Command::new(tektite_bin())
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
    let jit_out = Command::new(tektite_bin())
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
    let build_out = Command::new(tektite_bin())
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
