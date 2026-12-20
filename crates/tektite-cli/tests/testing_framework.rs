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
