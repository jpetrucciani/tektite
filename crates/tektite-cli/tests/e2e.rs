#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("root")
        .to_path_buf()
}

#[test]
fn examples_check_fmt_inspect_and_release_build() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    for ex in [
        "examples/01_cli_grep.tek",
        "examples/02_dataframe_parquet.tek",
        "examples/03_ffi_and_python.tek",
    ] {
        let ex_path = root.join(ex);
        let cache_file = tmp
            .path()
            .join(format!("{}.cas.json", ex.replace('/', "_")));

        // 1. Cold check
        let out = Command::new(&bin)
            .args([
                "check",
                &ex_path.display().to_string(),
                "--cache",
                &cache_file.display().to_string(),
            ])
            .output()
            .expect("tektite check");
        assert!(
            out.status.success(),
            "check failed on {ex}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // 2. Warm incremental check (< 50ms target!)
        let t0 = Instant::now();
        let out2 = Command::new(&bin)
            .args([
                "check",
                &ex_path.display().to_string(),
                "--cache",
                &cache_file.display().to_string(),
            ])
            .output()
            .expect("warm check");
        let warm_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(out2.status.success());
        assert!(warm_ms < 500.0, "warm check took too long ({warm_ms:.2}ms)");

        // 3. Release build
        let out_bin = tmp.path().join(ex.replace('/', "_").replace(".tek", ""));
        let build = Command::new(&bin)
            .args([
                "build",
                "--release",
                &ex_path.display().to_string(),
                "-o",
                &out_bin.display().to_string(),
            ])
            .output()
            .expect("tektite build --release");
        assert!(
            build.status.success(),
            "release build failed on {ex}:\n{}",
            String::from_utf8_lossy(&build.stderr)
        );
    }

    // Inspect DataFrame fusion on example 02
    let inspect = Command::new(&bin)
        .args([
            "inspect",
            "compute_vwap",
            &root
                .join("examples/02_dataframe_parquet.tek")
                .display()
                .to_string(),
            "--json",
        ])
        .output()
        .expect("tektite inspect");
    assert!(inspect.status.success());
    let val: serde_json::Value =
        serde_json::from_slice(&inspect.stdout).expect("valid inspect json");
    assert_eq!(val["dataframe_plans"][0]["morsel_size"], 2048);
    assert_eq!(val["dataframe_plans"][0]["uses_selection_vector"], true);

    // Inspect derive(Cli, Mcp) metadata on example 01
    let inspect_cli = Command::new(&bin)
        .args([
            "inspect",
            "Args",
            &root.join("examples/01_cli_grep.tek").display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect Args");
    assert!(inspect_cli.status.success());
    let cli_val: serde_json::Value =
        serde_json::from_slice(&inspect_cli.stdout).expect("valid json");
    assert_eq!(cli_val["derived"]["mcp_tool_schema"]["name"], "args");
}

#[test]
fn compile_fail_json_diagnostics_validate_against_spec_schema() {
    let bin = tektite_bin();
    let root = workspace_root();
    let schema_str =
        std::fs::read_to_string(root.join("spec/diagnostics.schema.json")).expect("read schema");
    let schema_json: serde_json::Value = serde_json::from_str(&schema_str).expect("parse schema");
    let validator = jsonschema::validator_for(&schema_json).expect("compile schema");

    let cases = [
        ("tests/compile-fail/mvs_aliasing.tek", "E0301", "ownership"),
        ("tests/compile-fail/linear_leak.tek", "E0401", "linearity"),
        ("tests/compile-fail/missing_effect.tek", "E0501", "effect"),
        (
            "tests/compile-fail/sys_raw_denied.tek",
            "E0601",
            "capability",
        ),
        (
            "tests/compile-fail/refinement_port.tek",
            "E0701",
            "refinement",
        ),
    ];

    let tmp = tempfile::tempdir().expect("tempdir");

    for (rel, expected_code, expected_cat) in cases {
        let path = root.join(rel);
        let cache = tmp.path().join(format!("{expected_code}.cas.json"));
        let out = Command::new(&bin)
            .args([
                "check",
                "--error-format=json",
                &path.display().to_string(),
                "--cache",
                &cache.display().to_string(),
            ])
            .output()
            .expect("check compile-fail");
        assert!(
            !out.status.success(),
            "expected failure on {rel}, but succeeded"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(
            !lines.is_empty(),
            "expected JSON diagnostic lines for {rel}"
        );

        let mut matched_expected = false;
        for line in lines {
            let val: serde_json::Value =
                serde_json::from_str(line).expect("diagnostic line must be valid json");
            assert!(
                validator.is_valid(&val),
                "JSON diagnostic failed schema validation for {rel}:\n{line}"
            );
            if val["code"] == expected_code && val["category"] == expected_cat {
                matched_expected = true;
            }
        }
        assert!(
            matched_expected,
            "expected code {expected_code}/{expected_cat} in {rel}, got:\n{stdout}"
        );
    }
}

#[test]
fn run_test_dst_bench_ffi_python_llvm_and_codegen_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Run core_features.tek -> fib(10) == 55 exit code
    let core_path = root.join("tests/compile-pass/core_features.tek");
    let run_out = Command::new(&bin)
        .args(["run", &core_path.display().to_string()])
        .output()
        .expect("tektite run");
    assert_eq!(run_out.status.code(), Some(55));

    // 2. Test + DST --seed=42
    let test_out = Command::new(&bin)
        .args([
            "test",
            "--dst",
            "--seed=42",
            &core_path.display().to_string(),
        ])
        .output()
        .expect("tektite test");
    assert!(
        test_out.status.success(),
        "test failed: {}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(test_stdout.contains("dst[seed=42]"));
    assert!(test_stdout.contains("test fibonacci_basic ... ok"));

    // 3. Bench --json on milestone_bench.tek
    let bench_out = Command::new(&bin)
        .args([
            "bench",
            "--json",
            "--iterations=2",
            &root
                .join("benches/milestone_bench.tek")
                .display()
                .to_string(),
        ])
        .output()
        .expect("tektite bench");
    assert!(bench_out.status.success());
    let bench_json: serde_json::Value =
        serde_json::from_slice(&bench_out.stdout).expect("valid bench json");
    assert_eq!(bench_json["benchmarks"].as_array().map(Vec::len), Some(2));

    // 4. Emit staticlib + .h + llvm-ir + python wheel for example 03
    let ex3 = root.join("examples/03_ffi_and_python.tek");
    let hdr = tmp.path().join("include/vol.h");
    let liba = tmp.path().join("libvol.a");
    let st = Command::new(&bin)
        .args([
            "build",
            "--release",
            "--emit=staticlib",
            "--header",
            &hdr.display().to_string(),
            "-o",
            &liba.display().to_string(),
            &ex3.display().to_string(),
        ])
        .status()
        .expect("staticlib build");
    assert!(st.success());
    assert!(hdr.exists());
    assert!(liba.exists());

    let ll = tmp.path().join("vol.ll");
    let st_ll = Command::new(&bin)
        .args([
            "build",
            "--release",
            "--emit=llvm-ir",
            "--target=x86_64-unknown-linux-musl",
            "-o",
            &ll.display().to_string(),
            &ex3.display().to_string(),
        ])
        .status()
        .expect("llvm-ir build");
    assert!(st_ll.success());
    let ll_text = std::fs::read_to_string(&ll).expect("read ll");
    assert!(ll_text.contains("target triple = \"x86_64-unknown-linux-musl\""));
    assert!(ll_text.contains("noalias readonly %param_0_ptr"));

    let py_dir = tmp.path().join("py_out");
    let st_py = Command::new(&bin)
        .args([
            "build",
            "--release",
            "--target=python",
            "--wheel",
            "-o",
            &py_dir.display().to_string(),
            &ex3.display().to_string(),
        ])
        .status()
        .expect("python wheel build");
    assert!(st_py.success());
    assert!(py_dir.join("tk_03_ffi_and_python.pyi").exists());
    assert!(py_dir.join("tk_03_ffi_and_python.abi3.so").exists());

    // 4b. Cross-target object builds via CLI for aarch64-linux-musl, aarch64-apple-darwin, x86_64-windows-msvc
    for (triple, ext) in [
        ("aarch64-unknown-linux-musl", "o"),
        ("aarch64-apple-darwin", "o"),
        ("x86_64-pc-windows-msvc", "obj"),
    ] {
        let out_obj = tmp.path().join(format!("cross_{triple}.{ext}"));
        let st_cross = Command::new(&bin)
            .args([
                "build",
                "--release",
                "--emit=obj",
                "--target",
                triple,
                "-o",
                &out_obj.display().to_string(),
                &ex3.display().to_string(),
            ])
            .status()
            .expect("cross build");
        assert!(st_cross.success(), "cross build failed for {triple}");
        assert!(out_obj.exists());
    }

    // 5. Declarative [codegen] SBE + Protobuf -> check generated `.tek`!
    let proj = tmp.path().join("gateway_proj");
    std::fs::create_dir_all(proj.join("schemas")).expect("mkdir");
    std::fs::write(
        proj.join("tektite.toml"),
        r#"
[package]
name = "gateway"
version = "0.1.0"

[[codegen]]
generator = "tektite-sbe"
inputs = ["schemas/mdp3.xml"]
output = "gen/mdp3.tek"
"#,
    )
    .expect("write manifest");
    std::fs::write(
        proj.join("schemas/mdp3.xml"),
        r#"<sbe:message name="MdpHeader" id="1">
  <field name="block_length" id="1" type="uint16"/>
  <field name="template_id" id="2" type="uint16"/>
</sbe:message>"#,
    )
    .expect("write sbe");

    let cg = Command::new(&bin)
        .args(["codegen", &proj.display().to_string(), "--json"])
        .output()
        .expect("tektite codegen");
    assert!(cg.status.success());
    let gen_tk = proj.join("gen/mdp3.tek");
    assert!(gen_tk.exists());
    let chk_gen = Command::new(&bin)
        .args(["check", &gen_tk.display().to_string()])
        .status()
        .expect("check generated sbe tk");
    assert!(chk_gen.success());

    // 6. All std/*.tek files parse & check cleanly
    for entry in std::fs::read_dir(root.join("std")).expect("read std/") {
        let p = entry.expect("dir entry").path();
        if p.extension().and_then(|s| s.to_str()) == Some("tek") {
            let std_cache = tmp.path().join(format!(
                "std_{}.cas.json",
                p.file_stem().unwrap().to_string_lossy()
            ));
            let mut cmd = Command::new(&bin);
            cmd.args([
                "check",
                &p.display().to_string(),
                "--cache",
                &std_cache.display().to_string(),
            ]);
            if matches!(
                p.file_stem().and_then(|s| s.to_str()),
                Some("jit" | "sys_raw" | "dl")
            ) {
                cmd.arg("--allow-sys-raw");
            }
            let st = cmd.status().expect("check std");
            assert!(st.success(), "std file {} failed check", p.display());
        }
    }
}

#[test]
fn cli_grep_live_execution_completions_mcp_and_assert_failures() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = tektite_bin();
    let root = workspace_root();
    let ex1 = root.join("examples/01_cli_grep.tek");
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Live parallel mmap grep using Cranelift-compiled `count_matches`!
    std::fs::write(
        tmp.path().join("a.txt"),
        "tektite is fast\ntektite is safe\n",
    )
    .expect("write a");
    std::fs::write(tmp.path().join("b.txt"), "no match here\n").expect("write b");
    let grep_out = Command::new(&bin)
        .args([
            "run",
            &ex1.display().to_string(),
            "--",
            "tektite",
            &tmp.path().display().to_string(),
        ])
        .output()
        .expect("run 01_cli_grep");
    assert!(grep_out.status.success());
    let grep_stdout = String::from_utf8_lossy(&grep_out.stdout);
    assert!(
        grep_stdout.contains("a.txt: 2"),
        "expected a.txt: 2, got:\n{grep_stdout}"
    );
    assert!(!grep_stdout.contains("b.txt"));

    // 2. Derived `--help` and `--completions=bash`
    let help_out = Command::new(&bin)
        .args(["run", &ex1.display().to_string(), "--", "--help"])
        .output()
        .expect("run --help");
    assert!(help_out.status.success());
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("--pattern"));

    let comp_out = Command::new(&bin)
        .args([
            "run",
            &ex1.display().to_string(),
            "--",
            "--completions=bash",
        ])
        .output()
        .expect("run --completions=bash");
    assert!(comp_out.status.success());
    assert!(String::from_utf8_lossy(&comp_out.stdout).contains("compgen"));

    // 3. Derived `--mcp-serve` JSON-RPC 2.0 over stdio
    let mut mcp_child = Command::new(&bin)
        .args(["run", &ex1.display().to_string(), "--", "--mcp-serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn --mcp-serve");
    {
        let stdin = mcp_child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}}"
        )
        .expect("write rpc");
    }
    let mcp_out = mcp_child.wait_with_output().expect("wait mcp");
    assert!(mcp_out.status.success());
    let mcp_json: serde_json::Value =
        serde_json::from_slice(&mcp_out.stdout).expect("valid mcp json");
    assert_eq!(mcp_json["id"], 7);
    assert_eq!(mcp_json["result"]["tools"][0]["name"], "01_cli_grep");

    // 4. `tektite test` catches real failing `assert_eq` AND passes DST tests deterministically!
    let failing_test = tmp.path().join("fail_test.tek");
    std::fs::write(
        &failing_test,
        r#"
test "should_fail" {
    assert_eq(2 + 2, 5)
}
"#,
    )
    .expect("write fail_test");
    let fail_out = Command::new(&bin)
        .args(["test", &failing_test.display().to_string()])
        .output()
        .expect("run failing test");
    assert!(
        !fail_out.status.success(),
        "failing assert_eq must fail tektite test"
    );
    assert!(String::from_utf8_lossy(&fail_out.stdout).contains("FAILED"));

    let dst_test = tmp.path().join("dst_test.tek");
    std::fs::write(
        &dst_test,
        r#"
test "dst_clock_and_rand" {
    let t0 = Clock.now_ns()
    Clock.sleep_ns(1000)
    let t1 = Clock.now_ns()
    assert(t1 > t0)
    let r = Rand.next_u64()
    assert(r != 0)
}
"#,
    )
    .expect("write dst_test");
    let dst_out1 = Command::new(&bin)
        .args([
            "test",
            "--dst",
            "--seed=42",
            &dst_test.display().to_string(),
        ])
        .output()
        .expect("dst 1");
    let dst_out2 = Command::new(&bin)
        .args([
            "test",
            "--dst",
            "--seed=42",
            &dst_test.display().to_string(),
        ])
        .output()
        .expect("dst 2");
    assert!(dst_out1.status.success());
    assert!(dst_out2.status.success());
    let s1 = String::from_utf8_lossy(&dst_out1.stdout);
    let s2 = String::from_utf8_lossy(&dst_out2.stdout);
    let l1 = s1
        .lines()
        .find(|l| l.starts_with("dst[seed=42]"))
        .expect("dst line 1");
    let l2 = s2
        .lines()
        .find(|l| l.starts_with("dst[seed=42]"))
        .expect("dst line 2");
    assert_eq!(l1, l2);
}

#[test]
fn sqlite_webserver_parquet_edit_and_sqlite_cli_examples_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Check all 3 new examples parse & typecheck cleanly (verifying Db effect + SqliteDb linearity!)
    for ex in [
        "examples/04_sqlite_webserver.tek",
        "examples/05_parquet_edit.tek",
        "examples/06_sqlite_cli.tek",
    ] {
        let p = root.join(ex);
        let cache = tmp.path().join(format!("{}.cas", ex.replace('/', "_")));
        let out = Command::new(&bin)
            .args([
                "check",
                &p.display().to_string(),
                "--cache",
                &cache.display().to_string(),
            ])
            .output()
            .expect("check new example");
        assert!(
            out.status.success(),
            "check failed on {ex}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Run 05_parquet_edit.tek: generate -> filter + edit px/qty/symbol -> write new ZSTD Parquet
    let ex_pq = root.join("examples/05_parquet_edit.tek");
    let in_pq = tmp.path().join("in.parquet");
    let out_pq = tmp.path().join("out.parquet");
    let gen_out = Command::new(&bin)
        .args([
            "run",
            &ex_pq.display().to_string(),
            "--",
            "--generate-rows=5000",
            &format!("--output={}", in_pq.display()),
        ])
        .output()
        .expect("gen parquet");
    assert!(gen_out.status.success());

    let edit = Command::new(&bin)
        .args([
            "run",
            &ex_pq.display().to_string(),
            "--",
            &format!("--input={}", in_pq.display()),
            &format!("--output={}", out_pq.display()),
            "--min-px=100.0",
            "--px-mult=1.1",
            "--qty-add=5",
            "--rename-from=AAPL",
            "--rename-to=AAPL.US",
            "--compression=zstd",
        ])
        .output()
        .expect("edit parquet");
    assert!(
        edit.status.success(),
        "parquet edit failed: {}",
        String::from_utf8_lossy(&edit.stderr)
    );
    let rep: serde_json::Value =
        serde_json::from_slice(&edit.stdout).expect("valid parquet edit json");
    assert_eq!(rep["rows_in"], 5000);
    assert!(rep["rows_out"].as_u64().unwrap_or(0) > 0);
    assert!(out_pq.exists());

    // 3. Run 06_sqlite_cli.tek: seed 250 rows -> stats -> export SQLite directly to Parquet!
    let ex_sq = root.join("examples/06_sqlite_cli.tek");
    let db_path = tmp.path().join("items.sqlite");
    let exported_pq = tmp.path().join("exported.parquet");
    let sq_out = Command::new(&bin)
        .args([
            "run",
            &ex_sq.display().to_string(),
            "--",
            &format!("--db={}", db_path.display()),
            "--seed=250",
            "--stats",
            &format!("--export-parquet={}", exported_pq.display()),
        ])
        .output()
        .expect("run sqlite cli");
    assert!(
        sq_out.status.success(),
        "sqlite cli failed: {}",
        String::from_utf8_lossy(&sq_out.stderr)
    );
    let sq_json: serde_json::Value =
        serde_json::from_slice(&sq_out.stdout).expect("valid sqlite cli json");
    assert_eq!(sq_json["seeded"], 250);
    assert_eq!(sq_json["exported_rows"], 250);
    assert_eq!(sq_json["stats"]["item_count"], 250);
    assert!(exported_pq.exists());
}

#[test]
fn transparent_schemas_and_five_new_benchmark_apps_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Transparent compilation of SBE (.xml), Protobuf (.proto), FlatBuffers (.fbs), OpenAPI (.json) -> .tek
    for (rel, must_contain) in [
        ("examples/schemas/mdp3.xml", "pub bitstruct SbeQuoteFrame"),
        ("examples/schemas/orders.proto", "pub struct NewOrder"),
        ("examples/schemas/market_tick.fbs", "pub bitstruct FlatTick"),
        ("examples/schemas/api.openapi.json", "pub struct OrderDto"),
    ] {
        let out_tk = tmp.path().join(format!("{}.tek", rel.replace('/', "_")));
        let st = Command::new(&bin)
            .args([
                "schema",
                &root.join(rel).display().to_string(),
                "-o",
                &out_tk.display().to_string(),
            ])
            .status()
            .expect("tektite schema");
        assert!(st.success(), "schema compile failed for {rel}");
        let generated = std::fs::read_to_string(&out_tk).expect("read generated tk");
        assert!(
            generated.contains(must_contain),
            "generated {rel} missing `{must_contain}`:\n{generated}"
        );
        // Every generated `.tek` module must pass `tektite check` cleanly!
        let chk = Command::new(&bin)
            .args([
                "check",
                &out_tk.display().to_string(),
                "--cache",
                &tmp.path()
                    .join(format!("{}.cas", rel.replace('/', "_")))
                    .display()
                    .to_string(),
            ])
            .status()
            .expect("check generated schema tk");
        assert!(chk.success(), "generated schema {rel} failed tektite check");
    }

    // 2. `examples/07_sbe_decoder.tek` uses `//! schema: schemas/mdp3.xml` transparently!
    // Verify `tektite check` & `tektite inspect decode_template_id --json` see `SbeQuoteFrame` (32 bytes) & elide bounds!
    let ex7 = root.join("examples/07_sbe_decoder.tek");
    let insp = Command::new(&bin)
        .args([
            "inspect",
            "SbeQuoteFrame",
            &ex7.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect SbeQuoteFrame");
    assert!(
        insp.status.success(),
        "inspect transparent SbeQuoteFrame failed: {}",
        String::from_utf8_lossy(&insp.stderr)
    );
    let bs_json: serde_json::Value = serde_json::from_slice(&insp.stdout).expect("json");
    assert_eq!(bs_json["layout"]["size_bytes"], 32);

    let insp_fn = Command::new(&bin)
        .args([
            "inspect",
            "decode_template_id",
            &ex7.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect decode_template_id");
    assert!(insp_fn.status.success());
    let fn_json: serde_json::Value = serde_json::from_slice(&insp_fn.stdout).expect("json");
    assert_eq!(fn_json["bounds_checks_elided"], 1);

    // 3. Check all 5 new example apps (`07` through `11`)
    for ex in [
        "examples/07_sbe_decoder.tek",
        "examples/08_log_etl.tek",
        "examples/09_reverse_proxy.tek",
        "examples/10_sqlite_parquet_join.tek",
        "examples/11_startup_script.tek",
    ] {
        let chk = Command::new(&bin)
            .args([
                "check",
                &root.join(ex).display().to_string(),
                "--cache",
                &tmp.path()
                    .join(format!("{}.cas", ex.replace('/', "_")))
                    .display()
                    .to_string(),
            ])
            .output()
            .expect("check example");
        assert!(
            chk.status.success(),
            "check failed on {ex}:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
    }

    // 4. Smoke run SBE decoder, Log ETL, Join Sync, and Startup Script
    let sbe_bin = tmp.path().join("test.sbe");
    assert!(
        Command::new(&bin)
            .args([
                "run",
                &ex7.display().to_string(),
                "--",
                &format!("--input={}", sbe_bin.display()),
                "--generate-frames=1000",
            ])
            .status()
            .expect("gen sbe")
            .success()
    );
    let dec = Command::new(&bin)
        .args([
            "run",
            &ex7.display().to_string(),
            "--",
            &format!("--input={}", sbe_bin.display()),
        ])
        .output()
        .expect("decode sbe");
    assert!(dec.status.success());
    let dec_j: serde_json::Value = serde_json::from_slice(&dec.stdout).expect("sbe json");
    assert_eq!(dec_j["frames_decoded"], 1000);

    let ex8 = root.join("examples/08_log_etl.tek");
    let log_zst = tmp.path().join("logs.jsonl.zst");
    let log_pq = tmp.path().join("logs.parquet");
    assert!(
        Command::new(&bin)
            .args([
                "run",
                &ex8.display().to_string(),
                "--",
                "--generate-rows=500",
                &format!("--output={}", log_zst.display()),
            ])
            .status()
            .expect("gen logs")
            .success()
    );
    let etl = Command::new(&bin)
        .args([
            "run",
            &ex8.display().to_string(),
            "--",
            &format!("--input={}", log_zst.display()),
            &format!("--output={}", log_pq.display()),
            "--min-status=200",
            "--path-regex=^/api/",
        ])
        .output()
        .expect("run etl");
    assert!(etl.status.success());
    assert!(log_pq.exists());

    // 5. Startup script returns sum_{i=1..=10} i^2 = 385 (385 % 256 = 129)
    let st11 = Command::new(&bin)
        .args([
            "run",
            &root
                .join("examples/11_startup_script.tek")
                .display()
                .to_string(),
        ])
        .status()
        .expect("run 11");
    assert_eq!(st11.code(), Some(129));
}

#[test]
fn remote_api_cli_and_fleshed_out_examples_tests_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Every fleshed-out example (`04`..`17`) must pass both `tektite check` and `tektite test`
    for ex in [
        "examples/04_sqlite_webserver.tek",
        "examples/05_parquet_edit.tek",
        "examples/06_sqlite_cli.tek",
        "examples/07_sbe_decoder.tek",
        "examples/08_log_etl.tek",
        "examples/09_reverse_proxy.tek",
        "examples/10_sqlite_parquet_join.tek",
        "examples/11_startup_script.tek",
        "examples/12_remote_api_cli.tek",
        "examples/13_proto_order_router.tek",
        "examples/14_flatbuf_tick_engine.tek",
        "examples/15_network_packet_parser.tek",
        "examples/16_dst_consensus_sim.tek",
        "examples/17_mvs_matrix_ops.tek",
    ] {
        let p = root.join(ex);
        let cas = tmp.path().join(format!("{}.cas", ex.replace('/', "_")));
        let chk = Command::new(&bin)
            .args([
                "check",
                &p.display().to_string(),
                "--cache",
                &cas.display().to_string(),
            ])
            .output()
            .expect("check");
        assert!(
            chk.status.success(),
            "check failed on {ex}:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
        let tst = Command::new(&bin)
            .args(["test", &p.display().to_string()])
            .output()
            .expect("test");
        assert!(
            tst.status.success(),
            "tektite test failed on {ex}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&tst.stdout),
            String::from_utf8_lossy(&tst.stderr)
        );
    }

    // 1b. Inspect `15_network_packet_parser.tek` to prove big-endian bitstruct sizes & bounds elision
    let ex15 = root.join("examples/15_network_packet_parser.tek");
    for (sym, expected_bytes) in [("Ipv4Header", 20), ("UdpHeader", 8)] {
        let out = Command::new(&bin)
            .args(["inspect", sym, &ex15.display().to_string(), "--json"])
            .output()
            .expect("inspect bitstruct");
        assert!(out.status.success());
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect json");
        assert_eq!(j["layout"]["size_bytes"], expected_bytes);
    }
    for fn_name in ["ipv4_protocol", "udp_dst_port"] {
        let out = Command::new(&bin)
            .args(["inspect", fn_name, &ex15.display().to_string(), "--json"])
            .output()
            .expect("inspect fn");
        assert!(out.status.success());
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).expect("inspect fn json");
        assert_eq!(j["bounds_checks_elided"], 1);
    }

    // 1c. Build & directly execute standalone native release binaries (`tektite build --release`)
    let native_cases = [
        ("examples/13_proto_order_router.tek", 103),
        ("examples/14_flatbuf_tick_engine.tek", 94),
        ("examples/15_network_packet_parser.tek", 8),
        ("examples/16_dst_consensus_sim.tek", 10),
        ("examples/17_mvs_matrix_ops.tek", 107),
    ];
    for (idx, (ex, expected_rc)) in native_cases.iter().enumerate() {
        let out_bin = tmp.path().join(format!("native_ex_{idx}"));
        let bld = Command::new(&bin)
            .args([
                "build",
                "--release",
                &root.join(ex).display().to_string(),
                "-o",
                &out_bin.display().to_string(),
            ])
            .output()
            .expect("build release");
        assert!(
            bld.status.success(),
            "build --release failed on {ex}: {}",
            String::from_utf8_lossy(&bld.stderr)
        );
        let run_st = Command::new(&out_bin).status().expect("exec native bin");
        assert_eq!(
            run_st.code(),
            Some(*expected_rc),
            "standalone native binary for {ex} returned unexpected exit code"
        );
    }

    // 1d. DST determinism check on `16_dst_consensus_sim.tek`
    let dst16 = Command::new(&bin)
        .args([
            "test",
            "--dst",
            "--seed=42",
            &root
                .join("examples/16_dst_consensus_sim.tek")
                .display()
                .to_string(),
        ])
        .output()
        .expect("dst 16");
    assert!(dst16.status.success());

    // 2. Live end-to-end execution of `examples/12_remote_api_cli.tek` against a local JSON API server
    let db = tmp.path().join("remote_api_test.sqlite");
    let srv = tektite_runtime::http_server::spawn_server("127.0.0.1:0", &db).expect("spawn api");
    let ex12 = root.join("examples/12_remote_api_cli.tek");
    let base = format!("http://{}", srv.addr);

    // POST an item via the Tektite remote API CLI
    let post = Command::new(&bin)
        .args([
            "run",
            &ex12.display().to_string(),
            "--",
            &format!("--base-url={base}"),
            "--path=/api/v1/items",
            "--method=POST",
            r#"--body={"name":"widget","qty":3,"price":12.5}"#,
            "--field=name",
        ])
        .output()
        .expect("post remote api");
    assert!(
        post.status.success(),
        "remote api POST failed: {}",
        String::from_utf8_lossy(&post.stderr)
    );
    let post_j: serde_json::Value = serde_json::from_slice(&post.stdout).expect("post json");
    assert_eq!(post_j["status"], 201);
    assert_eq!(post_j["extracted"], "widget");

    // GET stats and extract `item_count`
    let get = Command::new(&bin)
        .args([
            "run",
            &ex12.display().to_string(),
            "--",
            &format!("--base-url={base}"),
            "--path=/api/v1/stats",
            "--field=item_count",
        ])
        .output()
        .expect("get remote api");
    assert!(get.status.success());
    let get_j: serde_json::Value = serde_json::from_slice(&get.stdout).expect("get json");
    assert_eq!(get_j["status"], 200);
    assert_eq!(get_j["extracted"], 1);

    // Verify automatic `--help` generation from `derive(Cli, Mcp)`
    let help = Command::new(&bin)
        .args(["run", &ex12.display().to_string(), "--", "--help"])
        .output()
        .expect("help");
    assert!(help.status.success());
    let help_s = String::from_utf8_lossy(&help.stdout);
    assert!(help_s.contains("--base-url") && help_s.contains("--mcp-serve"));

    srv.stop();
}

#[test]
fn practical_workloads_18_to_22_and_aot_staticlib_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Check + test all 5 new practical examples (`18`..`22`)
    for ex in [
        "examples/18_csv_to_parquet.tek",
        "examples/19_blake3_dedup_hasher.tek",
        "examples/20_secret_scanner.tek",
        "examples/21_wal_kv_dst.tek",
        "examples/22_dns_mqtt_wire.tek",
    ] {
        let p = root.join(ex);
        let cas = tmp.path().join(format!("{}.cas", ex.replace('/', "_")));
        let chk = Command::new(&bin)
            .args([
                "check",
                &p.display().to_string(),
                "--cache",
                &cas.display().to_string(),
            ])
            .output()
            .expect("check");
        assert!(
            chk.status.success(),
            "check failed on {ex}:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
        let tst = Command::new(&bin)
            .args(["test", &p.display().to_string()])
            .output()
            .expect("test");
        assert!(
            tst.status.success(),
            "test failed on {ex}:\n{}",
            String::from_utf8_lossy(&tst.stderr)
        );
    }

    // 2. Inspect zero-copy bitstruct sizes & static bounds-check elision on `21` and `22`
    let ex21 = root.join("examples/21_wal_kv_dst.tek");
    let insp21 = Command::new(&bin)
        .args([
            "inspect",
            "WalFrameHeader",
            &ex21.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect 21");
    assert!(insp21.status.success());
    let j21: serde_json::Value = serde_json::from_slice(&insp21.stdout).expect("j21");
    assert_eq!(j21["layout"]["size_bytes"], 24);

    let ex22 = root.join("examples/22_dns_mqtt_wire.tek");
    let insp22 = Command::new(&bin)
        .args([
            "inspect",
            "DnsHeader",
            &ex22.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect 22");
    assert!(insp22.status.success());
    let j22: serde_json::Value = serde_json::from_slice(&insp22.stdout).expect("j22");
    assert_eq!(j22["layout"]["size_bytes"], 12);

    let insp22_fn = Command::new(&bin)
        .args([
            "inspect",
            "dns_question_count",
            &ex22.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect 22 fn");
    assert!(insp22_fn.status.success());
    let j22f: serde_json::Value = serde_json::from_slice(&insp22_fn.stdout).expect("j22f");
    assert_eq!(j22f["bounds_checks_elided"], 1);

    // 3. Smoke-run CSV ingest, BLAKE3 dedup, Secret scanner, and WAL KV + torn-tail recovery
    let csv_p = tmp.path().join("dirty.csv");
    let pq_p = tmp.path().join("clean.parquet");
    let ex18 = root.join("examples/18_csv_to_parquet.tek");
    assert!(
        Command::new(&bin)
            .args([
                "run",
                &ex18.display().to_string(),
                "--",
                "--generate-rows=500",
                &format!("--output={}", csv_p.display()),
            ])
            .status()
            .expect("gen csv")
            .success()
    );
    let csv_out = Command::new(&bin)
        .args([
            "run",
            &ex18.display().to_string(),
            "--",
            &format!("--input={}", csv_p.display()),
            &format!("--output={}", pq_p.display()),
            "--min-px=100.0",
        ])
        .output()
        .expect("run csv");
    assert!(csv_out.status.success());
    let csv_j: serde_json::Value = serde_json::from_slice(&csv_out.stdout).expect("csv json");
    assert_eq!(csv_j["rows_total"], 500);
    assert_eq!(csv_j["rows_malformed"], 10);
    assert!(pq_p.exists());

    let dedup_dir = tmp.path().join("dedup");
    let ex19 = root.join("examples/19_blake3_dedup_hasher.tek");
    assert!(
        Command::new(&bin)
            .args([
                "run",
                &ex19.display().to_string(),
                "--",
                &format!("--root={}", dedup_dir.display()),
                "--generate-files=8",
                "--bytes-each=4096",
            ])
            .status()
            .expect("gen dedup")
            .success()
    );
    let ded_out = Command::new(&bin)
        .args([
            "run",
            &ex19.display().to_string(),
            "--",
            &format!("--root={}", dedup_dir.display()),
        ])
        .output()
        .expect("run dedup");
    assert!(ded_out.status.success());
    let ded_j: serde_json::Value = serde_json::from_slice(&ded_out.stdout).expect("ded json");
    assert_eq!(ded_j["files_hashed"], 8);
    assert_eq!(ded_j["duplicate_files"], 2);

    let sec_dir = tmp.path().join("sec");
    let ex20 = root.join("examples/20_secret_scanner.tek");
    assert!(
        Command::new(&bin)
            .args([
                "run",
                &ex20.display().to_string(),
                "--",
                &format!("--root={}", sec_dir.display()),
                "--generate-files=4",
                "--bytes-each=65536",
            ])
            .status()
            .expect("gen sec")
            .success()
    );
    let sec_out = Command::new(&bin)
        .args([
            "run",
            &ex20.display().to_string(),
            "--",
            &format!("--root={}", sec_dir.display()),
        ])
        .output()
        .expect("run sec");
    assert!(sec_out.status.success());
    let sec_j: serde_json::Value = serde_json::from_slice(&sec_out.stdout).expect("sec json");
    assert!(sec_j["total_findings"].as_u64().unwrap_or(0) >= 2);

    let wal_p = tmp.path().join("kv.wal");
    let wal_out = Command::new(&bin)
        .args([
            "run",
            &ex21.display().to_string(),
            "--",
            &format!("--wal={}", wal_p.display()),
            "--ops=1000",
            "--inject-torn-tail",
        ])
        .output()
        .expect("run wal");
    assert!(wal_out.status.success());
    let wal_j: serde_json::Value = serde_json::from_slice(&wal_out.stdout).expect("wal json");
    assert_eq!(wal_j["frames_recovered"], 1000);
    assert_eq!(wal_j["corrupted_tail_truncated"], true);

    // 4. Build standalone native release binary for `22_dns_mqtt_wire.tek` and execute it directly
    let bin22 = tmp.path().join("dns_mqtt_bin");
    let bld22 = Command::new(&bin)
        .args([
            "build",
            "--release",
            &ex22.display().to_string(),
            "-o",
            &bin22.display().to_string(),
        ])
        .output()
        .expect("build 22");
    assert!(bld22.status.success());
    let st22 = Command::new(&bin22).status().expect("exec 22");
    assert!(st22.code().is_some());
}

#[test]
fn stdlib_3c_and_plan9_namespace_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Check + test examples 23 and 24
    for ex in [
        "examples/23_crypto_search_json.tek",
        "examples/24_plan9_namespace_9p.tek",
    ] {
        let p = root.join(ex);
        let cas = tmp.path().join(format!("{}.cas", ex.replace('/', "_")));
        let chk = Command::new(&bin)
            .args([
                "check",
                &p.display().to_string(),
                "--cache",
                &cas.display().to_string(),
            ])
            .output()
            .expect("check");
        assert!(
            chk.status.success(),
            "check failed on {ex}:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
        let tst = Command::new(&bin)
            .args(["test", &p.display().to_string()])
            .output()
            .expect("test");
        assert!(
            tst.status.success(),
            "test failed on {ex}:\n{}",
            String::from_utf8_lossy(&tst.stderr)
        );
    }

    // 2. Inspect Plan 9 `NinePHeader` (7 bytes, little-endian) & static bounds-check elision
    let ex24 = root.join("examples/24_plan9_namespace_9p.tek");
    let insp_hdr = Command::new(&bin)
        .args([
            "inspect",
            "NinePHeader",
            &ex24.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect NinePHeader");
    assert!(insp_hdr.status.success());
    let hdr_j: serde_json::Value = serde_json::from_slice(&insp_hdr.stdout).expect("hdr json");
    assert_eq!(hdr_j["layout"]["size_bytes"], 7);

    let insp_fn = Command::new(&bin)
        .args([
            "inspect",
            "ninep_msg_type",
            &ex24.display().to_string(),
            "--json",
        ])
        .output()
        .expect("inspect ninep_msg_type");
    assert!(insp_fn.status.success());
    let fn_j: serde_json::Value = serde_json::from_slice(&insp_fn.stdout).expect("fn json");
    assert_eq!(fn_j["bounds_checks_elided"], 1);

    // 3. Run 23_crypto_search_json.tek (full 3C crypto + search + SIMD JSON + DST WAL fuzz)
    let ex23 = root.join("examples/23_crypto_search_json.tek");
    let out23 = Command::new(&bin)
        .args([
            "run",
            &ex23.display().to_string(),
            "--",
            "--seed=777",
            "--fuzz-ops=200",
        ])
        .output()
        .expect("run 23");
    assert!(
        out23.status.success(),
        "run 23 failed: {}",
        String::from_utf8_lossy(&out23.stderr)
    );
    let j23: serde_json::Value = serde_json::from_slice(&out23.stdout).expect("json 23");
    assert_eq!(j23["hmac_ok"], true);
    assert_eq!(j23["chacha20_roundtrip"], true);
    assert_eq!(j23["aes256gcm_roundtrip"], true);
    assert_eq!(j23["ed25519_ok"], true);
    assert_eq!(j23["aho_corasick_hits"], 4);
    assert_eq!(j23["ndjson_errors"], 25);
    assert_eq!(j23["dst_wal_fuzz"]["state_matches_oracle"], true);

    // 4. Run 24_plan9_namespace_9p.tek (union namespace + 9P2000.L /ctl & /status session)
    let out24 = Command::new(&bin)
        .args([
            "run",
            &ex24.display().to_string(),
            "--",
            "--service=edge-9p",
            "--ctl=trace on",
        ])
        .output()
        .expect("run 24");
    assert!(
        out24.status.success(),
        "run 24 failed: {}",
        String::from_utf8_lossy(&out24.stderr)
    );
    let j24: serde_json::Value = serde_json::from_slice(&out24.stdout).expect("json 24");
    assert_eq!(j24["service"], "edge-9p");
    assert_eq!(j24["config_overlay_app_toml"], "mode = \"canary\"");
    assert!(j24["status"].as_str().unwrap_or("").contains("trace=on"));
}

#[test]
fn plan9_rfork_pipe_dial_plumber_e2e() {
    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ex25 = root.join("examples/25_plan9_unix_toolkit.tek");
    let cas = tmp.path().join("ex25.cas");

    assert!(
        Command::new(&bin)
            .args([
                "check",
                &ex25.display().to_string(),
                "--cache",
                &cas.display().to_string(),
            ])
            .status()
            .expect("check 25")
            .success()
    );
    assert!(
        Command::new(&bin)
            .args(["test", &ex25.display().to_string()])
            .status()
            .expect("test 25")
            .success()
    );

    let out = Command::new(&bin)
        .args([
            "run",
            &ex25.display().to_string(),
            "--",
            "--service=p9-e2e",
            "--pipe-lines=50000",
        ])
        .output()
        .expect("run 25");
    assert!(
        out.status.success(),
        "run 25 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json 25");
    assert_eq!(j["rfork"]["escalation_blocked"], true);
    assert_eq!(j["rfork"]["parent_mode"], "prod");
    assert_eq!(j["rfork"]["child_mode"], "rfork-isolated");
    assert_eq!(j["rfork"]["child_write_denied"], true);
    assert_eq!(j["pipe"]["ring_spliced_bytes"], 21);
    assert_eq!(j["pipe"]["ctl_lz4_roundtrip"], true);
    assert_eq!(j["pipe"]["matched_lines"], 6000);
    assert_eq!(j["dial_9p"]["tls_https_port"], 443);
    assert_eq!(j["dial_9p"]["trace_enabled_live"], true);
    assert_eq!(j["plumber"]["routed_code_loc"], "edit");
    assert_eq!(j["plumber"]["routed_alert"], "alert");
}

#[test]
fn superpowers_e2e_direct_stdlib_wasm_lsp_top_sim_dev_repl_verify() {
    use std::io::Write;
    use std::process::Stdio;
    use std::sync::Arc;
    use tektite_runtime::dial::LiveNinePServer;
    use tektite_runtime::plan9::{BindMode, CtlStatusFs, MemTreeFs, Namespace};

    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Direct stdlib MIR lowering (examples/26_direct_stdlib_native.tek — NO app_dispatch entry!)
    let ex26 = root.join("examples/26_direct_stdlib_native.tek");
    assert!(
        Command::new(&bin)
            .args(["test", &ex26.display().to_string()])
            .status()
            .expect("test 26")
            .success()
    );
    let run26 = Command::new(&bin)
        .args(["run", "--jit", &ex26.display().to_string()])
        .status()
        .expect("run 26 jit");
    assert_eq!(run26.code(), Some(5));

    // 2. Transparent `.proto` gRPC service codegen + TLA+ formal verification (`tektite verify`) + WASM build
    let ex27 = root.join("examples/27_grpc_vec_cluster_verify.tek");
    assert!(
        Command::new(&bin)
            .args(["test", &ex27.display().to_string()])
            .status()
            .expect("test 27")
            .success()
    );
    let proto_out = tmp.path().join("kv_rpc.tek");
    assert!(
        Command::new(&bin)
            .args([
                "schema",
                &root
                    .join("examples/schemas/kv_rpc.proto")
                    .display()
                    .to_string(),
                "-o",
                &proto_out.display().to_string(),
            ])
            .status()
            .expect("schema kv_rpc")
            .success()
    );
    let proto_src = std::fs::read_to_string(&proto_out).expect("read proto tek");
    assert!(proto_src.contains("pub effect KvStoreClient"));
    assert!(proto_src.contains("fn get_value(req: GetRequest) -> GetResponse ! KvStoreError"));

    let tla_path = tmp.path().join("replica.tla");
    let ver = Command::new(&bin)
        .args([
            "verify",
            &ex27.display().to_string(),
            "--out",
            &tla_path.display().to_string(),
            "--json",
        ])
        .output()
        .expect("verify 27");
    assert!(ver.status.success());
    let vj: serde_json::Value = serde_json::from_slice(&ver.stdout).expect("verify json");
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["states_explored"], 4);
    assert!(tla_path.exists());
    assert!(tla_path.with_extension("cfg").exists());

    // 3. WebAssembly target (`--target wasm32-wasip2`)
    let wasm_path = tmp.path().join("quorum.wasm");
    let bld_wasm = Command::new(&bin)
        .args([
            "build",
            "--target",
            "wasm32-wasip2",
            &ex27.display().to_string(),
            "-o",
            &wasm_path.display().to_string(),
        ])
        .output()
        .expect("build wasm");
    assert!(
        bld_wasm.status.success(),
        "wasm build failed: {}",
        String::from_utf8_lossy(&bld_wasm.stderr)
    );
    let wasm_bytes = std::fs::read(&wasm_path).expect("read wasm");
    assert_eq!(
        &wasm_bytes[0..8],
        &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]
    );

    // 4. `tektite sim` multi-node distributed cluster simulator
    let sim_trace = tmp.path().join("cluster.perfetto.json");
    let sim_out = Command::new(&bin)
        .args([
            "sim",
            "--nodes=5",
            "--steps=300",
            "--seed=42",
            "--json",
            &format!("--trace-out={}", sim_trace.display()),
        ])
        .output()
        .expect("tektite sim");
    assert!(sim_out.status.success());
    let sj: serde_json::Value = serde_json::from_slice(&sim_out.stdout).expect("sim json");
    assert_eq!(sj["report"]["safety_invariants_ok"], true);
    assert_eq!(sj["report"]["linearizable"], true);
    assert!(sim_trace.exists());

    // 5. `tektite top` live 9P2000 flight recorder + directory listing (`Tstat`/`list_dir`)
    let mut ns = Namespace::new();
    ns.mount(
        "/",
        Arc::new(CtlStatusFs::new("top-live")),
        BindMode::Replace,
    );
    let kv = Arc::new(MemTreeFs::new());
    kv.insert("key", b"val");
    ns.mount("/kv", kv, BindMode::Replace);
    let srv = LiveNinePServer::announce("9p!127.0.0.1!0", ns).expect("announce 9p");
    let top_out = Command::new(&bin)
        .args([
            "top",
            &srv.dial_string,
            "--ctl=trace on",
            "--once",
            "--json",
        ])
        .output()
        .expect("tektite top");
    srv.stop();
    assert!(top_out.status.success());
    let tj: serde_json::Value = serde_json::from_slice(&top_out.stdout).expect("top json");
    assert!(tj["status"].as_str().unwrap_or("").contains("trace=on"));
    assert!(
        tj["entries"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "ctl") && a.iter().any(|v| v == "kv"))
    );

    // 6. `tektite repl --eval` + `tektite dev --once` + `tektite fix`
    let repl_out = Command::new(&bin)
        .args(["repl", "--eval", "(6 * 7) + blake3_i64(0) - blake3_i64(0)"])
        .output()
        .expect("repl");
    assert!(repl_out.status.success());
    assert_eq!(String::from_utf8_lossy(&repl_out.stdout).trim(), "42");

    let dev_out = Command::new(&bin)
        .args(["dev", &ex27.display().to_string(), "--once"])
        .output()
        .expect("dev once");
    assert!(dev_out.status.success());
    assert!(String::from_utf8_lossy(&dev_out.stdout).contains("dev[hot-reload]"));

    let fix_out = Command::new(&bin)
        .args(["fix", &ex27.display().to_string()])
        .output()
        .expect("fix");
    assert!(fix_out.status.success());
    assert!(String::from_utf8_lossy(&fix_out.stdout).contains("pub enum ReplicaState"));

    // 7. `tektite lsp` stdio JSON-RPC 2.0 roundtrip (`initialize` + `didOpen` + `hover` + `shutdown`)
    let mut child = Command::new(&bin)
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn lsp");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        let send = |w: &mut std::process::ChildStdin, val: serde_json::Value| {
            let s = serde_json::to_string(&val).expect("json");
            write!(w, "Content-Length: {}\r\n\r\n{}", s.len(), s).expect("write lsp");
        };
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///test.tek","languageId":"tektite","version":1,"text":"pub fn f(x: i64) -> i64 { return x + 1 }\n"}}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///test.tek"},"position":{"line":0,"character":7}}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"exit","params":null}),
        );
    }
    let lsp_out = child.wait_with_output().expect("wait lsp");
    assert!(lsp_out.status.success());
    let lsp_str = String::from_utf8_lossy(&lsp_out.stdout);
    assert!(lsp_str.contains("tektite-lsp"));
    assert!(lsp_str.contains("publishDiagnostics"));
    assert!(lsp_str.contains("fn f("));

    // 8. `28_vec_hybrid_search.tek` SIMD vector search smoke test
    let ex28 = root.join("examples/28_vec_hybrid_search.tek");
    let vec_out = Command::new(&bin)
        .args([
            "run",
            &ex28.display().to_string(),
            "--",
            "--count=2000",
            "--dim=64",
            "--top-k=5",
            "--queries=5",
            "--tag=code",
        ])
        .output()
        .expect("run 28");
    assert!(vec_out.status.success());
    let vj28: serde_json::Value = serde_json::from_slice(&vec_out.stdout).expect("vec json");
    assert_eq!(vj28["top1_id"], 999_999);

    // 9. Multi-file pure-`.tek` application (`examples/29_pure_tek_app/main.tek` importing `lib_store.tek`)
    let ex29 = root.join("examples/29_pure_tek_app/main.tek");
    assert!(
        Command::new(&bin)
            .args(["test", &ex29.display().to_string()])
            .status()
            .expect("test 29")
            .success()
    );
    let run29 = Command::new(&bin)
        .args(["run", "--jit", &ex29.display().to_string()])
        .status()
        .expect("run 29 jit");
    assert_eq!(run29.code(), Some(4));
}

#[test]
fn editor_dx_lsp_lint_fmt_and_highlight_e2e() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Validate VS Code TextMate grammar & manifest JSON
    for rel in [
        "editors/vscode/package.json",
        "editors/vscode/language-configuration.json",
        "editors/vscode/syntaxes/tektite.tmLanguage.json",
    ] {
        let raw = std::fs::read_to_string(root.join(rel)).expect("read editor json");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid editor json");
        assert!(parsed.is_object());
    }

    // 2. `tektite lint` catches W001 (dup import), W002 (empty test), W004 (naming), W005 (dead code)
    let bad_file = tmp.path().join("lint_sample.tek");
    std::fs::write(
        &bad_file,
        "import std::ns\nimport std::ns\npub fn BadName() -> i64 {\n    return 1\n    let dead = 2\n}\ntest \"empty\" {}\n",
    )
    .expect("write bad file");

    let lint_bad = Command::new(&bin)
        .args(["lint", &bad_file.display().to_string(), "--json"])
        .output()
        .expect("lint bad");
    assert!(lint_bad.status.success());
    let warnings: Vec<serde_json::Value> =
        serde_json::from_slice(&lint_bad.stdout).expect("lint json");
    let codes: Vec<&str> = warnings.iter().filter_map(|w| w["code"].as_str()).collect();
    assert!(codes.contains(&"W001"), "missing W001: {codes:?}");
    assert!(codes.contains(&"W002"), "missing W002: {codes:?}");
    assert!(codes.contains(&"W004"), "missing W004: {codes:?}");
    assert!(codes.contains(&"W005"), "missing W005: {codes:?}");

    // Clean example passes `--deny-warnings` with exit 0
    let ex24 = root.join("examples/24_plan9_namespace_9p.tek");
    let lint_ok = Command::new(&bin)
        .args(["lint", &ex24.display().to_string(), "--deny-warnings"])
        .output()
        .expect("lint clean");
    assert!(
        lint_ok.status.success(),
        "expected 0 warnings on ex24: {}",
        String::from_utf8_lossy(&lint_ok.stdout)
    );

    // 3. `tektite highlight` emits ANSI escape sequences while preserving keywords/identifiers
    let hl = Command::new(&bin)
        .args(["highlight", &ex24.display().to_string()])
        .output()
        .expect("highlight");
    assert!(hl.status.success());
    let hl_str = String::from_utf8_lossy(&hl.stdout);
    assert!(hl_str.contains("\x1b["));
    assert!(hl_str.contains("NinePHeader"));

    // 4. Full-featured `tektite lsp` session: hover, goto-def, symbols, completion, formatting, inlay hints, semantic tokens
    let lsp_doc = concat!(
        "import std::\n",
        "endian(big)\n",
        "pub bitstruct Hdr {\n",
        "    a: u32,\n",
        "    b: u32,\n",
        "}\n",
        "pub fn read_a(buf: Slice<u8>) -> u64 where buf.len >= Hdr.SIZE {\n",
        "    let h = Hdr.view(buf)\n",
        "    return h.a\n",
        "}\n",
    );
    let mut child = Command::new(&bin)
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn lsp");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        let send = |w: &mut std::process::ChildStdin, val: serde_json::Value| {
            let s = serde_json::to_string(&val).expect("json");
            write!(w, "Content-Length: {}\r\n\r\n{}", s.len(), s).expect("write lsp");
        };
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///hdr.tek","languageId":"tektite","version":1,"text":lsp_doc}}}),
        );
        // Hover over `Hdr` on line 7 (`let h = Hdr.view(buf)`)
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///hdr.tek"},"position":{"line":7,"character":13}}}),
        );
        // Go to definition of `Hdr` from line 7
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///hdr.tek"},"position":{"line":7,"character":13}}}),
        );
        // Document symbols
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":"file:///hdr.tek"}}}),
        );
        // Completions after `import std::` on line 0 col 12
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///hdr.tek"},"position":{"line":0,"character":12}}}),
        );
        // Inlay hints (bitstruct 8B + bounds elision)
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":6,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":"file:///hdr.tek"}}}),
        );
        // Semantic tokens full
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":7,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"file:///hdr.tek"}}}),
        );
        // Formatting
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":8,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///hdr.tek"}}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":9,"method":"shutdown","params":null}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"exit","params":null}),
        );
    }
    let out = child.wait_with_output().expect("wait lsp");
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("semanticTokensProvider"),
        "missing semanticTokensProvider"
    );
    assert!(
        s.contains("bitstruct Hdr // 8 bytes"),
        "missing bitstruct hover: {s}"
    );
    assert!(s.contains("\"line\":2"), "missing goto-def line for Hdr");
    assert!(s.contains("\"name\":\"read_a\""), "missing documentSymbol");
    assert!(
        s.contains("\"label\":\"ninep\""),
        "missing std:: completions"
    );
    assert!(s.contains("/* 8B */"), "missing bitstruct inlay hint");
    assert!(s.contains("\"data\":["), "missing semantic token data");
}

#[test]
fn usable_language_e2e_flagship_new_add_crossfile_lsp() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = tektite_bin();
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Flagship 100% pure-`.tek` app (`examples/30_pure_tek_sqlite_9p_app.tek`) — ZERO app_dispatch!
    let ex30 = root.join("examples/30_pure_tek_sqlite_9p_app.tek");
    assert!(
        Command::new(&bin)
            .args(["test", &ex30.display().to_string()])
            .status()
            .expect("test 30")
            .success()
    );
    let run30 = Command::new(&bin)
        .args(["run", "--jit", &ex30.display().to_string()])
        .status()
        .expect("run 30 jit");
    assert_eq!(run30.code(), Some(5));

    // 2. `tektite new` + `tektite add` project scaffolding & lockfile generation
    let dep_dir = tmp.path().join("my_dep");
    assert!(
        Command::new(&bin)
            .args(["new", &dep_dir.display().to_string()])
            .status()
            .expect("new dep")
            .success()
    );
    let app_dir = tmp.path().join("my_app");
    assert!(
        Command::new(&bin)
            .args(["new", &app_dir.display().to_string()])
            .status()
            .expect("new app")
            .success()
    );
    assert!(
        Command::new(&bin)
            .args([
                "add",
                "my_dep",
                "--path",
                &dep_dir.display().to_string(),
                "--manifest-dir",
                &app_dir.display().to_string(),
            ])
            .status()
            .expect("add dep")
            .success()
    );
    assert!(app_dir.join("tektite.lock").exists());
    assert!(
        Command::new(&bin)
            .args(["test", &app_dir.display().to_string()])
            .status()
            .expect("test scaffolded app")
            .success()
    );

    // 3. Cross-file LSP goto-definition & hover (`examples/29_pure_tek_app/main.tek` -> `lib_store.tek`)
    let main29 = root.join("examples/29_pure_tek_app/main.tek");
    let main29_src = std::fs::read_to_string(&main29).expect("read main29");
    let main29_uri = format!("file://{}", main29.display());
    let mut child = Command::new(&bin)
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn cross-file lsp");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        let send = |w: &mut std::process::ChildStdin, val: serde_json::Value| {
            let s = serde_json::to_string(&val).expect("json");
            write!(w, "Content-Length: {}\r\n\r\n{}", s.len(), s).expect("write lsp");
        };
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":main29_uri,"languageId":"tektite","version":1,"text":main29_src}}}),
        );
        // `build_and_verify_ledger` is called on line 7 of `main.tek` and defined in `lib_store.tek`!
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"textDocument/definition","params":{"textDocument":{"uri":main29_uri},"position":{"line":7,"character":15}}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{"textDocument":{"uri":main29_uri},"position":{"line":7,"character":15}}}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"shutdown","params":null}),
        );
        send(
            &mut stdin,
            serde_json::json!({"jsonrpc":"2.0","method":"exit","params":null}),
        );
    }
    let out = child.wait_with_output().expect("wait cross-file lsp");
    assert!(out.status.success());
    let lsp_s = String::from_utf8_lossy(&out.stdout);
    assert!(
        lsp_s.contains("lib_store.tek"),
        "expected cross-file goto-def / hover into lib_store.tek, got:\n{lsp_s}"
    );
}

#[test]
fn release_gcc16_ipacp_max_expr_and_huge_buf_regression() {
    let bin = tektite_bin();
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("ipacp_reg.tek");
    let out_bin = tmp.path().join("ipacp_reg");

    // Reproduces both:
    // 1. User-level `max(x, 16)` passed through static callees with large + small args
    //    (triggers GCC 16.2.0 `-fipa-cp` `PASS THROUGH op max_expr` miscompilation if unguarded).
    // 2. Runtime `buf_new(4_000_000)` + `buf_from_str("tektite!")` + `buf_find_sub`.
    let src = r#"
fn sink_cap(tag: i64, cap: i64) -> i64 {
    return tag + cap
}

fn clamp_and_pass(x: i64) -> i64 {
    var c = x
    if c < 16 {
        c = 16
    }
    return sink_cap(1, c)
}

fn main() -> i64 {
    let a = clamp_and_pass(4000000)
    let b = clamp_and_pass(8)
    let big = buf_new(4000000)
    let _ = buf_resize(big, 4000000)
    let _ = buf_fill(big, 0, 4000000, 97)
    let pat = buf_from_str("tektite!")
    let _ = buf_set(big, 3999900, 116)
    let _ = buf_set(big, 3999901, 101)
    let _ = buf_set(big, 3999902, 107)
    let _ = buf_set(big, 3999903, 116)
    let _ = buf_set(big, 3999904, 105)
    let _ = buf_set(big, 3999905, 116)
    let _ = buf_set(big, 3999906, 101)
    let _ = buf_set(big, 3999907, 33)
    let pos = buf_find_sub(big, 0, 4000000, pat, 0, 8)
    let _ = buf_free(big)
    let _ = buf_free(pat)
    if a != 4000001 { return 10 }
    if b != 17 { return 11 }
    if pos != 3999900 { return 12 }
    return 0
}
"#;
    std::fs::write(&src_path, src).expect("write ipacp_reg.tek");

    let bld = Command::new(&bin)
        .args([
            "build",
            "--release",
            &src_path.display().to_string(),
            "-o",
            &out_bin.display().to_string(),
        ])
        .output()
        .expect("build release");
    assert!(
        bld.status.success(),
        "build --release failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bld.stdout),
        String::from_utf8_lossy(&bld.stderr)
    );

    let run = Command::new(&out_bin).output().expect("run ipacp_reg");
    assert_eq!(
        run.status.code(),
        Some(0),
        "ipacp_reg failed with exit {:?}: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn git_dependency_fetch_lock_import_and_offline_e2e() {
    let bin = tektite_bin();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_dir = tmp.path().join("cache");

    // 1. Create a local Git repository with a tagged Tektite library package
    let repo = tmp.path().join("git-math");
    std::fs::create_dir_all(repo.join("src")).expect("mkdir repo");
    std::fs::write(
        repo.join("tektite.toml"),
        "[package]\nname = \"git_math\"\nversion = \"0.2.3\"\n",
    )
    .expect("write dep manifest");
    std::fs::write(
        repo.join("src/lib.tek"),
        "pub fn triple_plus(x: i64, y: i64) -> i64 {\n    return x * 3 + y\n}\n",
    )
    .expect("write dep lib.tek");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("GIT_AUTHOR_NAME", "Tektite Test")
            .env("GIT_AUTHOR_EMAIL", "test@tektite.invalid")
            .env("GIT_COMMITTER_NAME", "Tektite Test")
            .env("GIT_COMMITTER_EMAIL", "test@tektite.invalid")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);
    run_git(&["tag", "v0.2.3"]);

    // 2. Create a consumer app and run `tektite add file://<repo> --tag v0.2.3`
    let app = tmp.path().join("app");
    std::fs::create_dir_all(app.join("src")).expect("mkdir app");
    std::fs::write(
        app.join("tektite.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )
    .expect("write app manifest");
    std::fs::write(
        app.join("src/main.tek"),
        "import git_math\n\nfn main() -> i64 {\n    return triple_plus(10, 12)\n}\n",
    )
    .expect("write app main.tek");

    let url = format!("file://{}", repo.display());
    let add = Command::new(&bin)
        .env("TEKTITE_CACHE_DIR", &cache_dir)
        .args([
            "add",
            &url,
            "--tag",
            "v0.2.3",
            "--manifest-dir",
            &app.display().to_string(),
        ])
        .output()
        .expect("tektite add git url");
    assert!(
        add.status.success(),
        "tektite add failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr)
    );

    let lock = std::fs::read_to_string(app.join("tektite.lock")).expect("read tektite.lock");
    assert!(lock.contains("name = \"git_math\""), "lock={lock}");
    assert!(lock.contains("version = \"0.2.3\""), "lock={lock}");
    assert!(lock.contains("source = \"git+file://"), "lock={lock}");
    assert!(lock.contains("hash = \"blake3:"), "lock={lock}");

    // 3. Build & execute native release binary importing from the fetched Git dependency,
    //    even with `TEKTITE_OFFLINE=1` (proving cached checkout works completely offline!).
    let out_bin = tmp.path().join("app_bin");
    let bld = Command::new(&bin)
        .env("TEKTITE_CACHE_DIR", &cache_dir)
        .env("TEKTITE_OFFLINE", "1")
        .args([
            "build",
            "--release",
            &app.join("src/main.tek").display().to_string(),
            "-o",
            &out_bin.display().to_string(),
        ])
        .output()
        .expect("build app with git dep");
    assert!(
        bld.status.success(),
        "offline build with cached git dep failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bld.stdout),
        String::from_utf8_lossy(&bld.stderr)
    );
    let run_app = Command::new(&out_bin).status().expect("run app_bin");
    assert_eq!(run_app.code(), Some(42));

    // 4. With an empty cache + `TEKTITE_OFFLINE=1`, resolution MUST fail cleanly (no network/git).
    let empty_cache = tmp.path().join("empty_cache");
    let offline_fail = Command::new(&bin)
        .env("TEKTITE_CACHE_DIR", &empty_cache)
        .env("TEKTITE_OFFLINE", "1")
        .args(["check", &app.join("src/main.tek").display().to_string()])
        .output()
        .expect("offline check with empty cache");
    assert!(
        !offline_fail.status.success(),
        "expected TEKTITE_OFFLINE=1 with uncached git dep to fail"
    );
}

#[test]
fn monomorphized_typed_vec_and_map_jit_and_release_e2e() {
    let bin = tektite_bin();
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("typed_collections.tek");
    let out_bin = tmp.path().join("typed_collections");

    let src = r#"
fn exercise() -> i64 {
    // 1. Typed Vec<f64> with exact IEEE-754 bit preservation, sort, sum, index, for-loop
    let vf: Vec<f64> = Vec::new()
    let _ = vf.push(3.5)
    let _ = vf.push(1.25)
    let _ = vf.push(2.25)
    let _ = vf.sort()
    if vf[0] != 1.25 { return 1 }
    if vf.get(2) != 3.5 { return 2 }
    let total: f64 = vf.sum()
    if total != 7.0 { return 3 }
    var acc: f64 = 0.0
    for x in vf {
        acc = acc + x
    }
    if acc != 7.0 { return 4 }
    vf[1] = 4.5
    if vf[1] != 4.5 { return 5 }

    // 2. Typed Vec<Str> with indexing + for-loop
    let vs: Vec<Str> = Vec::new()
    let _ = vs.push("alpha")
    let _ = vs.push("beta")
    if vs[0] != "alpha" { return 6 }
    if vs.get(1) != "beta" { return 7 }

    // 3. Content-hashed Map<Str, f64> (dynamic concatenated lookup key + contains + remove)
    let mf: Map<Str, f64> = Map::with_capacity(8)
    let _ = mf.insert("pi", 3.14)
    mf["euler"] = 2.71
    let dyn_key: Str = "p".concat("i")
    if mf.contains(dyn_key) != 1 { return 8 }
    let pi_val: f64 = mf.get(dyn_key)
    if pi_val != 3.14 { return 9 }
    if mf["euler"] != 2.71 { return 10 }
    let _ = mf.remove("euler")
    if mf.len() != 1 { return 11 }
    if mf.contains("euler") != 0 { return 12 }

    // 4. Content-hashed Map<Str, Str>
    let ms: Map<Str, Str> = Map::new()
    let _ = ms.set("lang", "tektite")
    if ms.get("lang") != "tektite" { return 13 }

    // 5. Typed Map<i64, f64>
    let mi: Map<i64, f64> = Map::new()
    mi[7] = 42.5
    if mi[7] != 42.5 { return 14 }
    return 0
}

fn main() -> i64 {
    let rc = exercise()
    if rc != 0 { return rc }
    // Deterministic RAII zero-leak check across Vec<f64>, Vec<Str>, Map<Str, f64>, Map<Str, Str>, Map<i64, f64>
    if rt_live_handles() != 0 { return 99 }
    return 0
}
"#;
    std::fs::write(&src_path, src).expect("write typed_collections.tek");

    // 1. Cranelift JIT (`tektite run`)
    let jit_st = Command::new(&bin)
        .args(["run", &src_path.display().to_string()])
        .output()
        .expect("tektite run typed_collections");
    assert_eq!(
        jit_st.status.code(),
        Some(0),
        "JIT run failed (exit {:?}):\nstdout={}\nstderr={}",
        jit_st.status.code(),
        String::from_utf8_lossy(&jit_st.stdout),
        String::from_utf8_lossy(&jit_st.stderr)
    );

    // 2. Optimizing C11 AOT (`tektite build --release`) -> tiny zero-runtime ELF!
    let bld = Command::new(&bin)
        .args([
            "build",
            "--release",
            &src_path.display().to_string(),
            "-o",
            &out_bin.display().to_string(),
        ])
        .output()
        .expect("build release typed_collections");
    assert!(
        bld.status.success(),
        "build --release failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bld.stdout),
        String::from_utf8_lossy(&bld.stderr)
    );
    let aot_st = Command::new(&out_bin)
        .output()
        .expect("run release typed_collections");
    assert_eq!(
        aot_st.status.code(),
        Some(0),
        "AOT release binary failed (exit {:?}): {}",
        aot_st.status.code(),
        String::from_utf8_lossy(&aot_st.stderr)
    );
    let sz = std::fs::metadata(&out_bin).expect("stat").len();
    assert!(
        sz < 64 * 1024,
        "expected zero-runtime C11 ELF (< 64 KB) for typed Vec/Map, got {sz} bytes"
    );
}

#[test]
fn python_library_project_build_test_and_wheel_e2e() {
    let bin = tektite_bin();
    let tmp = tempfile::tempdir().expect("tempdir");
    let proj = tmp.path().join("fast_stats");
    std::fs::create_dir_all(proj.join("src")).expect("mkdir src");
    std::fs::write(
        proj.join("tektite.toml"),
        "[package]\nname = \"fast_stats\"\nversion = \"0.2.0\"\n",
    )
    .expect("write tektite.toml");
    std::fs::write(
        proj.join("src/lib.tek"),
        r#"
repr(C)
pub struct Summary {
    pub mean: f64,
    pub std_dev: f64,
    pub count: u64,
}

export(python)
pub fn dot(a: Slice<f64>, b: Slice<f64>) -> f64
    where a.len == b.len
{
    var acc = 0.0
    var i: usize = 0
    while i < a.len {
        acc = acc + a[i] * b[i]
        i = i + 1
    }
    return acc
}

export(python)
pub fn summarize(xs: Slice<f64>) -> Summary
    where xs.len > 1
{
    var mean = 0.0
    var m2 = 0.0
    var i: usize = 0
    while i < xs.len {
        let x = xs[i]
        let k = f64(i + 1)
        let delta = x - mean
        mean = mean + delta / k
        let delta2 = x - mean
        m2 = m2 + delta * delta2
        i = i + 1
    }
    let std_dev = (m2 / f64(xs.len - 1)).sqrt()
    return Summary { mean: mean, std_dev: std_dev, count: u64(xs.len) }
}

export(python)
pub fn safe_ratio(num: f64, den: f64) -> Result<f64, Str> {
    if den == 0.0 {
        return Err("denominator must be non-zero")
    }
    return Ok(num / den)
}

test "unit_safe_ratio_ok" {
    let r = safe_ratio(10.0, 2.0)
    assert(r.is_ok())
}
"#,
    )
    .expect("write src/lib.tek");

    // 1. Check + inspect GIL-safety and bounds-check elision
    let chk = Command::new(&bin)
        .args(["check", &proj.display().to_string()])
        .output()
        .expect("tektite check");
    assert!(
        chk.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let insp = Command::new(&bin)
        .args(["inspect", "dot", &proj.display().to_string(), "--json"])
        .output()
        .expect("tektite inspect");
    assert!(insp.status.success());
    let insp_json: serde_json::Value =
        serde_json::from_slice(&insp.stdout).expect("parse inspect json");
    assert_eq!(insp_json["gil_safe_for_python"], true);
    assert_eq!(
        insp_json["bounds_checks_elided"],
        insp_json["bounds_checks_total"]
    );

    // 2. Run inline Tektite unit tests
    let tst = Command::new(&bin)
        .args(["test", &proj.display().to_string()])
        .output()
        .expect("tektite test");
    assert!(
        tst.status.success(),
        "tektite test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&tst.stdout),
        String::from_utf8_lossy(&tst.stderr)
    );

    // 3. Build Python abi3 extension + PEP 427 wheel using tektite.toml package name & version
    let dist_dir = tmp.path().join("dist");
    let bld = Command::new(&bin)
        .args([
            "build",
            "--release",
            "--target=python",
            "--wheel",
            "-o",
            &dist_dir.display().to_string(),
            &proj.display().to_string(),
        ])
        .output()
        .expect("tektite build --target=python --wheel");
    assert!(
        bld.status.success(),
        "python build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bld.stdout),
        String::from_utf8_lossy(&bld.stderr)
    );
    assert!(dist_dir.join("fast_stats.pyi").exists());
    let plat = tektite_ffi::host_wheel_platform_tag();
    let whl = dist_dir.join(format!("fast_stats-0.2.0-cp311-abi3-{plat}.whl"));
    assert!(whl.exists(), "expected wheel at {}", whl.display());

    if tektite_ffi::detect_python_include_dir().is_some() {
        let site = tmp.path().join("site");
        std::fs::create_dir_all(&site).expect("mkdir site");
        let py_script = r#"
import array, math, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    zf.extractall(sys.argv[2])
sys.path.insert(0, sys.argv[2])
import fast_stats

a = array.array('d', [1.0, 2.0, 3.0])
b = array.array('d', [4.0, 5.0, 6.0])
assert abs(fast_stats.dot(a, b) - 32.0) < 1e-12
mean, sd, n = fast_stats.summarize(array.array('d', [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]))
assert abs(mean - 5.0) < 1e-12 and n == 8 and abs(sd - math.sqrt(32.0 / 7.0)) < 1e-12
assert abs(fast_stats.safe_ratio(9.0, 3.0) - 3.0) < 1e-12
try:
    fast_stats.safe_ratio(1.0, 0.0)
    raise AssertionError("expected ValueError")
except ValueError as e:
    assert "non-zero" in str(e)
print("cli_python_wheel_ok")
"#;
        let run_py = Command::new("python3")
            .args([
                "-c",
                py_script,
                &whl.display().to_string(),
                &site.display().to_string(),
            ])
            .output()
            .expect("run python3");
        assert!(
            run_py.status.success(),
            "python3 wheel check failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run_py.stdout),
            String::from_utf8_lossy(&run_py.stderr)
        );
        assert!(String::from_utf8_lossy(&run_py.stdout).contains("cli_python_wheel_ok"));
    }
}
