//! Comprehensive end-to-end tests for Tektite v0.2 Part 1 (systems/back9 capabilities)
//! and Part 2 (Day-2 testing DX, backtraces, docgen/doctests, and workspace LSP refactoring).

use serde_json::{Value, json};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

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

fn lsp_frame(val: &Value) -> Vec<u8> {
    let body = serde_json::to_string(val).expect("serialize lsp json");
    format!("Content-Length: {}\r\n\r\n{}", body.len(), body).into_bytes()
}

fn parse_lsp_frames(raw: &[u8]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut cursor = raw;
    while !cursor.is_empty() {
        let Some(hdr_end) = cursor.windows(4).position(|w| w == b"\r\n\r\n") else {
            break;
        };
        let hdr = std::str::from_utf8(&cursor[..hdr_end]).unwrap_or("");
        let len: usize = hdr
            .lines()
            .find_map(|l| {
                l.strip_prefix("Content-Length:")
                    .map(|v| v.trim().parse().ok())
            })
            .flatten()
            .unwrap_or(0);
        let body_start = hdr_end + 4;
        if body_start + len > cursor.len() {
            break;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&cursor[body_start..body_start + len]) {
            out.push(v);
        }
        cursor = &cursor[body_start + len..];
    }
    out
}

#[test]
fn tagged_enums_exhaustive_match_and_e0215_compile_fail() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Valid tagged enum with payload extraction in match
    let ok_path = dir.path().join("enum_ok.tek");
    std::fs::write(
        &ok_path,
        r#"
pub enum Packet {
    Data(i64, i64),
    Ping(i64),
    Close,
}

pub fn score(p: Packet) -> i64 {
    match p {
        Packet::Data(a, b) => { return a * 10 + b }
        Packet::Ping(seq) => { return seq }
        Packet::Close => { return -1 }
    }
}

test "tagged_enum_payloads" {
    assert_eq(score(Packet::Data(4, 2)), 42)
    assert_eq(score(Packet::Ping(7)), 7)
    assert_eq(score(Packet::Close), -1)
}
"#,
    )
    .expect("write enum_ok");

    let out = Command::new(tektite_bin())
        .args(["test", &ok_path.display().to_string(), "--json"])
        .output()
        .expect("run enum_ok");
    assert!(
        out.status.success(),
        "enum_ok failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 2. Non-exhaustive match MUST fail with structured diagnostic E0215
    let bad_path = dir.path().join("enum_bad.tek");
    std::fs::write(
        &bad_path,
        r#"
pub enum State {
    Open,
    HalfClosed,
    Closed,
}

pub fn code(s: State) -> i64 {
    match s {
        State::Open => { return 1 }
        State::Closed => { return 0 }
    }
}
"#,
    )
    .expect("write enum_bad");

    let bad = Command::new(tektite_bin())
        .args([
            "check",
            &bad_path.display().to_string(),
            "--error-format=json",
        ])
        .output()
        .expect("check enum_bad");
    assert!(!bad.status.success(), "non-exhaustive match must fail");
    let stdout = String::from_utf8_lossy(&bad.stdout);
    assert!(
        stdout.contains("E0215") && stdout.contains("HalfClosed"),
        "expected E0215 mentioning HalfClosed, got: {stdout}"
    );
}

#[test]
fn heap_structs_mutation_traits_impl_and_e0216_compile_fail() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Struct creation, field mutation, and trait/impl static dispatch
    let ok_path = dir.path().join("traits_ok.tek");
    std::fs::write(
        &ok_path,
        r#"
pub struct Counter {
    pub value: i64,
    pub step: i64,
}

pub trait Tickable {
    fn next_val(self) -> i64
}

impl Tickable for Counter {
    fn next_val(self) -> i64 {
        return self.value + self.step
    }
}

test "struct_mutation_and_trait_dispatch" {
    var c = Counter { value: 10, step: 5 }
    assert_eq(c.next_val(), 15)
    c.value = 30
    assert_eq(c.value, 30)
    assert_eq(c.next_val(), 35)
}
"#,
    )
    .expect("write traits_ok");

    let out = Command::new(tektite_bin())
        .args(["test", &ok_path.display().to_string(), "--json"])
        .output()
        .expect("run traits_ok");
    assert!(
        out.status.success(),
        "traits_ok failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 2. Missing trait method in `impl Trait for Type` MUST fail with E0216
    let bad_path = dir.path().join("traits_bad.tek");
    std::fs::write(
        &bad_path,
        r#"
pub struct Empty {
    pub x: i64,
}

pub trait Codec {
    fn encode(self) -> i64
    fn decode(self) -> i64
}

impl Codec for Empty {
    fn encode(self) -> i64 {
        return self.x
    }
}
"#,
    )
    .expect("write traits_bad");

    let bad = Command::new(tektite_bin())
        .args([
            "check",
            &bad_path.display().to_string(),
            "--error-format=json",
        ])
        .output()
        .expect("check traits_bad");
    assert!(!bad.status.success(), "incomplete trait impl must fail");
    let stdout = String::from_utf8_lossy(&bad.stdout);
    assert!(
        stdout.contains("E0216") && stdout.contains("decode"),
        "expected E0216 mentioning `decode`, got: {stdout}"
    );
}

#[test]
fn extern_c_capability_gate_e0305_and_bytes_framing() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Calling extern "C" outside trusted block MUST fail with E0305
    let bad_ffi = dir.path().join("bad_ffi.tek");
    std::fs::write(
        &bad_ffi,
        r#"
extern "C" fn custom_c_syscall(fd: i64) -> i64

pub fn unsafe_call() -> i64 {
    return custom_c_syscall(1)
}
"#,
    )
    .expect("write bad_ffi");

    let bad = Command::new(tektite_bin())
        .args([
            "check",
            &bad_ffi.display().to_string(),
            "--error-format=json",
        ])
        .output()
        .expect("check bad_ffi");
    assert!(!bad.status.success(), "unguarded extern C call must fail");
    let stdout = String::from_utf8_lossy(&bad.stdout);
    assert!(
        stdout.contains("E0305"),
        "expected E0305 for unguarded extern C call, got: {stdout}"
    );

    // 2. Bytes LE/BE framing & slicing
    let bytes_path = dir.path().join("bytes_ok.tek");
    std::fs::write(
        &bytes_path,
        r#"
test "bytes_endian_framing_and_slice" {
    let b = bytes_new()
    let _ = bytes_push_u16_be(b, 443)
    let _ = bytes_push_u32_le(b, 305419896)
    assert_eq(bytes_len(b), 6)
    assert_eq(bytes_read_u16_be(b, 0), 443)
    assert_eq(bytes_read_u32_le(b, 2), 305419896)
    let sub = bytes_slice(b, 2, 6)
    assert_eq(bytes_len(sub), 4)
    assert_eq(bytes_read_u32_le(sub, 0), 305419896)
    let _ = bytes_free(sub)
    let _ = bytes_free(b)
}
"#,
    )
    .expect("write bytes_ok");

    let out = Command::new(tektite_bin())
        .args(["test", &bytes_path.display().to_string(), "--json"])
        .output()
        .expect("run bytes_ok");
    assert!(
        out.status.success(),
        "bytes_ok failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn testing_dx_effect_mocks_fuzz_coverage_and_tek_backtrace() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Effect mocking + deterministic fuzz + coverage
    let mock_path = dir.path().join("mock_fuzz_test.tek");
    std::fs::write(
        &mock_path,
        r#"
test "effect_mocks_http_and_fs_with_fuzz" {
    let _ = test_mock_reset()
    let _ = test_mock_http("https://api.offline.test/v1/health", 200, "{\"ok\":true}")
    let _ = test_mock_fs("/virtual/config.toml", "mode = \"fast\"")

    assert_eq(http_get_status("https://api.offline.test/v1/health"), 200)
    assert_contains(http_get_body("https://api.offline.test/v1/health"), "\"ok\":true")
    assert_eq(fs_exists_str("/virtual/config.toml"), 1)
    assert_contains(fs_read_str("/virtual/config.toml"), "fast")

    let x = test_fuzz_i64(10, 50)
    assert_gt(x, 9)
    assert_lt(x, 51)
    let _ = test_mock_reset()
}
"#,
    )
    .expect("write mock_fuzz_test");

    let out = Command::new(tektite_bin())
        .args([
            "test",
            &mock_path.display().to_string(),
            "--json",
            "--fuzz",
            "15",
            "--coverage",
            "--jobs",
            "2",
        ])
        .output()
        .expect("run mock_fuzz_test");
    assert!(
        out.status.success(),
        "mock_fuzz_test failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("parse json report");
    assert_eq!(report["status"], "ok");
    assert_eq!(report["tests"][0]["fuzz_iterations"], 15);
    assert!(
        report["summary"]["coverage"]["percent"]
            .as_f64()
            .unwrap_or(0.0)
            > 80.0,
        "expected >80% coverage, got: {}",
        report["summary"]["coverage"]
    );

    // 2. Deliberate failure inside nested helper MUST capture `.tek` call-stack backtrace
    let bt_path = dir.path().join("backtrace_test.tek");
    std::fs::write(
        &bt_path,
        r#"
fn inner_check(v: i64) -> i64 {
    assert_eq(v, 999)
    return v
}

fn outer_helper(v: i64) -> i64 {
    return inner_check(v)
}

test "nested_failure_captures_backtrace" {
    let _ = outer_helper(42)
}
"#,
    )
    .expect("write backtrace_test");

    let bt_out = Command::new(tektite_bin())
        .args(["test", &bt_path.display().to_string(), "--json"])
        .output()
        .expect("run backtrace_test");
    assert!(!bt_out.status.success());
    let bt_report: Value = serde_json::from_slice(&bt_out.stdout).expect("parse bt report");
    let frames = bt_report["tests"][0]["failure"]["backtrace"]
        .as_array()
        .expect("backtrace array");
    let joined = frames
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        joined.contains("inner_check") && joined.contains("outer_helper"),
        "expected nested .tek frames in backtrace, got: {joined}"
    );
}

#[test]
fn docgen_and_doctests_work_on_workspace() {
    let ws = repo_root().join("examples/46_workspace_multibin");

    let doc_md = Command::new(tektite_bin())
        .args(["doc", &ws.display().to_string()])
        .output()
        .expect("tektite doc");
    assert!(doc_md.status.success());
    let md = String::from_utf8_lossy(&doc_md.stdout);
    assert!(md.contains("MuxEvent"), "doc missing MuxEvent");
    assert!(md.contains("Framing"), "doc missing Framing");
    assert!(md.contains("start_local_fs"), "doc missing start_local_fs");
    assert!(
        md.contains("build_verified_udp"),
        "doc missing build_verified_udp"
    );

    let doc_json = Command::new(tektite_bin())
        .args(["doc", &ws.display().to_string(), "--json"])
        .output()
        .expect("tektite doc --json");
    assert!(doc_json.status.success());
    let parsed: Value = serde_json::from_slice(&doc_json.stdout).expect("valid doc json");
    assert!(parsed.as_array().is_some_and(|a| a.len() >= 2));

    let doctests = Command::new(tektite_bin())
        .args(["test", &ws.display().to_string(), "--doc", "--json"])
        .output()
        .expect("tektite test --doc");
    assert!(
        doctests.status.success(),
        "doctests failed: {}",
        String::from_utf8_lossy(&doctests.stdout)
    );
    let dt_json: Value = serde_json::from_slice(&doctests.stdout).expect("valid doctest json");
    assert_eq!(dt_json["status"], "ok");
    assert_eq!(dt_json["summary"]["passed"], 3);
}

#[test]
fn lsp_workspace_references_rename_symbols_and_auto_import() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lib_file = dir.path().join("util.tek");
    let app_file = dir.path().join("app.tek");
    let lib_src = "pub fn helper_calc(x: i64) -> i64 {\n    return x + 1\n}\n";
    let app_src = "pub fn main() -> i64 {\n    let m = mux_new()\n    return helper_calc(m)\n}\n";
    std::fs::write(&lib_file, lib_src).expect("write util.tek");
    std::fs::write(&app_file, app_src).expect("write app.tek");

    let root_uri = format!("file://{}", dir.path().display());
    let lib_uri = format!("file://{}", lib_file.display());
    let app_uri = format!("file://{}", app_file.display());

    let mut child = Command::new(tektite_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn tektite lsp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let msgs = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "rootUri": root_uri }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": { "uri": lib_uri, "languageId": "tektite", "version": 1, "text": lib_src }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": { "uri": app_uri, "languageId": "tektite", "version": 1, "text": app_src }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/references",
                "params": {
                    "textDocument": { "uri": lib_uri },
                    "position": { "line": 0, "character": 8 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/prepareRename",
                "params": {
                    "textDocument": { "uri": lib_uri },
                    "position": { "line": 0, "character": 8 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "textDocument/rename",
                "params": {
                    "textDocument": { "uri": lib_uri },
                    "position": { "line": 0, "character": 8 },
                    "newName": "compute_next"
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "workspace/symbol",
                "params": { "query": "helper" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "textDocument/codeAction",
                "params": { "textDocument": { "uri": app_uri } }
            }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];
        for m in &msgs {
            stdin.write_all(&lsp_frame(m)).expect("write lsp frame");
        }
    }

    let output = child.wait_with_output().expect("wait lsp");
    assert!(output.status.success());
    let frames = parse_lsp_frames(&output.stdout);
    let by_id = |id: u64| -> Value {
        frames
            .iter()
            .find(|f| f.get("id").and_then(Value::as_u64) == Some(id))
            .cloned()
            .unwrap_or(Value::Null)
    };

    // 1. Capabilities advertised
    let init = by_id(1);
    assert_eq!(init["result"]["capabilities"]["referencesProvider"], true);
    assert_eq!(
        init["result"]["capabilities"]["workspaceSymbolProvider"],
        true
    );

    // 2. Cross-file references found in both util.tek and app.tek
    let refs = by_id(2)["result"].as_array().cloned().unwrap_or_default();
    assert_eq!(refs.len(), 2, "expected 2 cross-file references: {refs:?}");

    // 3. prepareRename returns exact placeholder
    let prep = by_id(3);
    assert_eq!(prep["result"]["placeholder"], "helper_calc");

    // 4. rename edits both files
    let ren = by_id(4);
    let changes = ren["result"]["changes"].as_object().expect("changes map");
    assert_eq!(changes.len(), 2, "expected edits in 2 files: {changes:?}");

    // 5. workspace/symbol finds helper_calc
    let wsyms = by_id(5)["result"].as_array().cloned().unwrap_or_default();
    assert!(wsyms.iter().any(|s| s["name"] == "helper_calc"));

    // 6. Auto-import quick-fix suggests `import std::mux` for `mux_new()`
    let actions = by_id(6)["result"].as_array().cloned().unwrap_or_default();
    assert!(
        actions
            .iter()
            .any(|a| a["title"].as_str().is_some_and(|t| t.contains("std::mux"))),
        "expected std::mux auto-import action, got: {actions:?}"
    );
}

#[test]
fn workspace_full_test_and_multi_bin_build() {
    let ws = repo_root().join("examples/46_workspace_multibin");

    // 1. Run full workspace test suite in parallel with fuzz + coverage
    let out = Command::new(tektite_bin())
        .args([
            "test",
            &ws.display().to_string(),
            "--json",
            "--coverage",
            "--jobs",
            "4",
            "--fuzz",
            "5",
        ])
        .output()
        .expect("run workspace tests");
    assert!(
        out.status.success(),
        "workspace tests failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).expect("parse workspace test json");
    assert_eq!(rep["status"], "ok");
    assert_eq!(rep["summary"]["passed"], 3);
    assert!(
        rep["summary"]["coverage"]["percent"]
            .as_f64()
            .unwrap_or(0.0)
            > 80.0
    );

    // 2. Build and run native `mux-client` and `mux-server` binaries from `[[bin]]` targets
    let tmp = tempfile::tempdir().expect("tempdir");
    for (bin_name, expected_msg) in [
        ("mux-client", "mux-client: 9P2000.L + TCP mux ready"),
        ("mux-server", "mux-server: ready"),
    ] {
        let out_bin = tmp.path().join(bin_name);
        let build = Command::new(tektite_bin())
            .args([
                "build",
                "--bin",
                bin_name,
                &ws.display().to_string(),
                "-o",
                &out_bin.display().to_string(),
            ])
            .output()
            .expect("build workspace bin");
        assert!(
            build.status.success(),
            "build {bin_name} failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        let run = Command::new(&out_bin).output().expect("exec workspace bin");
        assert!(run.status.success(), "exec {bin_name} failed");
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            stdout.contains(expected_msg),
            "unexpected stdout for {bin_name}: {stdout}"
        );
    }
}
