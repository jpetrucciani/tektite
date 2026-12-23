//! End-to-end tests for Tektite's 5 DX, Concurrency, and Anti-Drift upgrades:
//! 1. Compile-time `with` effect handlers (`with Fs = MemFs`, `with Net = Loopback`,
//!    `with Tasks = Deterministic`, and zero-cost static dispatch `with Store = FakeStore`)
//! 2. Transitive call-graph selective test skipping (`tektite test --changed`)
//! 3. Structured concurrency (`task_scope_*`, `task_spawn`, `task_cancel`, `task_race2` + virtual clock)
//! 4. Heap allocation budgets in tests (`budget(max_heap_allocs = N)` + `assert_max_allocs`)
//! 5. Live code-query CLI (`tektite map`, `tektite show`) + automated `editor_drift` & `skill_drift` guards

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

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

#[test]
fn with_effect_handlers_memfs_loopback_and_static_dispatch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("effects_test.tek");
    std::fs::write(
        &src_path,
        r#"
effect Store {
    fn get(key: i64) -> i64
}

pub struct FakeStore {
    pub tag: i64,
}

impl FakeStore {
    pub fn get(key: i64) -> i64 {
        return key + 100
    }
}

fn read_cfg() -> Str needs { Fs } {
    return fs_read_str("/virtual/page_size.txt")
}

test "scoped_memfs_loopback_and_static_effect_dispatch" {
    // 1. Scoped MemFs: writes stay in memory and vanish on scope exit
    assert_eq(fs_exists_str("/virtual/page_size.txt"), 0)
    with Fs = MemFs {
        assert_eq(fs_write_str("/virtual/page_size.txt", "50"), 2)
        assert_eq(fs_exists_str("/virtual/page_size.txt"), 1)
        assert_eq(str_eq(read_cfg(), "50"), 1)
    }
    assert_eq(fs_exists_str("/virtual/page_size.txt"), 0)

    // 2. Shorthand `with Loopback` isolates HTTP mocks to the block
    with Loopback {
        let _ = test_mock_http("http://local/users/42", 200, "Ada")
        assert_eq(http_get_status("http://local/users/42"), 200)
        assert_eq(str_eq(http_get_body("http://local/users/42"), "Ada"), 1)
    }

    // 3. Compile-time zero-overhead static dispatch for user-defined effects
    with Store = FakeStore {
        assert_eq(Store.get(42), 142)
    }
}

pub fn main() -> i64 {
    with MemFs {
        let _ = fs_write_str("/mem/hello.txt", "hi")
        assert_eq(str_eq(fs_read_str("/mem/hello.txt"), "hi"), 1)
    }
    assert_eq(fs_exists_str("/mem/hello.txt"), 0)
    with Store = FakeStore {
        assert_eq(Store.get(7), 107)
    }
    let _ = str_print("EFFECTS_OK")
    return 0
}
"#,
    )
    .expect("write effects_test.tek");

    // Verify in Cranelift JIT (`tektite test`)
    let jit = Command::new(tektite_bin())
        .args(["test", &src_path.display().to_string(), "--json"])
        .output()
        .expect("run jit test");
    assert!(
        jit.status.success(),
        "effects JIT test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );

    // Verify in AOT C11 (`tektite build --release`)
    let bin = tmp.path().join("effects_aot");
    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            &src_path.display().to_string(),
            "-o",
            &bin.display().to_string(),
        ])
        .output()
        .expect("build effects_aot");
    assert!(
        build.status.success(),
        "effects AOT build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("exec effects_aot");
    assert!(run.status.success());
    assert!(String::from_utf8_lossy(&run.stdout).contains("EFFECTS_OK"));
}

#[test]
fn call_graph_selective_test_skipping_with_changed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("selective_test.tek");

    let write_ver = |b_val: i64| {
        std::fs::write(
            &src_path,
            format!(
                r#"
fn helper_a() -> i64 {{
    return 10
}}

fn helper_b() -> i64 {{
    return {b_val}
}}

test "test_a_only" {{
    assert_eq(helper_a(), 10)
}}

test "test_b_only" {{
    assert_eq(helper_b(), {b_val})
}}
"#
            ),
        )
        .expect("write selective_test.tek");
    };

    write_ver(20);
    let run1 = Command::new(tektite_bin())
        .args([
            "test",
            &src_path.display().to_string(),
            "--changed",
            "--json",
        ])
        .output()
        .expect("first changed test run");
    assert!(
        run1.status.success(),
        "run1 failed: {}",
        String::from_utf8_lossy(&run1.stdout)
    );
    let r1: Value = serde_json::from_slice(&run1.stdout).expect("parse run1 json");
    assert_eq!(r1["summary"]["passed"], 2);
    assert_eq!(r1["summary"]["cached"], 0);

    // Edit ONLY `helper_b` and `test_b_only`; `test_a_only` MUST be skipped as cached!
    write_ver(21);
    let run2 = Command::new(tektite_bin())
        .args([
            "test",
            &src_path.display().to_string(),
            "--changed",
            "--json",
        ])
        .output()
        .expect("second changed test run");
    assert!(
        run2.status.success(),
        "run2 failed: {}",
        String::from_utf8_lossy(&run2.stdout)
    );
    let r2: Value = serde_json::from_slice(&run2.stdout).expect("parse run2 json");
    assert_eq!(
        r2["summary"]["cached"], 1,
        "expected test_a_only to stay cached after editing helper_b: {r2}"
    );
    assert_eq!(
        r2["summary"]["passed"], 1,
        "expected only test_b_only to re-run: {r2}"
    );
    let tests = r2["tests"].as_array().expect("tests array");
    let ta = tests.iter().find(|t| t["name"] == "test_a_only").unwrap();
    let tb = tests.iter().find(|t| t["name"] == "test_b_only").unwrap();
    assert_eq!(ta["status"], "cached");
    assert_eq!(tb["status"], "pass");
}

#[test]
fn structured_concurrency_scopes_and_deterministic_race() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("tasks_race_test.tek");
    std::fs::write(
        &src_path,
        r#"
import std::tasks

fn slow_replica(base: i64) -> i64 {
    let _ = task_sleep_ms(40)
    return base + 1
}

fn fast_replica(base: i64) -> i64 {
    let _ = task_sleep_ms(10)
    return base + 2
}

fn scoped_worker(ch: i64) -> i64 {
    let _ = chan_send(ch, 77)
    return 1
}

test "deterministic_race_and_structured_scope" {
    // 1. Deterministic race: 10ms branch beats 40ms branch instantaneously in virtual time
    with Tasks = Deterministic {
        let winner_val = task_race2(slow_replica, 100, fast_replica, 200)
        assert_eq(winner_val, 202)
        assert_eq(race2_winner(), 1)
        assert_eq(virtual_now_ms(), 10)
    }

    // 2. Real structured concurrency scope + cooperative cancellation token
    let ch = chan_new(4)
    let sc = scope_begin()
    assert(sc > 0)
    assert_eq(is_cancelled(sc), 0)
    assert(task_spawn(sc, scoped_worker, ch) > 0)
    assert_eq(scope_end(sc), 1)
    assert_eq(chan_recv(ch), 77)
    chan_close(ch)

    let sc2 = scope_begin()
    assert_eq(cancel(sc2), 0)
    assert_eq(is_cancelled(sc2), 1)
    assert_eq(scope_end(sc2), 0)
}

pub fn main() -> i64 {
    with Deterministic {
        let res = task_race2(slow_replica, 10, fast_replica, 20)
        assert_eq(res, 22)
        assert_eq(task_race2_winner(), 1)
        assert_eq(task_virtual_now_ms(), 10)
    }
    let _ = str_print("TASKS_OK")
    return 0
}
"#,
    )
    .expect("write tasks_race_test.tek");

    let jit = Command::new(tektite_bin())
        .args(["test", &src_path.display().to_string(), "--json"])
        .output()
        .expect("run tasks jit test");
    assert!(
        jit.status.success(),
        "tasks JIT test failed:\n{}",
        String::from_utf8_lossy(&jit.stdout)
    );

    let bin = tmp.path().join("tasks_aot");
    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            &src_path.display().to_string(),
            "-o",
            &bin.display().to_string(),
        ])
        .output()
        .expect("build tasks_aot");
    assert!(
        build.status.success(),
        "tasks AOT build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("exec tasks_aot");
    assert!(run.status.success());
    assert!(String::from_utf8_lossy(&run.stdout).contains("TASKS_OK"));
}

#[test]
fn allocation_budgets_enforce_zero_alloc_hot_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("budget_test.tek");
    std::fs::write(
        &src_path,
        r#"
fn hot_sum(n: i64) -> i64 {
    var acc = 0
    var i = 0
    while i < n {
        acc = acc + i
        i = i + 1
    }
    return acc
}

budget(max_heap_allocs = 0)
test "zero_alloc_hot_path_passes" {
    assert_eq(hot_sum(100), 4950)
    assert_eq(test_alloc_count(), 0)
    assert_eq(assert_max_allocs(0), 1)
}

budget(max_heap_allocs = 0)
test "allocating_vec_fails_budget" {
    let v = vec_new()
    vec_push(v, 42)
    assert_eq(vec_len(v), 1)
}
"#,
    )
    .expect("write budget_test.tek");

    let out = Command::new(tektite_bin())
        .args(["test", &src_path.display().to_string(), "--json"])
        .output()
        .expect("run budget test");
    assert!(!out.status.success(), "second test must fail budget check");
    let report: Value = serde_json::from_slice(&out.stdout).expect("parse budget report");
    assert_eq!(report["summary"]["passed"], 1);
    assert_eq!(report["summary"]["failed"], 1);
    let tests = report["tests"].as_array().expect("tests");
    let t_pass = tests
        .iter()
        .find(|t| t["name"] == "zero_alloc_hot_path_passes")
        .unwrap();
    let t_fail = tests
        .iter()
        .find(|t| t["name"] == "allocating_vec_fails_budget")
        .unwrap();
    assert_eq!(t_pass["status"], "pass");
    assert_eq!(t_fail["status"], "fail");
    assert_eq!(t_fail["failure"]["kind"], "budget_exceeded");
    assert_eq!(t_fail["failure"]["expected"], "<= 0");
}

#[test]
fn tektite_map_and_show_query_live_code() {
    let tasks_std = repo_root().join("std/tasks.tek");

    let map_out = Command::new(tektite_bin())
        .args(["map", &tasks_std.display().to_string(), "--docs", "--json"])
        .output()
        .expect("run tektite map");
    assert!(
        map_out.status.success(),
        "tektite map failed: {}",
        String::from_utf8_lossy(&map_out.stderr)
    );
    let map_json: Value = serde_json::from_slice(&map_out.stdout).expect("parse map json");
    let items = map_json[0]["items"].as_array().expect("items");
    assert!(
        items.iter().any(|i| i["name"] == "sleep_ms"),
        "expected sleep_ms in tektite map output: {map_json}"
    );

    let show_out = Command::new(tektite_bin())
        .args([
            "show",
            "std::tasks::race2_winner",
            &tasks_std.display().to_string(),
            "--docs",
            "--json",
        ])
        .output()
        .expect("run tektite show");
    assert!(
        show_out.status.success(),
        "tektite show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_json: Value = serde_json::from_slice(&show_out.stdout).expect("parse show json");
    assert_eq!(show_json[0]["name"], "race2_winner");
    assert!(
        show_json[0]["signature"]
            .as_str()
            .unwrap_or("")
            .contains("pub fn race2_winner() -> i64")
    );
}

#[test]
fn editor_grammar_and_skill_drift_guards() {
    let root = repo_root();

    // 1. Extract authoritative keywords directly from `crates/tektite-syntax/src/lexer.rs` (`lex_ident`)
    let lexer_src = std::fs::read_to_string(root.join("crates/tektite-syntax/src/lexer.rs"))
        .expect("read lexer.rs");
    let lex_ident_part = lexer_src
        .split("fn lex_ident")
        .nth(1)
        .expect("find lex_ident");
    let mut keywords: Vec<String> = Vec::new();
    for line in lex_ident_part.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('"')
            && let Some((kw, after)) = rest.split_once('"')
            && after.contains("=> TokenKind::")
        {
            keywords.push(kw.to_string());
        }
    }
    assert!(
        keywords.len() >= 35,
        "expected >=35 lexer keywords, found {}",
        keywords.len()
    );

    // Every compiler keyword must stay in sync across VS Code, Tree-sitter, Zed, Chroma, and Rouge!
    let grammar_files = [
        "editors/vscode/syntaxes/tektite.tmLanguage.json",
        "editors/tree-sitter-tektite/grammar.js",
        "editors/tree-sitter-tektite/queries/highlights.scm",
        "editors/zed/languages/tektite/highlights.scm",
        "editors/forges/chroma/tektite.xml",
        "editors/forges/rouge/tektite.rb",
    ];
    for rel in grammar_files {
        let body = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let is_scm = rel.ends_with(".scm");
        for kw in &keywords {
            let needle = if is_scm && matches!(kw.as_str(), "true" | "false") {
                "boolean_literal"
            } else if is_scm && kw == "null" {
                "null_literal"
            } else {
                kw.as_str()
            };
            assert!(
                body.contains(needle),
                "editor grammar drift: keyword `{kw}` from lexer.rs is missing in `{rel}`"
            );
        }
    }

    // 2. Verify `skills/tektite/SKILL.md` stays in sync with core CLI verbs and its ```tek examples check cleanly
    let skill_src =
        std::fs::read_to_string(root.join("skills/tektite/SKILL.md")).expect("read SKILL.md");
    for verb in [
        "tektite check",
        "tektite inspect",
        "tektite lint",
        "tektite fmt",
        "tektite test",
        "tektite map",
        "tektite show",
        "tektite build",
        "tektite sim",
        "tektite verify",
    ] {
        assert!(
            skill_src.contains(verb),
            "skill drift: `{verb}` is missing from skills/tektite/SKILL.md"
        );
    }

    // Extract and typecheck every fenced ```tek block in SKILL.md!
    let mut in_tek = false;
    let mut cur_block = String::new();
    let mut block_idx = 0usize;
    let tmp = tempfile::tempdir().expect("tempdir");
    for line in skill_src.lines() {
        let t = line.trim();
        if !in_tek && t == "```tek" {
            in_tek = true;
            cur_block.clear();
        } else if in_tek && t == "```" {
            in_tek = false;
            block_idx += 1;
            let fpath = tmp.path().join(format!("skill_ex_{block_idx}.tek"));
            std::fs::write(&fpath, &cur_block).expect("write skill example");
            let chk = Command::new(tektite_bin())
                .args(["check", &fpath.display().to_string()])
                .output()
                .expect("check skill example");
            assert!(
                chk.status.success(),
                "skill_drift: SKILL.md ```tek block #{block_idx} failed `tektite check`:\n{}\n{}",
                String::from_utf8_lossy(&chk.stdout),
                String::from_utf8_lossy(&chk.stderr)
            );
        } else if in_tek {
            cur_block.push_str(line);
            cur_block.push('\n');
        }
    }
    assert!(
        block_idx >= 1,
        "expected at least one ```tek block in SKILL.md"
    );
}
