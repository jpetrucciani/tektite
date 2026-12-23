//! Baked-in unit & E2E/integration testing runtime for `.tek` programs.
//!
//! Designed for fast, deterministic AI coding agent loops:
//! - Structured assertion failures (`kind`, `expected`, `actual`, `diff`, `byte_offset`)
//! - Per-test stdout capture (keeps `--format=json` output 100% machine-readable)
//! - Built-in golden snapshot testing (`assert_snapshot` + `--update-snapshots`)
//! - Hermetic E2E harness: ephemeral `tempdir`, black-box CLI & AOT build/exec runner,
//!   and auto-cleaned ephemeral `127.0.0.1:0` SQLite+HTTP servers.

use crate::http_server::{self, ServerHandle};
use crate::stdlib_abi::{get_str_cloned, insert_str};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFailure {
    pub kind: String,
    pub message: String,
    pub byte_offset: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backtrace: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TestSessionConfig {
    pub snapshot_dir: PathBuf,
    pub project_root: Option<PathBuf>,
    pub update_snapshots: bool,
    pub keep_tmp: bool,
    pub capture_stdout: bool,
    pub seed: u64,
    pub tektite_bin: Option<PathBuf>,
}

impl Default for TestSessionConfig {
    fn default() -> Self {
        Self {
            snapshot_dir: PathBuf::from("tests/__snapshots__"),
            project_root: None,
            update_snapshots: std::env::var("TEKTITE_UPDATE_SNAPSHOTS").is_ok_and(|v| v == "1"),
            keep_tmp: false,
            capture_stdout: false,
            seed: 42,
            tektite_bin: std::env::current_exe().ok(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TestSessionReport {
    pub failure: Option<TestFailure>,
    pub stdout: String,
    pub temp_dirs_kept: Vec<PathBuf>,
    pub executed_lines: Vec<i64>,
    pub heap_allocs: u64,
}

struct ActiveSession {
    config: TestSessionConfig,
    failure: Option<TestFailure>,
    stdout: String,
    temp_dirs: Vec<PathBuf>,
    http_servers: Vec<i64>,
    proc_handles: Vec<i64>,
    http_mocks: HashMap<String, (i64, String)>,
    fs_mocks: HashMap<String, String>,
    fuzz_rng: u64,
    executed_lines: std::collections::BTreeSet<i64>,
}

#[derive(Debug, Clone)]
struct ProcOutput {
    exit_code: i64,
    stdout: String,
    stderr: String,
}

static NEXT_TEST_HANDLE: AtomicI64 = AtomicI64::new(1);
static PROC_TABLE: OnceLock<Mutex<HashMap<i64, ProcOutput>>> = OnceLock::new();
static HTTP_TABLE: OnceLock<Mutex<HashMap<i64, ServerHandle>>> = OnceLock::new();

fn alloc_handle() -> i64 {
    NEXT_TEST_HANDLE.fetch_add(1, Ordering::Relaxed)
}

fn proc_table() -> &'static Mutex<HashMap<i64, ProcOutput>> {
    PROC_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn http_table() -> &'static Mutex<HashMap<i64, ServerHandle>> {
    HTTP_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

thread_local! {
    static ACTIVE_SESSION: RefCell<Option<ActiveSession>> = const { RefCell::new(None) };
    static STANDALONE_FAILURE: RefCell<Option<TestFailure>> = const { RefCell::new(None) };
}

/// Start an isolated test execution session for the current thread.
pub fn begin_test_session(config: TestSessionConfig) {
    crate::composite::clear_call_stack();
    tektite_runtime_core::tasks_core::reset_scoped_effects();
    tektite_runtime_core::tasks_core::reset_alloc_count();
    STANDALONE_FAILURE.with(|c| *c.borrow_mut() = None);
    let seed = config.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    ACTIVE_SESSION.with(|c| {
        *c.borrow_mut() = Some(ActiveSession {
            config,
            failure: None,
            stdout: String::new(),
            temp_dirs: Vec::new(),
            http_servers: Vec::new(),
            proc_handles: Vec::new(),
            http_mocks: HashMap::new(),
            fs_mocks: HashMap::new(),
            fuzz_rng: if seed == 0 { 1 } else { seed },
            executed_lines: std::collections::BTreeSet::new(),
        });
    });
}

/// Finish the active test session, stopping ephemeral servers and cleaning up temp dirs.
#[must_use]
pub fn end_test_session() -> TestSessionReport {
    let heap_allocs = tektite_runtime_core::tasks_core::alloc_count();
    tektite_runtime_core::tasks_core::reset_scoped_effects();
    ACTIVE_SESSION.with(|c| {
        let Some(sess) = c.borrow_mut().take() else {
            let failure = STANDALONE_FAILURE.with(|f| f.borrow_mut().take());
            return TestSessionReport {
                failure,
                stdout: String::new(),
                temp_dirs_kept: Vec::new(),
                executed_lines: Vec::new(),
                heap_allocs,
            };
        };

        // Stop all ephemeral HTTP servers spawned during this test.
        if let Ok(mut tbl) = http_table().lock() {
            for sid in &sess.http_servers {
                if let Some(handle) = tbl.remove(sid) {
                    handle.stop();
                }
            }
        }
        // Release captured process output buffers.
        if let Ok(mut tbl) = proc_table().lock() {
            for pid in &sess.proc_handles {
                tbl.remove(pid);
            }
        }
        // Clean up ephemeral temp directories unless `--keep-tmp` was requested on failure.
        let keep = sess.config.keep_tmp && sess.failure.is_some();
        let mut kept = Vec::new();
        for dir in sess.temp_dirs {
            if keep {
                kept.push(dir);
            } else {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        TestSessionReport {
            failure: sess.failure,
            stdout: sess.stdout,
            temp_dirs_kept: kept,
            executed_lines: sess.executed_lines.into_iter().collect(),
            heap_allocs,
        }
    })
}

/// Record a structured failure (keeps the first failure in the test, matching Rust/Go conventions).
pub fn record_failure(mut failure: TestFailure) {
    if failure.backtrace.is_empty() {
        failure.backtrace = crate::composite::snapshot_call_stack();
    }
    let recorded = ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            if sess.failure.is_none() {
                sess.failure = Some(failure.clone());
            }
            true
        } else {
            false
        }
    });
    if !recorded {
        STANDALONE_FAILURE.with(|c| {
            let mut slot = c.borrow_mut();
            if slot.is_none() {
                *slot = Some(failure);
            }
        });
    }
}

/// Clear any standalone assertion failure (backward-compatible helper).
pub fn clear_failure() {
    STANDALONE_FAILURE.with(|c| *c.borrow_mut() = None);
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.failure = None;
        }
    });
}

/// Take the current structured failure, if any.
#[must_use]
pub fn take_structured_failure() -> Option<TestFailure> {
    let from_sess = ACTIVE_SESSION.with(|c| c.borrow_mut().as_mut().and_then(|s| s.failure.take()));
    from_sess.or_else(|| STANDALONE_FAILURE.with(|c| c.borrow_mut().take()))
}

/// If a test session is actively capturing stdout, append `line` and return `true`.
pub(crate) fn capture_print_line(line: &str) -> bool {
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut()
            && sess.config.capture_stdout
        {
            sess.stdout.push_str(line);
            sess.stdout.push('\n');
            return true;
        }
        false
    })
}

/// Compute a concise, readable line-by-line diff between expected and actual strings.
#[must_use]
pub fn format_str_diff(expected: &str, actual: &str) -> String {
    let exp_lines: Vec<&str> = expected.lines().collect();
    let act_lines: Vec<&str> = actual.lines().collect();
    let max_len = exp_lines.len().max(act_lines.len());
    let mut out = String::new();
    for i in 0..max_len {
        let e = exp_lines.get(i).copied();
        let a = act_lines.get(i).copied();
        match (e, a) {
            (Some(el), Some(al)) if el == al => {
                out.push_str("  ");
                out.push_str(el);
                out.push('\n');
            }
            (Some(el), Some(al)) => {
                out.push_str("- ");
                out.push_str(el);
                out.push('\n');
                out.push_str("+ ");
                out.push_str(al);
                out.push('\n');
            }
            (Some(el), None) => {
                out.push_str("- ");
                out.push_str(el);
                out.push('\n');
            }
            (None, Some(al)) => {
                out.push_str("+ ");
                out.push_str(al);
                out.push('\n');
            }
            (None, None) => {}
        }
    }
    out.trim_end_matches('\n').to_string()
}

fn sanitize_snapshot_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "snapshot".to_string()
    } else {
        s
    }
}

fn split_args(args: &str) -> Vec<String> {
    if args.contains('\0') {
        args.split('\0')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else {
        args.split_whitespace().map(ToString::to_string).collect()
    }
}

fn current_tektite_bin() -> PathBuf {
    ACTIVE_SESSION
        .with(|c| {
            c.borrow()
                .as_ref()
                .and_then(|s| s.config.tektite_bin.clone())
        })
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("tektite"))
}

fn create_tracked_tempdir(prefix: &str) -> Option<PathBuf> {
    let unique = alloc_handle();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("tektite_test_{prefix}_{pid}_{unique}_{nanos}"));
    std::fs::create_dir_all(&dir).ok()?;
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.temp_dirs.push(dir.clone());
        }
    });
    Some(dir)
}

fn store_proc_output(out: ProcOutput) -> i64 {
    let id = alloc_handle();
    if let Ok(mut tbl) = proc_table().lock() {
        tbl.insert(id, out);
    }
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.proc_handles.push(id);
        }
    });
    id
}

// ============================================================================
// C-ABI Rich Assertions (callable from Cranelift JIT & AOT `.tek` tests)
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_ne_i64(actual: i64, unexpected: i64, byte_off: i64) -> i64 {
    if actual == unexpected {
        record_failure(TestFailure {
            kind: "assert_ne".to_string(),
            message: format!("assert_ne failed: both sides equal {actual}"),
            byte_offset: byte_off,
            expected: Some(format!("!= {unexpected}")),
            actual: Some(actual.to_string()),
            diff: None,
            backtrace: Vec::new(),
        });
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_gt_i64(lhs: i64, rhs: i64, byte_off: i64) -> i64 {
    if lhs <= rhs {
        record_failure(TestFailure {
            kind: "assert_gt".to_string(),
            message: format!("assert_gt failed: expected {lhs} > {rhs}"),
            byte_offset: byte_off,
            expected: Some(format!("> {rhs}")),
            actual: Some(lhs.to_string()),
            diff: None,
            backtrace: Vec::new(),
        });
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_lt_i64(lhs: i64, rhs: i64, byte_off: i64) -> i64 {
    if lhs >= rhs {
        record_failure(TestFailure {
            kind: "assert_lt".to_string(),
            message: format!("assert_lt failed: expected {lhs} < {rhs}"),
            byte_offset: byte_off,
            expected: Some(format!("< {rhs}")),
            actual: Some(lhs.to_string()),
            diff: None,
            backtrace: Vec::new(),
        });
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_str_eq(actual_id: i64, expected_id: i64, byte_off: i64) -> i64 {
    let actual = get_str_cloned(actual_id).unwrap_or_default();
    let expected = get_str_cloned(expected_id).unwrap_or_default();
    if actual != expected {
        let diff = format_str_diff(&expected, &actual);
        record_failure(TestFailure {
            kind: "assert_str_eq".to_string(),
            message: format!("assert_str_eq failed: expected `{expected}`, got `{actual}`"),
            byte_offset: byte_off,
            expected: Some(expected),
            actual: Some(actual),
            diff: Some(diff),
            backtrace: Vec::new(),
        });
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_contains(haystack_id: i64, needle_id: i64, byte_off: i64) -> i64 {
    let haystack = get_str_cloned(haystack_id).unwrap_or_default();
    let needle = get_str_cloned(needle_id).unwrap_or_default();
    if !haystack.contains(&needle) {
        record_failure(TestFailure {
            kind: "assert_contains".to_string(),
            message: format!("assert_contains failed: `{haystack}` does not contain `{needle}`"),
            byte_offset: byte_off,
            expected: Some(format!("contains `{needle}`")),
            actual: Some(haystack),
            diff: None,
            backtrace: Vec::new(),
        });
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_snapshot(name_id: i64, actual_id: i64, byte_off: i64) -> i64 {
    let name = get_str_cloned(name_id).unwrap_or_else(|| "snapshot".to_string());
    let actual = get_str_cloned(actual_id).unwrap_or_default();
    let (snap_dir, update) = ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow().as_ref() {
            (
                sess.config.snapshot_dir.clone(),
                sess.config.update_snapshots,
            )
        } else {
            (
                PathBuf::from("tests/__snapshots__"),
                std::env::var("TEKTITE_UPDATE_SNAPSHOTS").is_ok_and(|v| v == "1"),
            )
        }
    });
    let snap_file = snap_dir.join(format!("{}.snap", sanitize_snapshot_name(&name)));

    if update {
        if let Some(parent) = snap_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(&snap_file, &actual) {
            record_failure(TestFailure {
                kind: "assert_snapshot".to_string(),
                message: format!("failed to write snapshot {}: {e}", snap_file.display()),
                byte_offset: byte_off,
                expected: None,
                actual: Some(actual),
                diff: None,
                backtrace: Vec::new(),
            });
            return 1;
        }
        return 0;
    }

    match std::fs::read_to_string(&snap_file) {
        Ok(expected) if expected == actual => 0,
        Ok(expected) => {
            let diff = format_str_diff(&expected, &actual);
            record_failure(TestFailure {
                kind: "assert_snapshot".to_string(),
                message: format!(
                    "snapshot `{name}` mismatch ({}); rerun with `tektite test --update-snapshots` if intentional",
                    snap_file.display()
                ),
                byte_offset: byte_off,
                expected: Some(expected),
                actual: Some(actual),
                diff: Some(diff),
                backtrace: Vec::new(),
            });
            1
        }
        Err(_) => {
            record_failure(TestFailure {
                kind: "assert_snapshot".to_string(),
                message: format!(
                    "missing snapshot `{name}` ({}); create it with `tektite test --update-snapshots`",
                    snap_file.display()
                ),
                byte_offset: byte_off,
                expected: Some("<missing snapshot>".to_string()),
                actual: Some(actual),
                diff: None,
                backtrace: Vec::new(),
            });
            1
        }
    }
}

// ============================================================================
// C-ABI E2E & Integration Harness Intrinsics (`std::test`)
// ============================================================================

/// Returns the active deterministic test seed (`--seed=N`).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_seed() -> i64 {
    ACTIVE_SESSION.with(|c| c.borrow().as_ref().map_or(42, |s| s.config.seed as i64))
}

/// Create an isolated ephemeral temp directory (auto-removed when the test ends).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_tempdir() -> i64 {
    match create_tracked_tempdir("dir") {
        Some(p) => insert_str(p.to_string_lossy().into_owned()),
        None => insert_str(String::new()),
    }
}

/// Join a directory path and relative sub-path cleanly.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_path_join(dir_id: i64, rel_id: i64) -> i64 {
    let dir = get_str_cloned(dir_id).unwrap_or_default();
    let rel = get_str_cloned(rel_id).unwrap_or_default();
    let joined = Path::new(&dir).join(rel);
    insert_str(joined.to_string_lossy().into_owned())
}

/// Run an external OS command as an isolated child process and return a `proc_id` handle.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_run_cmd(cmd_id: i64, args_id: i64) -> i64 {
    let cmd = get_str_cloned(cmd_id).unwrap_or_default();
    let args = get_str_cloned(args_id).unwrap_or_default();
    let output = Command::new(&cmd).args(split_args(&args)).output();
    match output {
        Ok(o) => store_proc_output(ProcOutput {
            exit_code: i64::from(o.status.code().unwrap_or(-1)),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }),
        Err(e) => store_proc_output(ProcOutput {
            exit_code: -127,
            stdout: String::new(),
            stderr: format!("spawn `{cmd}` failed: {e}"),
        }),
    }
}

fn resolve_tek_path(raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() || p.exists() {
        return p;
    }
    if let Some(root) = ACTIVE_SESSION.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|s| s.config.project_root.clone())
    }) {
        let candidate = root.join(&p);
        if candidate.exists() {
            return candidate;
        }
    }
    p
}

/// Black-box E2E runner: executes `tektite run <path> -- <args>` as a child process.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_run_tek(path_id: i64, args_id: i64) -> i64 {
    let raw_path = get_str_cloned(path_id).unwrap_or_default();
    let tek_path = resolve_tek_path(&raw_path);
    let args = get_str_cloned(args_id).unwrap_or_default();
    let bin = current_tektite_bin();
    let mut cmd = Command::new(&bin);
    cmd.arg("run").arg("--jit").arg(&tek_path);
    let parsed_args = split_args(&args);
    if !parsed_args.is_empty() {
        cmd.arg("--").args(parsed_args);
    }
    match cmd.output() {
        Ok(o) => store_proc_output(ProcOutput {
            exit_code: i64::from(o.status.code().unwrap_or(-1)),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }),
        Err(e) => store_proc_output(ProcOutput {
            exit_code: -127,
            stdout: String::new(),
            stderr: format!("tektite run `{}` failed: {e}", tek_path.display()),
        }),
    }
}

/// Full AOT E2E runner: compiles `<path>` via `tektite build` into an ephemeral native binary
/// and executes that standalone ELF directly as a child process.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_build_and_exec(path_id: i64, args_id: i64) -> i64 {
    let raw_path = get_str_cloned(path_id).unwrap_or_default();
    let tek_path = resolve_tek_path(&raw_path);
    let args = get_str_cloned(args_id).unwrap_or_default();
    let bin = current_tektite_bin();
    let Some(dir) = create_tracked_tempdir("aot") else {
        return store_proc_output(ProcOutput {
            exit_code: -126,
            stdout: String::new(),
            stderr: "failed to create temp directory for AOT build".to_string(),
        });
    };
    let out_bin = dir.join("e2e_app");
    let build = Command::new(&bin)
        .arg("build")
        .arg(&tek_path)
        .arg("-o")
        .arg(&out_bin)
        .output();
    match build {
        Ok(bo) if bo.status.success() => {
            match Command::new(&out_bin).args(split_args(&args)).output() {
                Ok(o) => store_proc_output(ProcOutput {
                    exit_code: i64::from(o.status.code().unwrap_or(-1)),
                    stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                }),
                Err(e) => store_proc_output(ProcOutput {
                    exit_code: -127,
                    stdout: String::new(),
                    stderr: format!("exec built binary failed: {e}"),
                }),
            }
        }
        Ok(bo) => store_proc_output(ProcOutput {
            exit_code: i64::from(bo.status.code().unwrap_or(-125)),
            stdout: String::from_utf8_lossy(&bo.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&bo.stderr).into_owned(),
        }),
        Err(e) => store_proc_output(ProcOutput {
            exit_code: -127,
            stdout: String::new(),
            stderr: format!("tektite build `{}` failed: {e}", tek_path.display()),
        }),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_proc_exit(run_id: i64) -> i64 {
    proc_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&run_id).map(|o| o.exit_code))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_proc_stdout(run_id: i64) -> i64 {
    let s = proc_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&run_id).map(|o| o.stdout.clone()))
        .unwrap_or_default();
    insert_str(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_proc_stderr(run_id: i64) -> i64 {
    let s = proc_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&run_id).map(|o| o.stderr.clone()))
        .unwrap_or_default();
    insert_str(s)
}

/// Spawn an ephemeral SQLite-WAL HTTP server on `127.0.0.1:0` (auto-stopped when test ends).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_http_start() -> i64 {
    let Some(dir) = create_tracked_tempdir("http") else {
        return -1;
    };
    let db_path = dir.join("test.db");
    let Ok(handle) = http_server::spawn_server("127.0.0.1:0", &db_path) else {
        return -2;
    };
    let addr = handle.addr;
    // Wait briefly until the listener is ready.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let id = alloc_handle();
    if let Ok(mut tbl) = http_table().lock() {
        tbl.insert(id, handle);
    }
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.http_servers.push(id);
        }
    });
    id
}

/// Build `http://127.0.0.1:<port><path>` for an ephemeral test HTTP server handle.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_http_url(srv_id: i64, path_id: i64) -> i64 {
    let rel = get_str_cloned(path_id).unwrap_or_else(|| "/".to_string());
    let addr = http_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv_id).map(|h| h.addr));
    let Some(addr) = addr else {
        return insert_str(String::new());
    };
    let normalized = if rel.starts_with('/') {
        rel
    } else {
        format!("/{rel}")
    };
    insert_str(format!("http://{addr}{normalized}"))
}

/// Send an HTTP POST with JSON payload and return the HTTP status code.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_http_post_status(url_id: i64, body_id: i64) -> i64 {
    let Some(url) = get_str_cloned(url_id) else {
        return -1;
    };
    if let Some((status, _)) = lookup_http_mock(&url) {
        return status;
    }
    let body = get_str_cloned(body_id).unwrap_or_default();
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return -2;
    };
    match client
        .post(&url)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
    {
        Ok(resp) => i64::from(resp.status().as_u16()),
        Err(_) => -3,
    }
}

/// Send an HTTP POST with JSON payload and return the response body string handle.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_http_post_body(url_id: i64, body_id: i64) -> i64 {
    let Some(url) = get_str_cloned(url_id) else {
        return insert_str(String::new());
    };
    if let Some((_, resp_body)) = lookup_http_mock(&url) {
        return insert_str(resp_body);
    }
    let body = get_str_cloned(body_id).unwrap_or_default();
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return insert_str(String::new());
    };
    match client
        .post(&url)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .and_then(|r| r.text())
    {
        Ok(text) => insert_str(text),
        Err(_) => insert_str(String::new()),
    }
}

/// Check if the active test session (or `with Loopback` scope) has registered an HTTP mock for `url`.
pub(crate) fn lookup_http_mock(url: &str) -> Option<(i64, String)> {
    if let Some(hit) = tektite_runtime_core::tasks_core::loopback_lookup(url) {
        return Some(hit);
    }
    ACTIVE_SESSION.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|s| s.http_mocks.get(url).cloned())
    })
}

/// Check if the active test session (or `with MemFs` scope) has registered a virtual FS mock for `path`.
pub(crate) fn lookup_fs_mock(path: &str) -> Option<String> {
    if let Some(hit) = tektite_runtime_core::tasks_core::memfs_read(path) {
        return Some(hit);
    }
    ACTIVE_SESSION.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|s| s.fs_mocks.get(path).cloned())
    })
}

/// Register an in-memory HTTP effect mock for the active `with Loopback` scope or test session (`0` = ok).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_mock_http(url_id: i64, status: i64, body_id: i64) -> i64 {
    let url = get_str_cloned(url_id).unwrap_or_default();
    let body = get_str_cloned(body_id).unwrap_or_default();
    if tektite_runtime_core::tasks_core::loopback_register(&url, status, &body) {
        return 0;
    }
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.http_mocks.insert(url, (status, body));
            return 0;
        }
        -1
    })
}

/// Register an in-memory filesystem effect mock for the active `with MemFs` scope or test session (`0` = ok).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_mock_fs(path_id: i64, content_id: i64) -> i64 {
    let path = get_str_cloned(path_id).unwrap_or_default();
    let content = get_str_cloned(content_id).unwrap_or_default();
    if tektite_runtime_core::tasks_core::memfs_write(&path, &content) {
        return 0;
    }
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.fs_mocks.insert(path, content);
            return 0;
        }
        -1
    })
}

/// Return the current thread's heap allocation count since test start or last `test_budget_reset()`.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_alloc_count() -> i64 {
    tektite_runtime_core::tasks_core::alloc_count() as i64
}

/// Reset the current thread's heap allocation counter to zero.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_budget_reset() -> i64 {
    tektite_runtime_core::tasks_core::reset_alloc_count();
    0
}

/// Assert that heap allocations on the current thread do not exceed `max_allocs`.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_max_allocs(max_allocs: i64) -> i64 {
    let actual = tektite_runtime_core::tasks_core::alloc_count() as i64;
    if actual <= max_allocs {
        return 1;
    }
    record_failure(TestFailure {
        kind: "budget_exceeded".to_string(),
        message: format!(
            "heap allocation budget exceeded: performed {actual} allocation(s), budget allows at most {max_allocs}"
        ),
        byte_offset: 0,
        expected: Some(format!("<= {max_allocs}")),
        actual: Some(actual.to_string()),
        diff: None,
        backtrace: Vec::new(),
    });
    0
}

/// Clear all active HTTP and FS mocks in the current test session.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_mock_reset() -> i64 {
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.http_mocks.clear();
            sess.fs_mocks.clear();
            return 0;
        }
        -1
    })
}

/// Deterministic SplitMix64 integer generator in `[min, max]` driven by `--seed` (for `--fuzz`).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_fuzz_i64(min: i64, max: i64) -> i64 {
    if max <= min {
        return min;
    }
    let next = ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.fuzz_rng = sess.fuzz_rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = sess.fuzz_rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        } else {
            42
        }
    });
    let span = (max as i128 - min as i128 + 1) as u128;
    (min as i128 + (u128::from(next) % span) as i128) as i64
}

/// Coverage probe: record that byte offset / line `loc` executed during the active test.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cov_hit(loc: i64) -> i64 {
    ACTIVE_SESSION.with(|c| {
        if let Some(sess) = c.borrow_mut().as_mut() {
            sess.executed_lines.insert(loc);
        }
    });
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_assertions_and_snapshots_roundtrip() {
        let dir = create_tracked_tempdir("unit_snap").expect("tempdir");
        begin_test_session(TestSessionConfig {
            snapshot_dir: dir.clone(),
            project_root: None,
            update_snapshots: true,
            keep_tmp: false,
            capture_stdout: true,
            seed: 99,
            tektite_bin: None,
        });
        assert_eq!(tk_rt_test_seed(), 99);
        assert!(capture_print_line("captured-line"));
        let name = insert_str("hello_snap".to_string());
        let val = insert_str("line1\nline2".to_string());
        tk_rt_assert_snapshot(name, val, 10);
        let rep = end_test_session();
        assert!(rep.failure.is_none());
        assert_eq!(rep.stdout, "captured-line\n");

        // Now verify snapshot mismatch yields a structured diff.
        begin_test_session(TestSessionConfig {
            snapshot_dir: dir.clone(),
            project_root: None,
            update_snapshots: false,
            keep_tmp: false,
            capture_stdout: false,
            seed: 99,
            tektite_bin: None,
        });
        let wrong = insert_str("line1\nline3".to_string());
        tk_rt_assert_snapshot(name, wrong, 20);
        let rep2 = end_test_session();
        let fail = rep2.failure.expect("should fail on snapshot diff");
        assert_eq!(fail.kind, "assert_snapshot");
        assert!(fail.diff.as_deref().unwrap_or("").contains("- line2"));
        assert!(fail.diff.as_deref().unwrap_or("").contains("+ line3"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_http_server_e2e_and_auto_teardown() {
        begin_test_session(TestSessionConfig::default());
        let srv = tk_rt_test_http_start();
        assert!(srv > 0);
        let url_health = tk_rt_test_http_url(srv, insert_str("/healthz".to_string()));
        assert_eq!(crate::stdlib_abi::tk_rt_http_get_status(url_health), 200);
        let url_items = tk_rt_test_http_url(srv, insert_str("/api/v1/items".to_string()));
        let post_status = tk_rt_test_http_post_status(
            url_items,
            insert_str(r#"{"name":"widget","qty":3,"price":12.5}"#.to_string()),
        );
        assert_eq!(post_status, 201);
        let rep = end_test_session();
        assert!(rep.failure.is_none());
    }
}
