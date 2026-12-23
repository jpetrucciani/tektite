//! Baked-in unit & E2E/integration test runner for `.tek` projects (`tektite test`).
//!
//! Designed for sub-second developer and AI coding-agent feedback loops:
//! - Zero-config single-file or project-wide `.tek` discovery (unit vs E2E classification)
//! - Structured JSON output (`--json` / `--format=json`) with exact `file:line:col`,
//!   source line snippet, `expected`/`actual`/`diff`, `.tek` call-stack backtrace,
//!   captured stdout, and one-line `repro`
//! - Built-in golden snapshots (`assert_snapshot` + `--update-snapshots`)
//! - Property/fuzz testing with deterministic seed shrinking (`--fuzz N`)
//! - Parallel multi-file execution (`--jobs N`), line coverage (`--coverage`),
//!   doctests (`--doc`), BLAKE3 incremental caching (`--changed`), and DST (`--dst --seed=N`)

use crate::{
    CompiledUnit, ErrorFormat, compile_unit_instrumented_with_opts, compile_unit_with_opts, docgen,
    emit_diagnostics,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tektite_codegen_clif::ClifJit;
use tektite_hir::HirItemKind;
use tektite_runtime::sim::{FaultConfig, SimRuntime};
use tektite_runtime::test_harness::{self, TestSessionConfig};
use tektite_span::FileId;
use tektite_syntax::ast::Block;

#[derive(Debug, Clone)]
pub struct TestRunOptions {
    pub path: PathBuf,
    pub filter: Option<String>,
    pub unit_only: bool,
    pub e2e_only: bool,
    pub json: bool,
    pub fail_fast: bool,
    pub update_snapshots: bool,
    pub keep_tmp: bool,
    pub nocapture: bool,
    pub timeout_ms: u64,
    pub changed: bool,
    pub list: bool,
    pub coverage: bool,
    pub doc: bool,
    pub fuzz: usize,
    pub jobs: usize,
    pub dst: bool,
    pub seed: u64,
    pub resolve_opts: tektite_pkg::ResolveOptions,
    pub error_format: ErrorFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestFailureJson {
    pub kind: String,
    pub message: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backtrace: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCaseReport {
    pub file: String,
    pub name: String,
    pub kind: String,
    pub line: u32,
    pub status: String,
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stdout: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<TestFailureJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub temp_dirs_kept: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuzz_iterations: Option<usize>,
    pub repro: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileErrorReport {
    pub file: String,
    pub diagnostics: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub covered_lines: usize,
    pub total_lines: usize,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub cached: usize,
    pub skipped: usize,
    pub compile_errors: usize,
    pub duration_ms: f64,
    pub seed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_events: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_clock_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestSuiteReport {
    pub schema_version: String,
    pub status: String,
    pub summary: TestSummary,
    pub tests: Vec<TestCaseReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub compile_errors: Vec<CompileErrorReport>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TestCacheStore {
    entries: BTreeMap<String, String>,
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".direnv",
    "target",
    "node_modules",
    "tmp",
    "docs",
    "benches",
    "std",
    "__snapshots__",
];

/// Discover all `.tek` files containing at least one `test "` declaration.
pub fn discover_test_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    if !root.exists() {
        return Err(format!("test path not found: {}", root.display()));
    }
    let mut files = Vec::new();
    walk_tek_files(root, &mut files)?;
    files.sort();
    Ok(files)
}

fn walk_tek_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let skip = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| SKIP_DIRS.contains(&name) || name.starts_with('.'));
            if !skip {
                walk_tek_files(&p, out)?;
            }
        } else if p.extension().is_some_and(|e| e == "tek")
            && let Ok(src) = std::fs::read_to_string(&p)
            && src.contains("test \"")
        {
            out.push(p);
        }
    }
    Ok(())
}

/// Classify a test as `"e2e"` or `"unit"` based on its path and test name.
#[must_use]
pub fn classify_test_kind(file: &Path, test_name: &str) -> &'static str {
    let path_str = file.to_string_lossy().to_ascii_lowercase();
    let name_lc = test_name.to_ascii_lowercase();
    let in_tests_dir = file.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("tests")
    });
    if in_tests_dir
        || path_str.contains("_e2e")
        || path_str.contains("e2e_")
        || path_str.contains("_integration")
        || name_lc.starts_with("e2e_")
        || name_lc.contains("_e2e")
        || name_lc.starts_with("integration_")
        || name_lc.contains("_integration")
    {
        "e2e"
    } else {
        "unit"
    }
}

fn sanitize_test_sym(tname: &str) -> String {
    format!(
        "__test_{}",
        tname
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
    )
}

fn cache_file_path(root: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let key = blake3::hash(canon.to_string_lossy().as_bytes()).to_hex();
    let base_dir = std::env::var_os("TEKTITE_CACHE_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CACHE_HOME").map(|d| PathBuf::from(d).join("tektite")))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("tektite")))
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache").join("tektite"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("tektite-cache"));
    let dir = base_dir.join("test");
    let _ = std::fs::create_dir_all(&dir);
    dir.join(format!("test_cache_{}.json", &key[..16]))
}

fn load_cache(path: &Path) -> TestCacheStore {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_cache(path: &Path, store: &TestCacheStore) {
    if let Ok(json) = serde_json::to_string_pretty(store) {
        let _ = std::fs::write(path, json);
    }
}

/// Compute a deterministic BLAKE3 fingerprint for a test file + local imports + snapshots + flags.
fn compute_file_fingerprint(file: &Path, opts: &TestRunOptions) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tektite-test-cache-v2\0");
    hasher.update(&opts.seed.to_le_bytes());
    hasher.update(&(opts.fuzz as u64).to_le_bytes());
    hasher.update(&[u8::from(opts.dst), u8::from(opts.coverage)]);
    for (k, v) in &opts.resolve_opts.dep_overrides {
        hasher.update(b"\0dep:");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.to_string_lossy().as_bytes());
    }
    if let Ok(bytes) = std::fs::read(file) {
        hasher.update(&bytes);
    }
    if let Some(parent) = file.parent() {
        if let Ok(rd) = std::fs::read_dir(parent) {
            let mut siblings: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p != file && p.extension().is_some_and(|e| e == "tek"))
                .collect();
            siblings.sort();
            for sib in siblings {
                if let Ok(b) = std::fs::read(&sib) {
                    hasher.update(sib.to_string_lossy().as_bytes());
                    hasher.update(&b);
                }
            }
        }
        let snap_dir = parent.join("__snapshots__");
        if let Ok(rd) = std::fs::read_dir(&snap_dir) {
            let mut snaps: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            snaps.sort();
            for s in snaps {
                if let Ok(b) = std::fs::read(&s) {
                    hasher.update(s.to_string_lossy().as_bytes());
                    hasher.update(&b);
                }
            }
        }
    }
    hasher.finalize().to_hex().to_string()
}

fn test_decl_lines(unit: &CompiledUnit) -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    let sf = unit.sources.get(FileId(0));
    for item in &unit.hir.items {
        if let HirItemKind::Test(t) = &item.kind {
            let line = sf.map_or(1, |f| f.line_col(t.span.start).line);
            map.insert(t.name.clone(), line);
        }
    }
    map
}

fn collect_block_stmt_starts(block: &Block, out: &mut BTreeSet<i64>) {
    for stmt in &block.stmts {
        out.insert(i64::from(stmt.span.start));
    }
}

fn is_std_source_file(unit: &CompiledUnit, file: tektite_span::FileId) -> bool {
    let Some(sf) = unit.sources.get(file) else {
        return false;
    };
    if sf.name.starts_with("<std/") {
        return true;
    }
    Path::new(&sf.name)
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|dir| dir == "std")
}

fn total_executable_stmt_starts(unit: &CompiledUnit) -> BTreeSet<i64> {
    let mut out = BTreeSet::new();
    for item in &unit.hir.items {
        if is_std_source_file(unit, item.span.file) {
            continue;
        }
        match &item.kind {
            HirItemKind::Fn(f) => collect_block_stmt_starts(&f.body, &mut out),
            HirItemKind::Test(t) => collect_block_stmt_starts(&t.body, &mut out),
            _ => {}
        }
    }
    out
}

fn find_project_root(file: &Path, fallback: &Path) -> PathBuf {
    let mut cur = file.parent();
    while let Some(dir) = cur {
        if dir.join("tektite.toml").exists() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    if fallback.is_dir() {
        fallback.to_path_buf()
    } else {
        fallback
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    }
}

fn build_repro_cmd(file: &str, name: &str, seed: u64, dst: bool) -> String {
    let mut cmd = format!("tektite test {file} --filter {name} --seed {seed}");
    if dst {
        cmd.push_str(" --dst");
    }
    cmd
}

struct FileExecResult {
    reports: Vec<TestCaseReport>,
    compile_errors: Vec<CompileErrorReport>,
    cache_updates: Vec<(String, Option<String>)>,
    passed: usize,
    failed: usize,
    cached: usize,
    skipped: usize,
    dst_events: usize,
    dst_clock_ns: Option<u64>,
    covered_locs: BTreeSet<i64>,
    total_locs: BTreeSet<i64>,
}

fn compute_test_dep_fingerprints(
    file: &Path,
    unit: &CompiledUnit,
    opts: &TestRunOptions,
    selected: &[(String, &'static str, u32)],
) -> BTreeMap<String, String> {
    let mut item_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut type_hasher = blake3::Hasher::new();
    type_hasher.update(b"tektite-test-cg-v2\0");
    type_hasher.update(&opts.seed.to_le_bytes());
    type_hasher.update(&[u8::from(opts.dst)]);
    type_hasher.update(&(opts.fuzz as u64).to_le_bytes());
    if let Some(dir) = file.parent() {
        let manifest = dir.join("tektite.toml");
        if let Ok(mbytes) = std::fs::read(manifest) {
            type_hasher.update(&mbytes);
        }
    }
    for item in &unit.hir.items {
        let combined = format!("{}:{}", item.hashes.interface_hash, item.hashes.body_hash);
        match &item.kind {
            HirItemKind::Fn(f) => {
                item_hashes.insert(f.sig.name.clone(), combined);
            }
            HirItemKind::Const(c) => {
                item_hashes.insert(c.name.clone(), combined);
            }
            HirItemKind::Test(t) => {
                item_hashes.insert(sanitize_test_sym(&t.name), combined);
            }
            HirItemKind::Impl(im) => {
                for m in &im.methods {
                    let full = format!("{}__{}", im.target_type, m.sig.name);
                    item_hashes.insert(full, combined.clone());
                }
            }
            HirItemKind::Struct(_)
            | HirItemKind::BitStruct(_)
            | HirItemKind::Enum(_)
            | HirItemKind::TypeAlias(_)
            | HirItemKind::Effect(_)
            | HirItemKind::Trait(_)
            | HirItemKind::ExternFn(_) => {
                type_hasher.update(combined.as_bytes());
                type_hasher.update(b"\0");
            }
            _ => {}
        }
    }
    let base_types_hash = type_hasher.finalize().to_hex().to_string();

    // Index direct call/reference edges from MIR functions for exact transitive closure.
    let mut edges: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for f in &unit.mir.functions {
        let entry = edges.entry(f.name.as_str()).or_default();
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    tektite_mir::MirInst::Call { callee, .. } => {
                        entry.insert(callee.as_str());
                    }
                    tektite_mir::MirInst::FnAddr(_, target) => {
                        entry.insert(target.as_str());
                    }
                    tektite_mir::MirInst::ConstArrayLoad { name, .. } => {
                        entry.insert(name.as_str());
                    }
                    _ => {}
                }
            }
        }
    }

    let mut out = BTreeMap::new();
    for (tname, _, _) in selected {
        let root_sym = sanitize_test_sym(tname);
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = vec![root_sym.clone()];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(callees) = edges.get(cur.as_str()) {
                for &callee in callees {
                    if !visited.contains(callee) {
                        stack.push(callee.to_string());
                    }
                }
            }
        }

        let mut h = blake3::Hasher::new();
        h.update(base_types_hash.as_bytes());
        h.update(b"\0");
        if let Some(budget) = unit.mir.test_budgets.get(tname) {
            h.update(b"budget:");
            h.update(&budget.to_le_bytes());
        }
        for sym in &visited {
            h.update(sym.as_bytes());
            h.update(b"=");
            if let Some(ih) = item_hashes.get(sym) {
                h.update(ih.as_bytes());
            } else if let Some(vals) = unit.mir.const_arrays.get(sym) {
                for &v in vals {
                    h.update(&v.to_le_bytes());
                }
            }
            h.update(b"\0");
        }
        // Snapshot files affect tests calling `assert_snapshot` (lowered to `__assert_snapshot`).
        if (visited.contains("__assert_snapshot") || visited.contains("assert_snapshot"))
            && let Some(snap_dir) = file.parent().map(|d| d.join("__snapshots__"))
            && let Ok(rd) = std::fs::read_dir(snap_dir)
        {
            let mut snaps: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            snaps.sort();
            for sp in snaps {
                if let Ok(b) = std::fs::read(&sp) {
                    h.update(b"snap:");
                    h.update(&b);
                }
            }
        }
        out.insert(tname.clone(), h.finalize().to_hex().to_string());
    }
    out
}

fn run_single_file(
    file: &Path,
    opts: &TestRunOptions,
    cache: &TestCacheStore,
    tektite_bin: Option<&PathBuf>,
) -> Result<FileExecResult, String> {
    let mut res = FileExecResult {
        reports: Vec::new(),
        compile_errors: Vec::new(),
        cache_updates: Vec::new(),
        passed: 0,
        failed: 0,
        cached: 0,
        skipped: 0,
        dst_events: 0,
        dst_clock_ns: None,
        covered_locs: BTreeSet::new(),
        total_locs: BTreeSet::new(),
    };

    let file_display = file.display().to_string();
    let _file_fallback_fp = compute_file_fingerprint(file, opts);
    let instrument = opts.coverage || !opts.list;
    let unit = if instrument {
        compile_unit_instrumented_with_opts(file, false, &opts.resolve_opts)?
    } else {
        compile_unit_with_opts(file, false, &opts.resolve_opts)?
    };

    if unit.diags.has_errors() {
        if opts.json {
            let diag_lines: Vec<serde_json::Value> = unit
                .diags
                .render_json_lines(&unit.sources)
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            res.compile_errors.push(CompileErrorReport {
                file: file_display,
                diagnostics: serde_json::Value::Array(diag_lines),
            });
        } else {
            emit_diagnostics(&unit.diags, &unit.sources, opts.error_format);
            res.compile_errors.push(CompileErrorReport {
                file: file_display,
                diagnostics: serde_json::Value::Null,
            });
        }
        return Ok(res);
    }

    if opts.coverage {
        res.total_locs = total_executable_stmt_starts(&unit);
    }

    let decl_lines = test_decl_lines(&unit);
    let project_root = find_project_root(file, &opts.path);
    let snap_dir = file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("__snapshots__");

    let mut selected: Vec<(String, &'static str, u32)> = Vec::new();
    for tname in &unit.mir.tests {
        let kind = classify_test_kind(file, tname);
        if opts.unit_only && kind != "unit" {
            res.skipped += 1;
            continue;
        }
        if opts.e2e_only && kind != "e2e" {
            res.skipped += 1;
            continue;
        }
        if let Some(flt) = &opts.filter
            && !tname.contains(flt.as_str())
            && !file_display.contains(flt.as_str())
        {
            res.skipped += 1;
            continue;
        }
        let line = decl_lines.get(tname).copied().unwrap_or(1);
        selected.push((tname.clone(), kind, line));
    }

    if selected.is_empty() {
        return Ok(res);
    }

    if opts.list {
        for (tname, kind, line) in selected {
            res.reports.push(TestCaseReport {
                file: file_display.clone(),
                name: tname.clone(),
                kind: kind.to_string(),
                line,
                status: "listed".to_string(),
                duration_ms: 0.0,
                stdout: String::new(),
                failure: None,
                temp_dirs_kept: Vec::new(),
                fuzz_iterations: None,
                repro: build_repro_cmd(&file_display, &tname, opts.seed, opts.dst),
            });
        }
        return Ok(res);
    }

    let test_fingerprints = compute_test_dep_fingerprints(file, &unit, opts, &selected);
    let mut uncached_indices = Vec::new();
    for (idx, (tname, kind, line)) in selected.iter().enumerate() {
        let ckey = format!("{file_display}::{tname}");
        let test_fp = test_fingerprints.get(tname).unwrap_or(&_file_fallback_fp);
        if opts.changed
            && !opts.update_snapshots
            && !opts.coverage
            && cache.entries.get(&ckey).is_some_and(|h| h == test_fp)
        {
            res.cached += 1;
            res.reports.push(TestCaseReport {
                file: file_display.clone(),
                name: tname.clone(),
                kind: (*kind).to_string(),
                line: *line,
                status: "cached".to_string(),
                duration_ms: 0.0,
                stdout: String::new(),
                failure: None,
                temp_dirs_kept: Vec::new(),
                fuzz_iterations: None,
                repro: build_repro_cmd(&file_display, tname, opts.seed, opts.dst),
            });
        } else {
            uncached_indices.push(idx);
        }
    }

    if uncached_indices.is_empty() {
        return Ok(res);
    }

    let jit = ClifJit::compile(&unit.mir, false).map_err(|e| e.to_string())?;
    let main_sf = unit.sources.get(FileId(0));
    let iterations = opts.fuzz.max(1);

    for idx in uncached_indices {
        let (ref tname, kind, decl_line) = selected[idx];
        let sym = sanitize_test_sym(tname);
        let ckey = format!("{file_display}::{tname}");

        let t0 = Instant::now();
        let mut final_session = test_harness::TestSessionReport::default();
        let mut winning_seed = opts.seed;
        let mut ran_iters = 0usize;

        for iter_idx in 0..iterations {
            let iter_seed = opts.seed.wrapping_add(iter_idx as u64);
            ran_iters += 1;

            if opts.dst {
                let mut sim = SimRuntime::new(iter_seed, FaultConfig::default());
                sim.sleep_ns(1_000);
                let _ = sim.fs_write("/sim/state.bin", b"tektite-dst-init");
                let _ = sim.net_send("node-0", "node-1", b"heartbeat");
                tektite_runtime::install_sim(sim);
            }

            test_harness::begin_test_session(TestSessionConfig {
                snapshot_dir: snap_dir.clone(),
                project_root: Some(project_root.clone()),
                update_snapshots: opts.update_snapshots,
                keep_tmp: opts.keep_tmp,
                capture_stdout: opts.json || !opts.nocapture || opts.jobs > 1,
                seed: iter_seed,
                tektite_bin: tektite_bin.cloned(),
            });

            let call_res = jit.call_void(&sym);
            let mut session = test_harness::end_test_session();

            if session.failure.is_none()
                && let Some(&max_allocs) = unit.mir.test_budgets.get(tname)
                && session.heap_allocs > max_allocs
            {
                session.failure = Some(test_harness::TestFailure {
                    kind: "budget_exceeded".to_string(),
                    message: format!(
                        "heap allocation budget exceeded in `{tname}`: performed {} allocation(s), budget allows at most {max_allocs}",
                        session.heap_allocs
                    ),
                    byte_offset: 0,
                    expected: Some(format!("<= {max_allocs}")),
                    actual: Some(session.heap_allocs.to_string()),
                    diff: None,
                    backtrace: Vec::new(),
                });
            }

            if let Some(sim) = tektite_runtime::take_sim() {
                res.dst_events += sim.events().len();
                res.dst_clock_ns = Some(sim.now_ns());
            }
            if opts.coverage {
                for loc in &session.executed_lines {
                    res.covered_locs.insert(*loc);
                }
            }
            if let Err(e) = call_res {
                session.failure = Some(test_harness::TestFailure {
                    kind: "runtime_error".to_string(),
                    message: e.to_string(),
                    byte_offset: 0,
                    expected: None,
                    actual: None,
                    diff: None,
                    backtrace: Vec::new(),
                });
            }
            if session.failure.is_some() {
                winning_seed = iter_seed;
                final_session = session;
                break;
            }
            final_session = session;
        }

        let elapsed = t0.elapsed();
        let elapsed_ms = (elapsed.as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        if final_session.failure.is_none() && elapsed > Duration::from_millis(opts.timeout_ms) {
            final_session.failure = Some(test_harness::TestFailure {
                kind: "timeout".to_string(),
                message: format!(
                    "test exceeded timeout ({elapsed_ms:.2}ms > {}ms)",
                    opts.timeout_ms
                ),
                byte_offset: 0,
                expected: Some(format!("<= {}ms", opts.timeout_ms)),
                actual: Some(format!("{elapsed_ms:.2}ms")),
                diff: None,
                backtrace: Vec::new(),
            });
        }

        let repro = build_repro_cmd(&file_display, tname, winning_seed, opts.dst);
        let kept: Vec<String> = final_session
            .temp_dirs_kept
            .iter()
            .map(|p| p.display().to_string())
            .collect();

        if let Some(fail) = final_session.failure {
            res.failed += 1;
            res.cache_updates.push((ckey, None));
            let (line, col, source_line) = if fail.byte_offset > 0
                && let Some(sf) = main_sf
            {
                let lc = sf.line_col(fail.byte_offset as u32);
                (lc.line, lc.col, sf.line_text(lc.line).map(str::to_string))
            } else {
                (decl_line, 1, None)
            };

            let resolved_bt: Vec<String> = fail
                .backtrace
                .into_iter()
                .map(|frame| {
                    if let Some((prefix, rest)) = frame.split_once(" (line ")
                        && let Some(num_str) = rest.strip_suffix(')')
                        && let Ok(byte_off) = num_str.parse::<u32>()
                        && let Some(sf) = main_sf
                    {
                        let lc = sf.line_col(byte_off);
                        return format!("{prefix} (line {})", lc.line);
                    }
                    frame
                })
                .collect();

            let fail_json = TestFailureJson {
                kind: fail.kind,
                message: fail.message,
                file: file_display.clone(),
                line,
                col,
                source_line,
                expected: fail.expected,
                actual: fail.actual,
                diff: fail.diff,
                backtrace: resolved_bt,
            };

            res.reports.push(TestCaseReport {
                file: file_display.clone(),
                name: tname.clone(),
                kind: kind.to_string(),
                line: decl_line,
                status: "fail".to_string(),
                duration_ms: elapsed_ms,
                stdout: final_session.stdout,
                failure: Some(fail_json),
                temp_dirs_kept: kept,
                fuzz_iterations: (opts.fuzz > 1).then_some(ran_iters),
                repro,
            });
            if opts.fail_fast {
                break;
            }
        } else {
            res.passed += 1;
            let test_fp = test_fingerprints
                .get(tname)
                .cloned()
                .unwrap_or_else(|| _file_fallback_fp.clone());
            res.cache_updates.push((ckey, Some(test_fp)));
            res.reports.push(TestCaseReport {
                file: file_display.clone(),
                name: tname.clone(),
                kind: kind.to_string(),
                line: decl_line,
                status: "pass".to_string(),
                duration_ms: elapsed_ms,
                stdout: final_session.stdout,
                failure: None,
                temp_dirs_kept: kept,
                fuzz_iterations: (opts.fuzz > 1).then_some(ran_iters),
                repro,
            });
        }
    }

    Ok(res)
}

/// Run extracted fenced ` ```tek ` doctests from `///` and `//!` comments (`tektite test --doc`).
fn run_doctests(opts: &TestRunOptions) -> Result<ExitCode, String> {
    let total_start = Instant::now();
    let files = docgen::discover_doc_files(&opts.path)?;
    let mut reports = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let tektite_bin = std::env::current_exe().ok();

    for file in files {
        let mdoc = docgen::extract_module_doc(&file)?;
        for dt in mdoc.doctests {
            if let Some(flt) = &opts.filter
                && !dt.name.contains(flt.as_str())
                && !dt.file.contains(flt.as_str())
            {
                continue;
            }
            let mut imports = Vec::new();
            let mut body = Vec::new();
            for line in dt.code.lines() {
                if line.trim_start().starts_with("import ") {
                    imports.push(line);
                } else {
                    body.push(line);
                }
            }
            let wrapped = format!(
                "// doctest from {}:{}\n{}\ntest \"{}\" {{\n{}\n}}\n",
                dt.file,
                dt.line,
                imports.join("\n"),
                dt.name,
                body.join("\n")
            );
            let tmp_dir = std::env::temp_dir().join(format!(
                "tektite_doctest_{}_{}",
                std::process::id(),
                dt.name
            ));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
            // Inherit enclosing package capabilities (`tektite.toml`) without dirtying source tree
            if let Some(mut cur) = file.parent() {
                loop {
                    let cand = cur.join("tektite.toml");
                    if cand.is_file() {
                        let _ = std::fs::copy(&cand, tmp_dir.join("tektite.toml"));
                        break;
                    }
                    let Some(parent) = cur.parent() else {
                        break;
                    };
                    cur = parent;
                }
            }
            let tmp = tmp_dir.join(format!("{}.tek", dt.name));
            std::fs::write(&tmp, wrapped).map_err(|e| e.to_string())?;
            let sub_opts = TestRunOptions {
                path: tmp.clone(),
                filter: None,
                unit_only: false,
                e2e_only: false,
                json: true,
                fail_fast: true,
                update_snapshots: false,
                keep_tmp: false,
                nocapture: false,
                timeout_ms: opts.timeout_ms,
                changed: false,
                list: false,
                coverage: false,
                doc: false,
                fuzz: 1,
                jobs: 1,
                dst: opts.dst,
                seed: opts.seed,
                resolve_opts: opts.resolve_opts.clone(),
                error_format: opts.error_format,
            };
            let res = run_single_file(
                &tmp,
                &sub_opts,
                &TestCacheStore::default(),
                tektite_bin.as_ref(),
            );
            let _ = std::fs::remove_dir_all(&tmp_dir);
            match res {
                Ok(fr) if fr.failed == 0 && fr.compile_errors.is_empty() => {
                    passed += 1;
                    let dur = fr.reports.first().map_or(0.0, |r| r.duration_ms);
                    if !opts.json {
                        println!(
                            "doctest {}:{} ({}) ... ok ({dur:.2}ms)",
                            dt.file, dt.line, dt.name
                        );
                    }
                    reports.push(TestCaseReport {
                        file: dt.file.clone(),
                        name: dt.name.clone(),
                        kind: "doctest".to_string(),
                        line: dt.line,
                        status: "pass".to_string(),
                        duration_ms: dur,
                        stdout: String::new(),
                        failure: None,
                        temp_dirs_kept: Vec::new(),
                        fuzz_iterations: None,
                        repro: format!("tektite test {} --doc --filter {}", dt.file, dt.name),
                    });
                }
                Ok(fr) => {
                    failed += 1;
                    let fail =
                        fr.reports
                            .into_iter()
                            .find_map(|r| r.failure)
                            .unwrap_or(TestFailureJson {
                                kind: "doctest_compile_error".to_string(),
                                message: format!("doctest `{}` failed to compile", dt.name),
                                file: dt.file.clone(),
                                line: dt.line,
                                col: 1,
                                source_line: None,
                                expected: None,
                                actual: None,
                                diff: None,
                                backtrace: Vec::new(),
                            });
                    if !opts.json {
                        println!(
                            "doctest {}:{} ({}) ... FAILED: {}",
                            dt.file, dt.line, dt.name, fail.message
                        );
                    }
                    reports.push(TestCaseReport {
                        file: dt.file.clone(),
                        name: dt.name.clone(),
                        kind: "doctest".to_string(),
                        line: dt.line,
                        status: "fail".to_string(),
                        duration_ms: 0.0,
                        stdout: String::new(),
                        failure: Some(fail),
                        temp_dirs_kept: Vec::new(),
                        fuzz_iterations: None,
                        repro: format!("tektite test {} --doc --filter {}", dt.file, dt.name),
                    });
                }
                Err(e) => {
                    failed += 1;
                    if !opts.json {
                        println!(
                            "doctest {}:{} ({}) ... FAILED: {e}",
                            dt.file, dt.line, dt.name
                        );
                    }
                }
            }
        }
    }

    let total_ms = (total_start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let ok = failed == 0;
    if opts.json {
        let suite = TestSuiteReport {
            schema_version: "1.0".to_string(),
            status: if ok { "ok" } else { "failed" }.to_string(),
            summary: TestSummary {
                total: reports.len(),
                passed,
                failed,
                cached: 0,
                skipped: 0,
                compile_errors: 0,
                duration_ms: total_ms,
                seed: opts.seed,
                dst_events: None,
                dst_clock_ns: None,
                coverage: None,
            },
            tests: reports,
            compile_errors: Vec::new(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&suite).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "doctest result: {}. {passed} passed; {failed} failed ({total_ms:.2}ms)",
            if ok { "ok" } else { "FAILED" }
        );
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Run the full `tektite test` pipeline (discovery, filtering, compilation, execution, reporting).
pub fn run_tests(opts: &TestRunOptions) -> Result<ExitCode, String> {
    if opts.doc {
        return run_doctests(opts);
    }
    let total_start = Instant::now();
    let files = discover_test_files(&opts.path)?;
    let cache_path = cache_file_path(&opts.path);
    let mut cache = if opts.changed && !opts.update_snapshots {
        load_cache(&cache_path)
    } else {
        TestCacheStore::default()
    };
    let tektite_bin = std::env::current_exe().ok();

    let file_results: Vec<FileExecResult> = if opts.jobs > 1 && files.len() > 1 && !opts.fail_fast {
        files
            .par_iter()
            .map(|f| run_single_file(f, opts, &cache, tektite_bin.as_ref()))
            .collect::<Result<Vec<_>, String>>()?
    } else {
        let mut seq = Vec::with_capacity(files.len());
        for f in &files {
            let r = run_single_file(f, opts, &cache, tektite_bin.as_ref())?;
            let hit_fail = r.failed > 0 || !r.compile_errors.is_empty();
            seq.push(r);
            if opts.fail_fast && hit_fail {
                break;
            }
        }
        seq
    };

    let mut reports = Vec::new();
    let mut compile_errors = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut cached = 0usize;
    let mut skipped = 0usize;
    let mut total_dst_events = 0usize;
    let mut last_dst_clock_ns: Option<u64> = None;
    let mut covered_count = 0usize;
    let mut total_count = 0usize;

    for fr in file_results {
        passed += fr.passed;
        failed += fr.failed;
        cached += fr.cached;
        skipped += fr.skipped;
        total_dst_events += fr.dst_events;
        if fr.dst_clock_ns.is_some() {
            last_dst_clock_ns = fr.dst_clock_ns;
        }
        if opts.coverage {
            total_count += fr.total_locs.len();
            covered_count += fr.covered_locs.intersection(&fr.total_locs).count();
        }
        for (k, v) in fr.cache_updates {
            if let Some(h) = v {
                cache.entries.insert(k, h);
            } else {
                cache.entries.remove(&k);
            }
        }
        if !opts.json {
            for r in &fr.reports {
                match r.status.as_str() {
                    "listed" => println!("[{}] {}:{} :: {}", r.kind, r.file, r.line, r.name),
                    "cached" => println!("test {} ... cached [{}, 0.00ms]", r.name, r.kind),
                    "pass" => {
                        let fuzz_note = r
                            .fuzz_iterations
                            .map_or(String::new(), |n| format!(", {n} fuzz runs"));
                        println!(
                            "test {} ... ok [{}, {:.2}ms{fuzz_note}]",
                            r.name, r.kind, r.duration_ms
                        );
                    }
                    "fail" => {
                        println!(
                            "test {} ... FAILED [{}, {:.2}ms]",
                            r.name, r.kind, r.duration_ms
                        );
                        if let Some(f) = &r.failure {
                            println!("  at {}:{}:{} [{}]", f.file, f.line, f.col, f.kind);
                            if let Some(src) = &f.source_line {
                                println!("  | {}", src.trim());
                            }
                            println!("  message:  {}", f.message);
                            if let Some(exp) = &f.expected {
                                println!("  expected: {exp}");
                            }
                            if let Some(act) = &f.actual {
                                println!("  actual:   {act}");
                            }
                            if let Some(diff) = &f.diff {
                                println!("  diff:");
                                for dl in diff.lines() {
                                    println!("    {dl}");
                                }
                            }
                            if !f.backtrace.is_empty() {
                                println!("  backtrace:");
                                for frame in &f.backtrace {
                                    println!("    at {frame}");
                                }
                            }
                        }
                        if !r.stdout.is_empty() {
                            println!("  stdout:");
                            for ol in r.stdout.lines() {
                                println!("    {ol}");
                            }
                        }
                        if !r.temp_dirs_kept.is_empty() {
                            println!("  temp dirs kept: {}", r.temp_dirs_kept.join(", "));
                        }
                        println!("  repro:    {}", r.repro);
                    }
                    _ => {}
                }
            }
        }
        reports.extend(fr.reports);
        compile_errors.extend(fr.compile_errors);
    }

    if !opts.list {
        save_cache(&cache_path, &cache);
    }

    let coverage = if opts.coverage {
        let pct = if total_count == 0 {
            100.0
        } else {
            ((covered_count as f64 / total_count as f64) * 10_000.0).round() / 100.0
        };
        Some(CoverageSummary {
            covered_lines: covered_count,
            total_lines: total_count,
            percent: pct,
        })
    } else {
        None
    };

    let total_ms = (total_start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let ok = failed == 0 && compile_errors.is_empty();
    let status = if !compile_errors.is_empty() {
        "compile_error"
    } else if failed > 0 {
        "failed"
    } else if opts.list {
        "listed"
    } else {
        "ok"
    };

    let suite = TestSuiteReport {
        schema_version: "1.0".to_string(),
        status: status.to_string(),
        summary: TestSummary {
            total: reports.len(),
            passed,
            failed,
            cached,
            skipped,
            compile_errors: compile_errors.len(),
            duration_ms: total_ms,
            seed: opts.seed,
            dst_events: opts.dst.then_some(total_dst_events),
            dst_clock_ns: last_dst_clock_ns,
            coverage: coverage.clone(),
        },
        tests: reports,
        compile_errors,
    };

    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&suite).map_err(|e| e.to_string())?
        );
    } else {
        if let (Some(ev), Some(clk)) = (suite.summary.dst_events, suite.summary.dst_clock_ns) {
            println!(
                "dst[seed={}]: simulated {ev} deterministic events (clock={clk}ns)",
                opts.seed
            );
        }
        if let Some(cov) = &coverage {
            println!(
                "coverage: {}/{} executable statements ({:.2}%)",
                cov.covered_lines, cov.total_lines, cov.percent
            );
        }
        let status_word = if ok { "ok" } else { "FAILED" };
        println!(
            "test result: {status_word}. {passed} passed; {failed} failed; {cached} cached; {skipped} filtered ({total_ms:.2}ms)"
        );
    }

    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
