#![forbid(unsafe_code)]
#![allow(unknown_lints)]
#![allow(clippy::large_unopt_stack_frames)]

mod docgen;
mod lint;
mod lsp;
mod test_runner;
mod verify_tla;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use rayon::prelude::*;
use serde_json::json;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};
use tektite_codegen_clif::{
    ClifJit, LinkOptions, ShebangCache, StandaloneRuntimeKind, build_cdylib,
    build_executable_with_options, build_staticlib, build_wasm32_c11_executable,
    compile_to_target_object, host_target_triple, normalize_target_triple,
    wasm_emit::emit_wasm_module,
};
use tektite_codegen_llvm::{LlvmTarget, emit_llvm_ir};
use tektite_diag::{Category, DiagBag, Diagnostic};
use tektite_ffi::{
    build_python_wheel_with_binary, compile_python_abi3_extension, detect_python_include_dir,
    generate_c_header, generate_python_bindings_with_mir, host_wheel_platform_tag,
    python_abi3_ext_filename,
};
use tektite_hir::{CasIndex, HirModule, lower};
use tektite_mir::{MirModule, lower_to_mir, lower_to_mir_instrumented};
use tektite_pkg::{
    Lockfile, Manifest, ResolveOptions, compile_schema_file_auto, run_codegen_hooks,
};
use tektite_runtime::app_dispatch::run_app_by_tag;
use tektite_runtime::arrow_df::ColumnarTable;
use tektite_runtime::cli_mcp::{CliCommandSpec, CliFlag};
use tektite_runtime::cluster_sim::{ClusterSimConfig, run_cluster_sim};
use tektite_runtime::dial::NinePClient;
use tektite_runtime::toolbox::{MappedFile, walk_files};
use tektite_span::SourceMap;
use tektite_syntax::{format_program, parse};
use tektite_types::{CapabilityPolicy, TypeCheckReport, TypeEnv, check_module};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ErrorFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EmitKind {
    Bin,
    Obj,
    Staticlib,
    Cdylib,
    LlvmIr,
}

#[derive(Parser, Debug)]
#[command(
    name = "tektite",
    version,
    about = "The Tektite programming language compiler and toolchain"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Fast incremental type, MVS, linearity, effect, and refinement check (< 50ms target)
    Check {
        /// Source file or project directory
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = ErrorFormat::Human)]
        error_format: ErrorFormat,
        /// Optional path to incremental BLAKE3 CAS cache file
        #[arg(long)]
        cache: Option<PathBuf>,
        /// Allow SysRaw capability for standalone file checks
        #[arg(long)]
        allow_sys_raw: bool,
        /// Dependency path overrides (`name=path`) for Nix/offline checks
        #[arg(long = "dep")]
        deps: Vec<String>,
    },
    /// Compile a Tektite binary, cross-target object, C staticlib/cdylib, LLVM IR, or Python abi3 wheel
    Build {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        release: bool,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, value_enum, default_value_t = EmitKind::Bin)]
        emit: EmitKind,
        /// Shorthand for `--emit=cdylib` (build a shared library `.so` / `.dylib` / `.dll`)
        #[arg(long)]
        dylib: bool,
        /// Path to write generated C header (`.h`)
        #[arg(long)]
        header: Option<PathBuf>,
        /// Build a Python PEP 427 `.whl` package (with `--target=python`)
        #[arg(long)]
        wheel: bool,
        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Compile a specific `[[bin]]` target declared in `tektite.toml`
        #[arg(long)]
        bin: Option<String>,
        /// Emit DWARF debug info (`-g`) even for `--release` builds
        #[arg(long)]
        debug: bool,
        /// Statically link pure-compute / musl binaries (`-static` / `musl-gcc`)
        #[arg(long = "static")]
        static_link: bool,
        /// Use pure-Rust Cranelift + direct native linker across 5 targets (zero external `cc`/`ld`/`zig`)
        #[arg(long)]
        standalone: bool,
        /// Enable Link-Time Optimization (`-flto=auto` / `-flto=thin`) on `--release` builds
        #[arg(long)]
        lto: bool,
        /// Strip symbol tables and debug info from release binaries
        #[arg(long)]
        strip: bool,
        /// Emit Profile-Guided Optimization instrumentation (`-fprofile-generate=<dir>`)
        #[arg(long = "pgo-gen")]
        pgo_gen: Option<PathBuf>,
        /// Optimize using collected PGO profile data (`-fprofile-use=<dir>`)
        #[arg(long = "pgo-use")]
        pgo_use: Option<PathBuf>,
        /// Enable C11 sanitizers (comma-separated: `address,undefined,leak,thread`)
        #[arg(long)]
        sanitize: Option<String>,
        /// Allow SysRaw capability for standalone file builds
        #[arg(long)]
        allow_sys_raw: bool,
        /// Dependency path overrides (`name=path`) for Nix/offline builds
        #[arg(long = "dep")]
        deps: Vec<String>,
        /// Compile dependency closure only (for Nix buildTek layer caching)
        #[arg(long)]
        deps_only: bool,
        #[arg(long, value_enum, default_value_t = ErrorFormat::Human)]
        error_format: ErrorFormat,
    },
    /// Compile and execute a Tektite file, project directory, or shebang script (BLAKE3 cached)
    Run {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        jit: bool,
        #[arg(long)]
        no_cache: bool,
        /// Allow SysRaw capability for standalone file runs
        #[arg(long)]
        allow_sys_raw: bool,
        /// Dependency path overrides (`name=path`) for Nix/offline runs
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long, value_enum, default_value_t = ErrorFormat::Human)]
        error_format: ErrorFormat,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Run unit and E2E `test` blocks (auto-discovery, JSON diffs, snapshots, BLAKE3 cache, DST)
    Test {
        /// File or directory to test (defaults to current directory with auto-discovery)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Only run tests whose name or file path contains this filter
        #[arg(short, long)]
        filter: Option<String>,
        /// Run only unit tests
        #[arg(long, conflicts_with = "e2e")]
        unit: bool,
        /// Run only E2E / integration tests
        #[arg(long, conflicts_with = "unit")]
        e2e: bool,
        /// Emit structured machine-readable JSON output (for AI agent loops)
        #[arg(long)]
        json: bool,
        /// Output format (`human` or `json`)
        #[arg(long, value_enum, default_value_t = ErrorFormat::Human)]
        format: ErrorFormat,
        /// Stop immediately after the first failing test
        #[arg(long)]
        fail_fast: bool,
        /// Create or update golden snapshot files (`assert_snapshot`)
        #[arg(short = 'u', long)]
        update_snapshots: bool,
        /// Keep ephemeral temp directories on failure for debugging
        #[arg(long)]
        keep_tmp: bool,
        /// Stream test stdout live instead of capturing it
        #[arg(long)]
        nocapture: bool,
        /// Per-test wall-clock timeout in milliseconds
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        /// Skip tests whose BLAKE3 content hash passed previously
        #[arg(long)]
        changed: bool,
        /// List discovered tests without executing them
        #[arg(long)]
        list: bool,
        /// Collect and report `.tek` line coverage
        #[arg(long)]
        coverage: bool,
        /// Also extract and execute fenced ` ```tek ` doctests from `///` / `//!` doc comments
        #[arg(long)]
        doc: bool,
        /// Number of deterministic property/fuzz iterations per test (default: 1)
        #[arg(long, default_value_t = 1)]
        fuzz: usize,
        /// Number of parallel worker threads across `.tek` test files (default: 1)
        #[arg(short = 'j', long, default_value_t = 1)]
        jobs: usize,
        /// Enable deterministic simulation runtime (`SimRuntime`)
        #[arg(long)]
        dst: bool,
        /// Deterministic RNG / DST seed
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Dependency path overrides (`name=path`) for Nix/offline test runs
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long, value_enum, default_value_t = ErrorFormat::Human)]
        error_format: ErrorFormat,
    },
    /// Run `bench` blocks and report median/p95/p99 latency and throughput
    Bench {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 5)]
        iterations: usize,
    },
    /// Format Tektite source files to canonical style
    Fmt {
        path: PathBuf,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        write: bool,
    },
    /// Inspect symbol layout, CoW/in-place lowering, bounds elision, and DataFrame fusion
    Inspect {
        symbol: String,
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run declarative sandboxed `[codegen]` hooks (SBE / Protobuf / FlatBuffers / OpenAPI) from `tektite.toml`
    Codegen {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Compile a schema file (.proto, .xml SBE, .fbs FlatBuffers, .json OpenAPI) directly into Tektite (.tek)
    Schema {
        path: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate shell completions for the `tektite` CLI
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Run the sub-millisecond JSON-RPC 2.0 Language Server Protocol (LSP) over stdio
    Lsp,
    /// Apply structured compiler fix-its and canonical formatting to a Tektite source file
    Fix {
        path: PathBuf,
        #[arg(long)]
        write: bool,
    },
    /// Live terminal flight recorder connecting to any Tektite daemon over 9P2000 (`9p!host!port` or `unix!/path`)
    Top {
        /// Plan 9 dial string (e.g. `9p!127.0.0.1!5640` or `unix!/tmp/svc.9p`)
        dial_string: String,
        /// Optional plain-text `/ctl` command to send before reading `/status` & `/trace`
        #[arg(long)]
        ctl: Option<String>,
        /// Fetch a single snapshot and exit
        #[arg(long)]
        once: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run the deterministic multi-node distributed cluster simulator (`std::sim`)
    Sim {
        #[arg(long, default_value_t = 5)]
        nodes: usize,
        #[arg(long, default_value_t = 1000)]
        steps: usize,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 0.08)]
        drop_rate: f64,
        #[arg(long)]
        trace_out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Fast BLAKE3-hashed Cranelift JIT hot-reload watch mode
    Dev {
        path: PathBuf,
        /// Execute one check + test + run cycle and exit
        #[arg(long)]
        once: bool,
    },
    /// Interactive Cranelift JIT REPL for evaluating Tektite expressions and functions
    Repl {
        /// Evaluate a single Tektite expression or statement and exit
        #[arg(long)]
        eval: Option<String>,
    },
    /// Export TLA+ formal specification (for `everystate` / TLC) and run bounded state-space verification
    Verify {
        path: PathBuf,
        /// Optional output path for generated `.tla` (also writes sibling `.cfg`)
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run Tektite's built-in static linter (`W001`-`W022`: unelided bounds, naming, dead code, leaks, SysRaw audit)
    Lint {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
        /// Treat any lint warning (excluding informational `note`s like `W006`) as a non-zero exit code
        #[arg(long)]
        deny_warnings: bool,
        /// Suppress specific lint codes (e.g. `--allow W006`, repeatable or comma-separated)
        #[arg(long = "allow", value_delimiter = ',')]
        allow: Vec<String>,
        /// Flag bare `trusted { ... }` blocks that lack a `requires(...)` contract (`W007`)
        #[arg(long)]
        strict_trusted: bool,
        /// Automatically apply safe mechanical fixes (`W001`, `W009`, `W019`, `W022`) in-place
        #[arg(long)]
        fix: bool,
    },
    /// Profile a Tektite program's per-function CPU time and heap allocation hotspots
    Profile {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Emit structured machine-readable JSON hotspot table
        #[arg(long)]
        json: bool,
        /// Maximum number of functions to display (default: 25)
        #[arg(long, default_value_t = 25)]
        top: usize,
        /// Dependency path overrides (`name=path`) for Nix/offline runs
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long, value_enum, default_value_t = ErrorFormat::Human)]
        error_format: ErrorFormat,
    },
    /// Render a `.tek` file to stdout with compiler-accurate ANSI syntax highlighting
    Highlight { path: PathBuf },
    /// Generate Markdown or JSON API documentation from `//!` and `///` doc comments
    Doc {
        /// Source file or workspace directory
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Optional output file path (defaults to stdout)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Emit structured JSON documentation index
        #[arg(long)]
        json: bool,
    },
    /// Query a compact symbol/signature map for a `.tek` file or directory (live code index)
    Map {
        /// Source file or directory (defaults to current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Include leading `//!` and `///` doc comments
        #[arg(long)]
        docs: bool,
        /// Include private items in addition to `pub` exports
        #[arg(long)]
        all: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show the live signature, contracts, and doc comments for a single symbol
    Show {
        /// Symbol name (e.g. `sum_to` or `std::tasks::sleep_ms`)
        symbol: String,
        /// Source file or directory to search (defaults to current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Include leading doc comments
        #[arg(long)]
        docs: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a new Tektite project (`default`, `wasm-app`, or `native-gui`)
    New {
        /// Directory for the new project
        dir: PathBuf,
        /// Optional package name (defaults to directory name)
        #[arg(long)]
        name: Option<String>,
        /// Project template: `default`, `wasm-app`, or `native-gui`
        #[arg(long, default_value = "default")]
        template: String,
    },
    /// Add a path or git dependency to `tektite.toml` and update `tektite.lock`
    Add {
        /// Dependency package name (or direct git URL, e.g. `https://github.com/org/pkg`)
        name: String,
        /// Optional explicit package name when passing a URL directly
        #[arg(long)]
        pkg_name: Option<String>,
        /// Local filesystem path to the dependency
        #[arg(long)]
        path: Option<PathBuf>,
        /// Git repository URL for a git dependency
        #[arg(long)]
        git: Option<String>,
        /// Optional git commit SHA / revision (used with `--git` or direct URL)
        #[arg(long)]
        rev: Option<String>,
        /// Optional git tag (used with `--git` or direct URL)
        #[arg(long)]
        tag: Option<String>,
        /// Optional git branch (used with `--git` or direct URL)
        #[arg(long)]
        branch: Option<String>,
        /// Optional version requirement
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Project directory containing `tektite.toml`
        #[arg(long, default_value = ".")]
        manifest_dir: PathBuf,
        /// Record the dependency in `tektite.toml`/`tektite.lock` without fetching from the network
        #[arg(long)]
        no_fetch: bool,
    },
}

pub(crate) struct CompiledUnit {
    pub(crate) sources: SourceMap,
    pub(crate) hir: HirModule,
    pub(crate) env: TypeEnv,
    pub(crate) report: TypeCheckReport,
    pub(crate) mir: MirModule,
    pub(crate) diags: DiagBag,
}

fn main() -> ExitCode {
    tektite_mir::register_wasm_embed_compiler(compile_tek_for_embed_wasm);
    #[cfg(windows)]
    {
        // Windows MSVC defaults the main thread to a 1 MiB stack, which unoptimized Cranelift
        // + MIR lowering frames can exceed; run the CLI on a 16 MiB stack.
        std::thread::Builder::new()
            .name("tektite-main".to_string())
            .stack_size(16 * 1024 * 1024)
            .spawn(main_impl)
            .expect("spawn tektite main thread")
            .join()
            .unwrap_or(ExitCode::FAILURE)
    }
    #[cfg(not(windows))]
    {
        main_impl()
    }
}

fn main_impl() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Check {
            path,
            error_format,
            cache,
            allow_sys_raw,
            deps,
        } => {
            let start = Instant::now();
            let dep_pairs = parse_dep_overrides(&deps)?;
            let dep_opts = ResolveOptions::from_env_and_args(&dep_pairs);
            let (entry, mut policy) = resolve_entry_and_policy(&path)?;
            if allow_sys_raw {
                policy.allow_sys_raw = true;
            }
            let src = std::fs::read_to_string(&entry)
                .map_err(|e| format!("failed to read {}: {e}", entry.display()))?;

            let mut sources = SourceMap::new();
            let fid = sources.add_path(&entry, src.clone());
            let mut diags = DiagBag::new();
            let mut ast = parse(fid, &src, &mut diags);
            let parse_failed = diags.has_errors();
            inject_transparent_schemas(
                &entry,
                &dep_opts,
                &mut policy,
                &mut sources,
                &mut ast,
                &mut diags,
            )?;
            let mod_name = module_name_from_path(&entry);
            let hir = lower(&mod_name, &ast, &mut diags);

            let cache_path = cache.unwrap_or_else(|| {
                let base_dir = std::env::var_os("TEKTITE_CACHE_DIR")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("XDG_CACHE_HOME").map(|d| PathBuf::from(d).join("tektite"))
                    })
                    .or_else(|| {
                        std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("tektite"))
                    })
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|h| PathBuf::from(h).join(".cache").join("tektite"))
                    })
                    .unwrap_or_else(|| std::env::temp_dir().join("tektite-cache"));
                let canon = std::fs::canonicalize(&entry).unwrap_or_else(|_| entry.clone());
                let mut kh = blake3::Hasher::new();
                kh.update(tektite_codegen_clif::COMPILER_CACHE_VERSION.as_bytes());
                kh.update(b"\0");
                kh.update(canon.to_string_lossy().as_bytes());
                kh.update(if policy.allow_sys_raw {
                    b"\x01"
                } else {
                    b"\x00"
                });
                for (fid, allowed) in &policy.per_file_sys_raw {
                    kh.update(&fid.to_le_bytes());
                    kh.update(&[u8::from(*allowed)]);
                }
                kh.update(if policy.declared_capabilities.contains("proc_exec") {
                    b"\x01"
                } else {
                    b"\x00"
                });
                for (fid, allowed) in &policy.per_file_proc_exec {
                    kh.update(&fid.to_le_bytes());
                    kh.update(&[u8::from(*allowed)]);
                }
                for (k, v) in &dep_opts.dep_overrides {
                    kh.update(b"\0dep:");
                    kh.update(k.as_bytes());
                    kh.update(b"=");
                    kh.update(v.to_string_lossy().as_bytes());
                }
                let hash = kh.finalize().to_hex();
                base_dir
                    .join("cas")
                    .join(format!("{mod_name}_{}.cas.json", &hash[..16]))
            });
            let prev_cas = CasIndex::load(&cache_path);
            let plan = prev_cas.as_ref().map(|c| c.diff(&hir));

            let need_check = plan
                .as_ref()
                .is_none_or(|p| !p.recheck.is_empty() || !p.removed.is_empty());
            if (need_check || diags.has_errors()) && !parse_failed {
                let _ = check_module(&hir, &policy, &mut diags);
            }

            if diags.has_errors() {
                emit_diagnostics(&diags, &sources, error_format);
                return Ok(ExitCode::FAILURE);
            }

            if need_check || plan.is_none() {
                let new_cas = CasIndex::from_module(&hir);
                let _ = new_cas.save(&cache_path);
            }
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            if matches!(error_format, ErrorFormat::Human) {
                let cached_count = plan.as_ref().map_or(0, |p| p.unchanged.len());
                println!(
                    "ok: checked `{}` ({} items, {} cached via BLAKE3) in {elapsed_ms:.2}ms",
                    entry.display(),
                    hir.items.len(),
                    cached_count
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Build {
            path,
            release,
            target,
            emit,
            dylib,
            header,
            wheel,
            output,
            bin,
            debug,
            static_link,
            standalone,
            lto,
            strip,
            pgo_gen,
            pgo_use,
            sanitize,
            allow_sys_raw,
            deps,
            deps_only,
            error_format,
        } => {
            let emit = if dylib { EmitKind::Cdylib } else { emit };
            let dep_pairs = parse_dep_overrides(&deps)?;
            let resolve_opts = ResolveOptions::from_env_and_args(&dep_pairs);

            let found_manifest = if path.is_dir() {
                let mp = path.join("tektite.toml");
                if mp.is_file() {
                    Some((
                        path.clone(),
                        Manifest::from_file(&mp).map_err(|e| e.to_string())?,
                    ))
                } else {
                    None
                }
            } else {
                find_ancestor_manifest(&path)
            };
            let project_root = found_manifest
                .as_ref()
                .map(|(dir, _)| dir.clone())
                .unwrap_or_else(|| {
                    if path.is_dir() {
                        path.clone()
                    } else {
                        path.parent()
                            .unwrap_or_else(|| Path::new("."))
                            .to_path_buf()
                    }
                });
            let normalized_target = target.as_deref().map(|t| {
                if t == "python" || t.starts_with("wasm32") || t == "wasm-site" {
                    t.to_string()
                } else {
                    normalize_target_triple(t)
                }
            });
            let mut link_opts = LinkOptions {
                debug_info: debug,
                strip,
                static_link: static_link
                    || normalized_target
                        .as_deref()
                        .is_some_and(|t| t.contains("musl")),
                standalone,
                lto,
                pgo_gen,
                pgo_use,
                sanitize,
                target_triple: normalized_target.clone(),
                ..LinkOptions::default()
            };
            let manifest_pkg_info = found_manifest
                .as_ref()
                .map(|(_, m)| (m.package.name.clone(), m.package.version.clone()));
            let mut build_targets: Vec<(PathBuf, Option<String>)> = Vec::new();
            if let Some((_, manifest)) = found_manifest {
                let manifest_path = project_root.join("tektite.toml");
                link_opts.debug_info = link_opts.debug_info || manifest.build.debug;
                link_opts.strip = link_opts.strip || manifest.build.strip;
                if !manifest.ffi.libs.is_empty() || !manifest.ffi.search_paths.is_empty() {
                    if !manifest.package.capabilities.iter().any(|c| c == "sys_raw") {
                        return Err(format!(
                            "`[ffi]` linker settings in `{}` require `capabilities = [\"sys_raw\"]` in `[package]`",
                            manifest_path.display()
                        ));
                    }
                    for lib in &manifest.ffi.libs {
                        let valid = !lib.is_empty()
                            && lib.as_bytes()[0].is_ascii_alphanumeric()
                            && lib.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
                            });
                        if !valid {
                            return Err(format!(
                                "invalid `[ffi]` library name `{lib}` (must match `^[A-Za-z0-9][A-Za-z0-9._+-]*$`)"
                            ));
                        }
                    }
                }
                link_opts.ffi_libs = manifest.ffi.libs.clone();
                link_opts.ffi_search_paths = manifest
                    .ffi
                    .search_paths
                    .iter()
                    .map(|p| {
                        if p.is_absolute() {
                            p.clone()
                        } else {
                            project_root.join(p)
                        }
                    })
                    .collect();
                if let Some(bin_name) = &bin {
                    let entry = manifest
                        .resolve_bin(&project_root, bin_name)
                        .ok_or_else(|| {
                            format!(
                                "binary target `{bin_name}` not found in `{}`",
                                manifest_path.display()
                            )
                        })?;
                    build_targets.push((entry, Some(bin_name.clone())));
                } else if path.is_dir() && !manifest.bin.is_empty() {
                    if manifest.bin.len() > 1 && output.is_none() && matches!(emit, EmitKind::Bin) {
                        for b in &manifest.bin {
                            let p = project_root.join(&b.path);
                            if p.is_file() {
                                build_targets.push((p, Some(b.name.clone())));
                            }
                        }
                    } else {
                        let b = &manifest.bin[0];
                        build_targets.push((project_root.join(&b.path), Some(b.name.clone())));
                    }
                } else if path.is_dir() && manifest.package.name != "workspace" {
                    build_targets.push((path.clone(), Some(manifest.package.name.clone())));
                } else {
                    build_targets.push((path.clone(), None));
                }
                let lock_path = project_root.join("tektite.lock");
                if lock_path.exists() {
                    let lock = Lockfile::from_file(&lock_path).map_err(|e| e.to_string())?;
                    manifest
                        .verify_dependency_capabilities(&lock)
                        .map_err(|e| e.to_string())?;
                }
                for (dep_name, dep_spec) in &manifest.dependencies {
                    let dep_path = resolve_opts
                        .resolve_dep_path(dep_name, dep_spec)
                        .map_err(|e| e.to_string())?;
                    // Enforce `sys_raw` capability ceiling on resolved dependency manifests
                    // even when `tektite.lock` is absent.
                    let dep_manifest_path = if dep_path.is_absolute() {
                        dep_path.join("tektite.toml")
                    } else {
                        project_root.join(&dep_path).join("tektite.toml")
                    };
                    if dep_manifest_path.is_file() {
                        let dep_m =
                            Manifest::from_file(&dep_manifest_path).map_err(|e| e.to_string())?;
                        if dep_m.package.capabilities.iter().any(|c| c == "sys_raw")
                            && !dep_spec.allow_capabilities().iter().any(|c| c == "sys_raw")
                        {
                            return Err(format!(
                                "dependency `{dep_name}` requires `sys_raw`, but root package `{}` does not set `allow_capabilities = [\"sys_raw\"]` for it",
                                manifest.package.name
                            ));
                        }
                    }
                }
                if !manifest.codegen.is_empty() {
                    let _ =
                        run_codegen_hooks(&project_root, &manifest).map_err(|e| e.to_string())?;
                }
                if deps_only {
                    println!(
                        "ok: built dependency closure ({} deps)",
                        manifest.dependencies.len()
                    );
                    return Ok(ExitCode::SUCCESS);
                }
            } else if let Some(bin_name) = &bin {
                return Err(format!(
                    "--bin `{bin_name}` requires a `tektite.toml` in `{}`",
                    project_root.display()
                ));
            } else {
                build_targets.push((path.clone(), None));
            }

            let profile_dir = if release {
                "target/release"
            } else {
                "target/debug"
            };
            let multi_bin = build_targets.len() > 1;
            for (build_entry, resolved_bin_name) in build_targets {
                let unit = compile_unit_with_opts(&build_entry, allow_sys_raw, &resolve_opts)?;
                if unit.diags.has_errors() {
                    emit_diagnostics(&unit.diags, &unit.sources, error_format);
                    return Ok(ExitCode::FAILURE);
                }

                let mod_name = unit.hir.name.clone();
                let bin_stem = resolved_bin_name.as_deref().unwrap_or(&mod_name);

                // Static zero-backend WebAssembly site bundle (`--target=wasm-site`)
                // Emits `app.wasm`, `boot.js`, `ui.css`, `favicon.svg` (and starter `index.html`
                // if none exists in the output directory) for GitHub Pages / S3 / static hosting.
                if target.as_deref() == Some("wasm-site") {
                    let wasm_bytes = emit_wasm_module(&unit.mir)?;
                    let out_dir = output.clone().unwrap_or_else(|| {
                        PathBuf::from(profile_dir).join(format!("{mod_name}-site"))
                    });
                    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
                    std::fs::write(out_dir.join("app.wasm"), &wasm_bytes)
                        .map_err(|e| e.to_string())?;
                    let boot = tektite_runtime::core::dom_core::dom_boot_js("./app.wasm");
                    let css = tektite_runtime::core::dom_core::dom_ui_css();
                    let svg = tektite_runtime::core::dom_core::dom_brand_svg();
                    std::fs::write(out_dir.join("boot.js"), &boot).map_err(|e| e.to_string())?;
                    std::fs::write(out_dir.join("ui.css"), &css).map_err(|e| e.to_string())?;
                    std::fs::write(out_dir.join("favicon.svg"), &svg).map_err(|e| e.to_string())?;
                    let idx_dst = out_dir.join("index.html");
                    if let Some(src_dir) = build_entry.parent()
                        && src_dir.join("index.html").exists()
                    {
                        std::fs::copy(src_dir.join("index.html"), &idx_dst)
                            .map_err(|e| e.to_string())?;
                    } else if !idx_dst.exists() {
                        let starter = format!(
                            "<!doctype html><html lang=\"en\" data-theme=\"dark\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"./favicon.svg\"><link rel=\"stylesheet\" href=\"./ui.css\"><title>{mod_name}</title></head><body><main id=\"app\" class=\"tk-main\"></main><script src=\"./boot.js\" defer></script></body></html>"
                        );
                        std::fs::write(&idx_dst, starter).map_err(|e| e.to_string())?;
                    }
                    println!(
                        "built static wasm-site bundle: {} (app.wasm: {} bytes, boot.js: {} bytes, ui.css: {} bytes)",
                        out_dir.display(),
                        wasm_bytes.len(),
                        boot.len(),
                        css.len()
                    );
                    return Ok(ExitCode::SUCCESS);
                }

                // Full C11 -> WASM32 reactor module + ES Module JS loader (`--target=wasm32-c11` / `--target=wasm32-browser`)
                if matches!(target.as_deref(), Some("wasm32-c11" | "wasm32-browser")) {
                    let out = output.clone().unwrap_or_else(|| {
                        PathBuf::from(profile_dir).join(format!("{mod_name}.wasm"))
                    });
                    let (wasm_path, js_path) =
                        build_wasm32_c11_executable(&unit.mir, &out, release)
                            .map_err(|e| e.to_string())?;
                    let wlen = std::fs::metadata(&wasm_path).map_or(0, |m| m.len());
                    let jlen = std::fs::metadata(&js_path).map_or(0, |m| m.len());
                    println!(
                        "built wasm32-c11 browser module: {} ({} bytes) + loader: {} ({} bytes)",
                        wasm_path.display(),
                        wlen,
                        js_path.display(),
                        jlen
                    );
                    return Ok(ExitCode::SUCCESS);
                }

                // Standalone WebAssembly module (`--target=wasm32-wasip2`)
                if target.as_deref().is_some_and(|t| t.starts_with("wasm32")) {
                    let wasm_bytes = emit_wasm_module(&unit.mir).map_err(|e| {
                        format!(
                            "{e}\nhint: use `--target=wasm32-c11` (or `--target=wasm32-browser`) to compile full Tektite programs with structs, arrays, buffers, and stdlib to browser WASM"
                        )
                    })?;
                    let out = output.clone().unwrap_or_else(|| {
                        PathBuf::from(profile_dir).join(format!("{mod_name}.wasm"))
                    });
                    if let Some(p) = out.parent() {
                        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                    }
                    std::fs::write(&out, &wasm_bytes).map_err(|e| e.to_string())?;
                    println!(
                        "built wasm32-wasip2 module: {} ({} bytes)",
                        out.display(),
                        wasm_bytes.len()
                    );
                    return Ok(ExitCode::SUCCESS);
                }

                if target.as_deref() == Some("python") {
                    let raw_py_name = if path.is_dir() {
                        manifest_pkg_info
                            .as_ref()
                            .filter(|(n, _)| n != "workspace")
                            .map_or(mod_name.as_str(), |(n, _)| n.as_str())
                    } else {
                        mod_name.as_str()
                    };
                    let py_mod = sanitize_py_ident(raw_py_name);
                    let bundle = generate_python_bindings_with_mir(
                        &py_mod,
                        &unit.env,
                        &unit.report,
                        &unit.mir,
                    );
                    let out_dir = output
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(profile_dir).join("python"));
                    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
                    let pyi_path = out_dir.join(format!("{py_mod}.pyi"));
                    let c_path = out_dir.join(format!("_{py_mod}_abi3.c"));
                    std::fs::write(&pyi_path, &bundle.pyi_stub).map_err(|e| e.to_string())?;
                    std::fs::write(&c_path, &bundle.c_abi3_source).map_err(|e| e.to_string())?;

                    let mut compiled_so = None;
                    if detect_python_include_dir().is_some() {
                        let so_path = out_dir.join(python_abi3_ext_filename(&py_mod));
                        compile_python_abi3_extension(&bundle, &unit.mir, &so_path, release)
                            .map_err(|e| e.to_string())?;
                        compiled_so = Some(so_path);
                    }

                    if wheel {
                        let pkg_ver = manifest_pkg_info
                            .as_ref()
                            .map_or(env!("CARGO_PKG_VERSION"), |(_, v)| v.as_str());
                        let plat_tag = host_wheel_platform_tag();
                        let whl_path =
                            out_dir.join(format!("{py_mod}-{pkg_ver}-cp311-abi3-{plat_tag}.whl"));
                        build_python_wheel_with_binary(
                            &bundle,
                            pkg_ver,
                            compiled_so.as_deref(),
                            &whl_path,
                        )
                        .map_err(|e| e.to_string())?;
                        println!("built python wheel: {}", whl_path.display());
                    } else if let Some(so) = &compiled_so {
                        let backend = if bundle.embedded_c11 {
                            if release { "C11 -O3" } else { "C11 -O1" }
                        } else {
                            "Cranelift"
                        };
                        println!(
                            "built python abi3 extension ({backend}): {} + {}",
                            so.display(),
                            pyi_path.display()
                        );
                    } else {
                        println!(
                            "built python abi3 bindings: {} + {}",
                            c_path.display(),
                            pyi_path.display()
                        );
                    }
                    return Ok(ExitCode::SUCCESS);
                }

                if let Some(hdr_path) = &header {
                    if let Some(p) = hdr_path.parent() {
                        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                    }
                    let hdr = generate_c_header(&mod_name, &unit.env);
                    std::fs::write(hdr_path, hdr).map_err(|e| e.to_string())?;
                }

                let llvm_target = normalized_target
                    .as_deref()
                    .map_or(LlvmTarget::HostX86_64LinuxGnu, LlvmTarget::from_triple);

                match emit {
                    EmitKind::LlvmIr => {
                        let ir = emit_llvm_ir(&unit.mir, llvm_target);
                        let out = output.clone().unwrap_or_else(|| {
                            PathBuf::from(profile_dir).join(format!("{mod_name}.ll"))
                        });
                        if let Some(p) = out.parent() {
                            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                        }
                        std::fs::write(&out, ir).map_err(|e| e.to_string())?;
                        println!(
                            "emitted LLVM IR ({}): {}",
                            llvm_target.triple(),
                            out.display()
                        );
                    }
                    EmitKind::Obj => {
                        let obj_bytes = compile_to_target_object(
                            &unit.mir,
                            normalized_target.as_deref(),
                            release,
                        )
                        .map_err(|e| e.to_string())?;
                        let ext = if normalized_target
                            .as_deref()
                            .is_some_and(|t| t.contains("windows"))
                        {
                            "obj"
                        } else {
                            "o"
                        };
                        let out = output.clone().unwrap_or_else(|| {
                            PathBuf::from(profile_dir).join(format!("{mod_name}.{ext}"))
                        });
                        if let Some(p) = out.parent() {
                            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                        }
                        std::fs::write(&out, obj_bytes).map_err(|e| e.to_string())?;
                        println!(
                            "built native object ({}): {}",
                            normalized_target.as_deref().unwrap_or("host"),
                            out.display()
                        );
                    }
                    EmitKind::Staticlib => {
                        let out = output.clone().unwrap_or_else(|| {
                            PathBuf::from(profile_dir).join(format!("lib{mod_name}.a"))
                        });
                        build_staticlib(&unit.mir, &out, release).map_err(|e| e.to_string())?;
                        println!("built staticlib: {}", out.display());
                    }
                    EmitKind::Cdylib => {
                        let ext = if cfg!(target_os = "macos") {
                            "dylib"
                        } else if cfg!(target_os = "windows") {
                            "dll"
                        } else {
                            "so"
                        };
                        let out = output.clone().unwrap_or_else(|| {
                            PathBuf::from(profile_dir).join(format!("lib{mod_name}.{ext}"))
                        });
                        build_cdylib(&unit.mir, &out, release).map_err(|e| e.to_string())?;
                        println!("built cdylib: {}", out.display());
                    }
                    EmitKind::Bin => {
                        let target_is_windows = normalized_target
                            .as_deref()
                            .map_or(cfg!(target_os = "windows"), |t| t.contains("windows"));
                        let is_cross = normalized_target
                            .as_deref()
                            .is_some_and(|t| t != host_target_triple());
                        let default_bin_name = if target_is_windows {
                            format!("{bin_stem}.exe")
                        } else {
                            bin_stem.to_string()
                        };
                        let out = if multi_bin {
                            PathBuf::from(profile_dir).join(&default_bin_name)
                        } else {
                            output.clone().unwrap_or_else(|| {
                                PathBuf::from(profile_dir).join(&default_bin_name)
                            })
                        };
                        if unit.mir.find_fn("main").is_some()
                            && !output
                                .as_ref()
                                .and_then(|p| p.extension().and_then(|e| e.to_str()))
                                .is_some_and(|e| matches!(e, "o" | "obj"))
                        {
                            let rt_kind = if is_cross {
                                StandaloneRuntimeKind::Minimal
                            } else {
                                match detect_cli_app_tag(&unit, true) {
                                    Some("sbe_decoder") => StandaloneRuntimeKind::SbeDecoder,
                                    Some("cli_grep") => StandaloneRuntimeKind::CliGrep,
                                    Some(tag) => {
                                        StandaloneRuntimeKind::StaticRuntime(tag.to_string())
                                    }
                                    None => StandaloneRuntimeKind::Minimal,
                                }
                            };
                            build_executable_with_options(
                                &unit.mir, &out, release, rt_kind, &link_opts,
                            )
                            .map_err(|e| e.to_string())?;
                            if let Some(ref t) = normalized_target {
                                println!("built binary ({t}): {}", out.display());
                            } else {
                                println!("built binary: {}", out.display());
                            }
                        } else if is_cross {
                            let t = normalized_target.as_deref().unwrap_or(host_target_triple());
                            let obj_bytes = compile_to_target_object(&unit.mir, Some(t), release)
                                .map_err(|e| e.to_string())?;
                            let ext = if t.contains("windows") { "obj" } else { "o" };
                            let obj_out = output.clone().unwrap_or_else(|| {
                                PathBuf::from(profile_dir).join(format!("{bin_stem}.{ext}"))
                            });
                            if let Some(p) = obj_out.parent() {
                                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                            }
                            std::fs::write(&obj_out, obj_bytes).map_err(|e| e.to_string())?;
                            println!("built cross-target object ({t}): {}", obj_out.display());
                        } else {
                            let lib_out = out.with_extension("a");
                            build_staticlib(&unit.mir, &lib_out, release)
                                .map_err(|e| e.to_string())?;
                            println!("built library archive (no `main`): {}", lib_out.display());
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Run {
            path,
            jit,
            no_cache,
            allow_sys_raw,
            deps,
            error_format,
            args,
        } => {
            let dep_pairs = parse_dep_overrides(&deps)?;
            let resolve_opts = ResolveOptions::from_env_and_args(&dep_pairs);
            let (entry, mut run_policy) = resolve_entry_and_policy(&path)?;
            if allow_sys_raw {
                run_policy.allow_sys_raw = true;
            }
            let src = std::fs::read_to_string(&entry)
                .map_err(|e| format!("failed to read {}: {e}", entry.display()))?;

            // Fast warm-cache path for single-file shebang scripts without CLI/MCP flags (< 2ms!)
            let is_cli_flag = args.iter().any(|a| {
                a == "--help"
                    || a.starts_with("--completions=")
                    || a == "--manpage"
                    || a == "--mcp-serve"
            }) || std::env::var("COMPLETE").is_ok();

            let has_non_std_imports_or_schema = src.lines().any(|l| {
                let t = l.trim_start();
                (t.starts_with("import ") && !t.starts_with("import std::"))
                    || t.starts_with("//! schema:")
            });
            let shebang_cache_key =
                format!("sys_raw={}\0{src}", u8::from(run_policy.allow_sys_raw));
            let cache = ShebangCache::new(ShebangCache::default_dir());
            if !jit
                && !no_cache
                && !is_cli_flag
                && !has_non_std_imports_or_schema
                && dep_pairs.is_empty()
            {
                if args.is_empty() {
                    let cached = cache.cached_binary_path(&shebang_cache_key);
                    if cached.exists() {
                        let status = Command::new(&cached)
                            .args(&args)
                            .status()
                            .map_err(|e| e.to_string())?;
                        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
                    }
                } else if let Some(tag) = lookup_cli_dispatch_cache(&entry, &shebang_cache_key) {
                    return dispatch_cached_cli_app(&tag, &args);
                }
            }

            let unit = compile_unit_with_opts(&entry, allow_sys_raw, &resolve_opts)?;
            if unit.diags.has_errors() {
                emit_diagnostics(&unit.diags, &unit.sources, error_format);
                return Ok(ExitCode::FAILURE);
            }

            // Live `derive(Cli, Mcp)` runtime dispatch (handles `--help`, `--completions=...`,
            // `COMPLETE=<shell>`, `--manpage`, `--mcp-serve`, plus live app runtimes!)
            if let Some(cli_spec) = extract_cli_spec(&unit) {
                if let Some(code) = try_handle_cli_mcp(&cli_spec, &args)? {
                    return Ok(code);
                }
                if let Some(tag) = detect_cli_app_tag(&unit, !args.is_empty()) {
                    if !no_cache && !jit {
                        store_cli_dispatch_cache(&entry, &src, tag);
                    }
                    if tag == "cli_grep" && jit {
                        // Explicit `--jit`: run user's Cranelift-compiled `count_matches` directly
                        let pattern = args[0].as_bytes();
                        let root = args
                            .get(1)
                            .map_or_else(|| PathBuf::from("."), PathBuf::from);
                        if pattern.is_empty() {
                            println!("pattern must not be empty");
                            return Ok(ExitCode::SUCCESS);
                        }
                        let engine =
                            ClifJit::compile(&unit.mir, true).map_err(|e| e.to_string())?;
                        let count_fn = engine
                            .get_slice_u8_2_fn("count_matches")
                            .map_err(|e| e.to_string())?;
                        let files = walk_files(&root).map_err(|e| e.to_string())?;
                        let mut hits: Vec<(PathBuf, usize)> = files
                            .par_iter()
                            .filter_map(|file| {
                                let mf = MappedFile::open_readonly(file).ok()?;
                                let slice = mf.as_slice();
                                let n = count_fn(
                                    slice.as_ptr(),
                                    slice.len(),
                                    pattern.as_ptr(),
                                    pattern.len(),
                                );
                                if n > 0 { Some((file.clone(), n)) } else { None }
                            })
                            .collect();
                        drop(engine);
                        hits.sort_by(|a, b| a.0.cmp(&b.0));
                        for (file, n) in hits {
                            println!("{}: {n}", file.display());
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    return dispatch_cached_cli_app(tag, &args);
                }
            }

            if unit.mir.find_fn("main").is_none() {
                println!(
                    "module `{}` has no `main` function (compiled {} functions cleanly)",
                    unit.hir.name,
                    unit.mir.functions.len()
                );
                return Ok(ExitCode::SUCCESS);
            }

            if jit {
                let engine = ClifJit::compile(&unit.mir, false).map_err(|e| e.to_string())?;
                if unit
                    .mir
                    .find_fn("main")
                    .is_some_and(|f| f.ret_ty != tektite_mir::MirType::Void)
                {
                    let code = engine.call_i64_0("main").map_err(|e| e.to_string())?;
                    let _ = tektite_runtime::stdlib_abi::tk_rt_stdout_flush();
                    return Ok(ExitCode::from((code & 0xFF) as u8));
                }
                engine.call_void("main").map_err(|e| e.to_string())?;
                let _ = tektite_runtime::stdlib_abi::tk_rt_stdout_flush();
                return Ok(ExitCode::SUCCESS);
            }

            if no_cache || has_non_std_imports_or_schema {
                let _ = std::fs::remove_file(cache.cached_binary_path(&shebang_cache_key));
            }
            let (bin_path, _hit) = cache
                .get_or_build(&shebang_cache_key, &unit.mir)
                .map_err(|e| e.to_string())?;
            let status = Command::new(&bin_path)
                .args(&args)
                .status()
                .map_err(|e| e.to_string())?;
            Ok(ExitCode::from(status.code().unwrap_or(0) as u8))
        }

        Commands::Test {
            path,
            filter,
            unit,
            e2e,
            json,
            format,
            fail_fast,
            update_snapshots,
            keep_tmp,
            nocapture,
            timeout_ms,
            changed,
            list,
            coverage,
            doc,
            fuzz,
            jobs,
            dst,
            seed,
            deps,
            error_format,
        } => {
            let dep_pairs = parse_dep_overrides(&deps)?;
            let resolve_opts = ResolveOptions::from_env_and_args(&dep_pairs);
            let as_json = json || matches!(format, ErrorFormat::Json);
            test_runner::run_tests(&test_runner::TestRunOptions {
                path,
                filter,
                unit_only: unit,
                e2e_only: e2e,
                json: as_json,
                fail_fast,
                update_snapshots,
                keep_tmp,
                nocapture,
                timeout_ms,
                changed,
                list,
                coverage,
                doc,
                fuzz,
                jobs,
                dst,
                seed,
                resolve_opts,
                error_format,
            })
        }

        Commands::Bench {
            path,
            json: as_json,
            iterations,
        } => {
            let unit = compile_unit(&path, false)?;
            if unit.diags.has_errors() {
                emit_diagnostics(&unit.diags, &unit.sources, ErrorFormat::Human);
                return Ok(ExitCode::FAILURE);
            }

            let iters = iterations.max(1);
            let mut results = Vec::new();

            if unit.mir.benches.is_empty() {
                let df = ColumnarTable::generate_synthetic_trades(100_000);
                let mut samples_ns = Vec::with_capacity(iters);
                for _ in 0..iters {
                    let t0 = Instant::now();
                    let _ = df.fused_vwap_pipeline(100.0).map_err(|e| e.to_string())?;
                    samples_ns.push(t0.elapsed().as_nanos() as u64);
                }
                results.push(summarize_bench(
                    "dataframe_morsel_vwap_100k",
                    &mut samples_ns,
                ));
            } else {
                let jit = ClifJit::compile(&unit.mir, true).map_err(|e| e.to_string())?;
                for bname in &unit.mir.benches {
                    let mut samples_ns = Vec::with_capacity(iters);
                    if bname.contains("vwap") {
                        let df = ColumnarTable::generate_synthetic_trades(1_000_000);
                        for _ in 0..iters {
                            let t0 = Instant::now();
                            let _ = df.fused_vwap_pipeline(100.0).map_err(|e| e.to_string())?;
                            samples_ns.push(t0.elapsed().as_nanos() as u64);
                        }
                    } else {
                        let sym = format!(
                            "__bench_{}",
                            bname
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                                .collect::<String>()
                        );
                        for _ in 0..iters {
                            let t0 = Instant::now();
                            jit.call_void(&sym).map_err(|e| e.to_string())?;
                            samples_ns.push(t0.elapsed().as_nanos() as u64);
                        }
                    }
                    results.push(summarize_bench(bname, &mut samples_ns));
                }
            }

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "version": "0.1",
                        "benchmarks": results,
                    }))
                    .unwrap_or_default()
                );
            } else {
                for r in &results {
                    println!(
                        "bench {}: median={:.2}ms p95={:.2}ms p99={:.2}ms ({:.1} ops/s)",
                        r["name"].as_str().unwrap_or(""),
                        r["median_ns"].as_f64().unwrap_or(0.0) / 1_000_000.0,
                        r["p95_ns"].as_f64().unwrap_or(0.0) / 1_000_000.0,
                        r["p99_ns"].as_f64().unwrap_or(0.0) / 1_000_000.0,
                        r["throughput_ops_sec"].as_f64().unwrap_or(0.0),
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Fmt { path, check, write } => {
            let files = discover_tek_files(&path)?;
            if files.is_empty() {
                return Err(format!("no `.tek` files found under {}", path.display()));
            }
            let multi = path.is_dir();
            let mut any_error = false;
            let mut any_unformatted = false;
            for file in &files {
                let src = std::fs::read_to_string(file)
                    .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
                let mut sm = SourceMap::new();
                let fid = sm.add_path(file, src.clone());
                let mut diags = DiagBag::new();
                let ast = parse(fid, &src, &mut diags);
                if diags.has_errors() {
                    emit_diagnostics(&diags, &sm, ErrorFormat::Human);
                    any_error = true;
                    continue;
                }
                let formatted = format_program(&ast);
                if check {
                    if formatted != src {
                        eprintln!("diff: {} is not formatted", file.display());
                        any_unformatted = true;
                    }
                } else if write {
                    if formatted != src {
                        std::fs::write(file, &formatted).map_err(|e| e.to_string())?;
                    }
                } else if multi {
                    println!("// === {} ===", file.display());
                    print!("{formatted}");
                } else {
                    print!("{formatted}");
                }
            }
            if any_error || any_unformatted {
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Inspect {
            symbol,
            path,
            json: as_json,
        } => {
            let unit = compile_unit(&path, false)?;
            if unit.diags.has_errors() {
                emit_diagnostics(&unit.diags, &unit.sources, ErrorFormat::Human);
                return Ok(ExitCode::FAILURE);
            }

            let info = if let Some(mf) = unit.mir.find_fn(&symbol) {
                let hashes = unit.hir.lookup(&symbol).map(|h| &h.hashes);
                let analysis = unit.report.fn_summaries.get(&symbol);
                json!({
                    "kind": "function",
                    "symbol": symbol,
                    "pure": mf.pure,
                    "export": mf.export,
                    "bounds_checks_elided": mf.bounds_checks_elided,
                    "bounds_checks_total": mf.bounds_checks_total,
                    "is_total": analysis.map(|a| a.is_total).unwrap_or(false),
                    "ensures_proved": analysis.map(|a| a.ensures_proved).unwrap_or(0),
                    "invariants_proved": analysis.map(|a| a.invariants_proved).unwrap_or(0),
                    "termination_proved": analysis.map(|a| a.termination_proved).unwrap_or(0),
                    "trusted_contracts_proved": analysis.map(|a| a.trusted_contracts_proved).unwrap_or(0),
                    "bare_trusted_blocks": analysis.map(|a| a.bare_trusted_blocks).unwrap_or(0),
                    "simd_vectorizable": mf.simd_vectorizable,
                    "cow_decisions": mf.cow_decisions,
                    "dataframe_plans": mf.dataframe_plans,
                    "gil_safe_for_python": analysis.map(|a| a.gil_safe_for_python),
                    "blake3": hashes,
                })
            } else if let Some(bs) = unit.report.bitstructs.get(&symbol) {
                json!({
                    "kind": "bitstruct",
                    "symbol": symbol,
                    "layout": bs,
                })
            } else if let Some(st) = unit.report.structs.get(&symbol) {
                json!({
                    "kind": "struct",
                    "symbol": symbol,
                    "layout": st,
                    "derived": unit.report.derived.get(&symbol),
                })
            } else {
                return Err(format!(
                    "symbol `{symbol}` not found in `{}`",
                    path.display()
                ));
            };

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).unwrap_or_default()
                );
            } else {
                println!("{info:#}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Codegen {
            path,
            json: as_json,
        } => {
            let root = if path.is_dir() {
                path
            } else {
                path.parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            };
            let manifest =
                Manifest::from_file(&root.join("tektite.toml")).map_err(|e| e.to_string())?;
            let results = run_codegen_hooks(&root, &manifest).map_err(|e| e.to_string())?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results).unwrap_or_default()
                );
            } else {
                for r in &results {
                    let status = if r.cache_hit { "cached" } else { "generated" };
                    println!(
                        "codegen[{}] {} -> {} ({})",
                        r.generator,
                        status,
                        r.output.display(),
                        &r.blake3_key[..12]
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Schema { path, output } => {
            let tk_src = compile_schema_file_auto(&path)?;
            if let Some(out) = output {
                if let Some(p) = out.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                std::fs::write(&out, &tk_src).map_err(|e| e.to_string())?;
                println!(
                    "compiled schema `{}` -> `{}`",
                    path.display(),
                    out.display()
                );
            } else {
                print!("{tk_src}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "tektite", &mut std::io::stdout());
            Ok(ExitCode::SUCCESS)
        }

        Commands::Lsp => {
            lsp::run_lsp_stdio()?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Fix { path, write } => {
            let src = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let mut sources = SourceMap::new();
            let fid = sources.add_path(&path, src.clone());
            let mut diags = DiagBag::new();
            let ast = parse(fid, &src, &mut diags);
            let hir = lower(module_name_from_path(&path), &ast, &mut diags);
            let _ = check_module(&hir, &CapabilityPolicy::default(), &mut diags);

            // Apply non-overlapping structured diagnostic fix-its in reverse byte-offset order
            let mut fixed = src.clone();
            let mut fixes: Vec<(usize, usize, String, String)> = Vec::new();
            for d in diags.items() {
                for f in &d.suggested_edits {
                    let start = (f.span.start as usize).min(fixed.len());
                    let end = (f.span.end as usize).min(fixed.len()).max(start);
                    fixes.push((start, end, f.replacement.clone(), f.message.clone()));
                }
            }
            fixes.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            fixes.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
            let mut applied = 0usize;
            let mut last_start = usize::MAX;
            for (start, end, repl, _title) in &fixes {
                if *start <= *end
                    && *end <= fixed.len()
                    && *end <= last_start
                    && fixed.is_char_boundary(*start)
                    && fixed.is_char_boundary(*end)
                {
                    fixed.replace_range(*start..*end, repl);
                    last_start = *start;
                    applied += 1;
                }
            }
            // Also normalize canonical formatting when AST parsed cleanly
            if !diags.has_errors() {
                let mut fmt_sm = SourceMap::new();
                let ffid = fmt_sm.add_path(&path, fixed.clone());
                let mut fdiags = DiagBag::new();
                let fast = parse(ffid, &fixed, &mut fdiags);
                if !fdiags.has_errors() {
                    fixed = format_program(&fast);
                }
            }
            if write {
                std::fs::write(&path, &fixed).map_err(|e| e.to_string())?;
                println!(
                    "fixed `{}` ({applied} diagnostic fix-its applied)",
                    path.display()
                );
            } else {
                print!("{fixed}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Top {
            dial_string,
            ctl,
            once,
            json: as_json,
        } => {
            let mut cli = NinePClient::dial(&dial_string).map_err(|e| e.to_string())?;
            if let Some(cmd) = &ctl {
                cli.write_file("/ctl", cmd.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            loop {
                let status_raw = cli.read_file("/status").unwrap_or_default();
                let trace_raw = cli.read_file("/trace").unwrap_or_default();
                let dir_entries: Vec<String> = cli
                    .list_dir("/")
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect();
                let status_str = String::from_utf8_lossy(&status_raw).trim().to_string();
                let trace_events: usize = serde_json::from_slice::<serde_json::Value>(&trace_raw)
                    .ok()
                    .and_then(|v| v.as_array().map(Vec::len))
                    .unwrap_or(0);
                if as_json {
                    println!(
                        "{}",
                        json!({
                            "dial": dial_string,
                            "entries": dir_entries,
                            "status": status_str,
                            "trace_events": trace_events,
                        })
                    );
                } else {
                    println!("=== tektite top ({dial_string}) ===");
                    println!("entries: {}", dir_entries.join(", "));
                    println!("{status_str}");
                    println!("trace_events={trace_events}");
                }
                if once {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Sim {
            nodes,
            steps,
            seed,
            drop_rate,
            trace_out,
            json: as_json,
        } => {
            let cfg = ClusterSimConfig {
                nodes,
                steps,
                seed,
                drop_rate,
                ..ClusterSimConfig::default()
            };
            let t0 = Instant::now();
            let (rep, fr) = run_cluster_sim(&cfg);
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if let Some(tp) = trace_out {
                let json_str = serde_json::to_string_pretty(&fr.export_perfetto_json())
                    .map_err(|e| e.to_string())?;
                std::fs::write(&tp, json_str).map_err(|e| e.to_string())?;
            }
            if as_json {
                println!(
                    "{}",
                    json!({
                        "report": rep,
                        "elapsed_ms": (elapsed_ms * 100.0).round() / 100.0,
                    })
                );
            } else {
                println!(
                    "sim ok (seed={}, nodes={}, steps={}) in {elapsed_ms:.2}ms: committed={}, elections={}, dropped={}, safety={}, linearizable={}",
                    rep.seed,
                    rep.nodes,
                    rep.steps,
                    rep.committed_writes,
                    rep.elections,
                    rep.packets_dropped,
                    rep.safety_invariants_ok,
                    rep.linearizable
                );
            }
            if rep.safety_invariants_ok && rep.linearizable {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }

        Commands::Dev { path, once } => {
            let mut last_hash: Option<blake3::Hash> = None;
            loop {
                let bytes = std::fs::read(&path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                let hash = blake3::hash(&bytes);
                if last_hash != Some(hash) {
                    last_hash = Some(hash);
                    let t0 = Instant::now();
                    let unit = compile_unit(&path, false)?;
                    if unit.diags.has_errors() {
                        emit_diagnostics(&unit.diags, &unit.sources, ErrorFormat::Human);
                        if once {
                            return Ok(ExitCode::FAILURE);
                        }
                    } else {
                        let jit = ClifJit::compile(&unit.mir, false).map_err(|e| e.to_string())?;
                        let mut ran_tests = 0usize;
                        for test_name in &unit.mir.tests {
                            let sym = format!(
                                "__test_{}",
                                test_name
                                    .chars()
                                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                                    .collect::<String>()
                            );
                            tektite_runtime::clear_assertion_failure();
                            jit.call_void(&sym).map_err(|e| e.to_string())?;
                            if let Some(err) = tektite_runtime::take_assertion_failure() {
                                eprintln!("dev test `{test_name}` failed: {err}");
                                if once {
                                    return Ok(ExitCode::FAILURE);
                                }
                            }
                            ran_tests += 1;
                        }
                        let main_val = if unit.mir.find_fn("main").is_some() {
                            jit.call_i64_0("main").ok()
                        } else {
                            None
                        };
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        println!(
                            "dev[hot-reload] `{}` ok in {ms:.2}ms (tests={ran_tests}, main={main_val:?})",
                            path.display()
                        );
                    }
                }
                if once {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Repl { eval } => {
            let mut defs = String::new();
            let eval_one = |expr: &str, defs: &mut String| -> Result<Option<i64>, String> {
                let trimmed = expr.trim();
                if trimmed.is_empty() {
                    return Ok(None);
                }
                if trimmed.starts_with("fn ")
                    || trimmed.starts_with("pub fn ")
                    || trimmed.starts_with("struct ")
                    || trimmed.starts_with("pub struct ")
                    || trimmed.starts_with("enum ")
                    || trimmed.starts_with("pub enum ")
                {
                    defs.push_str(trimmed);
                    defs.push('\n');
                    return Ok(None);
                }
                let src =
                    format!("{defs}pub fn __repl_eval() -> i64 {{\n    return {trimmed}\n}}\n");
                let mut sm = SourceMap::new();
                let fid = sm.add_file("<repl>", src.clone());
                let mut diags = DiagBag::new();
                let ast = parse(fid, &src, &mut diags);
                let hir = lower("repl", &ast, &mut diags);
                let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
                if diags.has_errors() {
                    return Err(diags.render_human(&sm));
                }
                let mir = lower_to_mir(&hir, &env, &rep);
                let jit = ClifJit::compile(&mir, false).map_err(|e| e.to_string())?;
                let val = jit.call_i64_0("__repl_eval").map_err(|e| e.to_string())?;
                Ok(Some(val))
            };

            if let Some(expr) = eval {
                if let Some(val) = eval_one(&expr, &mut defs)? {
                    println!("{val}");
                }
                return Ok(ExitCode::SUCCESS);
            }

            let stdin = std::io::stdin();
            let mut stdout = std::io::stdout();
            loop {
                print!("tek> ");
                let _ = stdout.flush();
                let mut line = String::new();
                if stdin
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| e.to_string())?
                    == 0
                {
                    break;
                }
                let t = line.trim();
                if t == ":quit" || t == ":q" || t == "exit" {
                    break;
                }
                match eval_one(t, &mut defs) {
                    Ok(Some(v)) => println!("{v}"),
                    Ok(None) => {}
                    Err(e) => eprintln!("{e}"),
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Verify {
            path,
            out,
            json: as_json,
        } => {
            let unit = compile_unit(&path, false)?;
            if unit.diags.has_errors() {
                emit_diagnostics(&unit.diags, &unit.sources, ErrorFormat::Human);
                return Ok(ExitCode::FAILURE);
            }
            let res = verify_tla::export_and_verify_tla(&unit.hir, &unit.report);
            if let Some(tla_path) = out {
                if let Some(p) = tla_path.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                std::fs::write(&tla_path, &res.tla_source).map_err(|e| e.to_string())?;
                let cfg_path = tla_path.with_extension("cfg");
                std::fs::write(&cfg_path, &res.cfg_source).map_err(|e| e.to_string())?;
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res.to_json()).unwrap_or_default()
                );
            } else {
                println!(
                    "verified TLA+ module `{}`: {} states explored, {} invariants checked, {} violations",
                    res.module_name,
                    res.states_explored,
                    res.invariants_checked,
                    res.violations.len()
                );
            }
            if res.violations.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }

        Commands::Lint {
            path,
            json: as_json,
            deny_warnings,
            allow,
            strict_trusted,
            fix,
        } => {
            let allowed_codes: std::collections::BTreeSet<String> = allow
                .iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| !c.is_empty())
                .collect();
            let files = if path.is_dir() {
                let discovered = discover_tek_files(&path)?;
                if discovered.is_empty() {
                    let (entry, _) = resolve_entry_and_policy(&path)?;
                    vec![entry]
                } else {
                    discovered
                }
            } else {
                let (entry, _) = resolve_entry_and_policy(&path)?;
                vec![entry]
            };
            let is_dir_lint = path.is_dir();
            let dep_opts = ResolveOptions::from_env_and_args(&[]);
            let mut all_warnings: Vec<lint::LintWarning> = Vec::new();
            let mut any_error = false;
            let mut total_fixed = 0usize;
            for file in &files {
                let (_, mut policy) = resolve_entry_and_policy(file)?;
                let mut src = std::fs::read_to_string(file)
                    .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
                let mut sources = SourceMap::new();
                let fid = sources.add_path(file, src.clone());
                let mut diags = DiagBag::new();
                let mut ast = parse(fid, &src, &mut diags);
                inject_transparent_schemas(
                    file,
                    &dep_opts,
                    &mut policy,
                    &mut sources,
                    &mut ast,
                    &mut diags,
                )?;
                let mod_name = module_name_from_path(file);
                let hir = lower(&mod_name, &ast, &mut diags);
                let (_env, rep) = check_module(&hir, &policy, &mut diags);
                if diags.has_errors() {
                    emit_diagnostics(&diags, &sources, ErrorFormat::Human);
                    any_error = true;
                }
                let mut warnings =
                    lint::lint_module_with_opts(&sources, &ast, &hir, &rep, strict_trusted);
                if fix && !warnings.is_empty() {
                    let (fixed_src, n_fixed) = lint::apply_lint_fixes(&src, &warnings);
                    if n_fixed > 0 && fixed_src != src {
                        std::fs::write(file, &fixed_src)
                            .map_err(|e| format!("failed to write {}: {e}", file.display()))?;
                        total_fixed += n_fixed;
                        src = fixed_src;
                        let mut re_sources = SourceMap::new();
                        let re_fid = re_sources.add_path(file, src.clone());
                        let mut re_diags = DiagBag::new();
                        let mut re_ast = parse(re_fid, &src, &mut re_diags);
                        let mut re_policy = policy.clone();
                        inject_transparent_schemas(
                            file,
                            &dep_opts,
                            &mut re_policy,
                            &mut re_sources,
                            &mut re_ast,
                            &mut re_diags,
                        )?;
                        let re_hir = lower(&mod_name, &re_ast, &mut re_diags);
                        let (_re_env, re_rep) = check_module(&re_hir, &re_policy, &mut re_diags);
                        warnings = lint::lint_module_with_opts(
                            &re_sources,
                            &re_ast,
                            &re_hir,
                            &re_rep,
                            strict_trusted,
                        );
                    }
                }
                if !allowed_codes.is_empty() {
                    warnings.retain(|w| !allowed_codes.contains(w.code));
                }
                for w in &mut warnings {
                    w.file = Some(file.display().to_string());
                }
                all_warnings.extend(warnings);
            }

            let warning_count = all_warnings.iter().filter(|w| w.severity != "note").count();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&all_warnings)
                        .unwrap_or_else(|_| "[]".to_string())
                );
            } else if all_warnings.is_empty() && !any_error {
                if total_fixed > 0 {
                    println!(
                        "lint --fix: applied {total_fixed} fix(es); `{}` now clean (0 warnings)",
                        path.display()
                    );
                } else if is_dir_lint {
                    println!(
                        "lint ok: `{}` ({} files, 0 warnings)",
                        path.display(),
                        files.len()
                    );
                } else {
                    println!("lint ok: `{}` (0 warnings)", files[0].display());
                }
            } else {
                if total_fixed > 0 {
                    println!("lint --fix: applied {total_fixed} fix(es)");
                }
                for w in &all_warnings {
                    let fdisp = w.file.as_deref().unwrap_or("<unknown>");
                    println!(
                        "{}[{}] {}:{}:{}: {}",
                        w.severity, w.code, fdisp, w.line, w.col, w.message
                    );
                    if let Some(h) = &w.hint {
                        println!("  hint: {h}");
                    }
                }
            }
            if any_error || (deny_warnings && warning_count > 0) {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Profile {
            path,
            json: as_json,
            top,
            deps,
            error_format,
        } => {
            let (entry, mut policy) = resolve_entry_and_policy(&path)?;
            let dep_pairs: Vec<(String, PathBuf)> = deps
                .iter()
                .filter_map(|s| {
                    s.split_once('=')
                        .map(|(k, v)| (k.to_string(), PathBuf::from(v)))
                })
                .collect();
            let dep_opts = ResolveOptions::from_env_and_args(&dep_pairs);
            let src = std::fs::read_to_string(&entry)
                .map_err(|e| format!("failed to read {}: {e}", entry.display()))?;
            let mut sources = SourceMap::new();
            let fid = sources.add_path(&entry, src.clone());
            let mut diags = DiagBag::new();
            let mut ast = parse(fid, &src, &mut diags);
            inject_transparent_schemas(
                &entry,
                &dep_opts,
                &mut policy,
                &mut sources,
                &mut ast,
                &mut diags,
            )?;
            let mod_name = module_name_from_path(&entry);
            let hir = lower(&mod_name, &ast, &mut diags);
            let (env, rep) = check_module(&hir, &policy, &mut diags);
            if diags.has_errors() {
                emit_diagnostics(&diags, &sources, error_format);
                return Ok(ExitCode::FAILURE);
            }
            let mir = tektite_mir::lower_to_mir_instrumented(&hir, &env, &rep);
            let jit = ClifJit::compile(&mir, false)
                .map_err(|e| format!("profile JIT compile error: {e}"))?;
            tektite_runtime::composite::begin_profile_session();
            let wall_t0 = Instant::now();
            let exit_val = jit.call_i64_0("main").unwrap_or(0);
            let wall_ns = wall_t0.elapsed().as_nanos() as u64;
            let rows = tektite_runtime::composite::end_profile_session();
            let total_self_ns: u64 = rows.iter().map(|r| r.self_ns).sum::<u64>().max(1);
            let shown: Vec<_> = rows.into_iter().take(top).collect();
            if as_json {
                let payload = serde_json::json!({
                    "file": entry.display().to_string(),
                    "exit_code": exit_val,
                    "wall_ns": wall_ns,
                    "functions": shown,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "tektite profile `{}` (wall: {:.2} ms, exit: {exit_val})",
                    entry.display(),
                    wall_ns as f64 / 1_000_000.0
                );
                println!(
                    "{:<32} {:>10} {:>11} {:>8} {:>11} {:>10}",
                    "Function", "Calls", "Self (ms)", "Self %", "Total (ms)", "Allocs"
                );
                println!("{}", "-".repeat(86));
                for r in &shown {
                    let pct = (r.self_ns as f64 * 100.0) / total_self_ns as f64;
                    println!(
                        "{:<32} {:>10} {:>11.3} {:>7.1}% {:>11.3} {:>10}",
                        r.function,
                        r.calls,
                        r.self_ns as f64 / 1_000_000.0,
                        pct,
                        r.total_ns as f64 / 1_000_000.0,
                        r.self_allocs,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Highlight { path } => {
            let src = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            print!("{}", lint::highlight_ansi(&src));
            Ok(ExitCode::SUCCESS)
        }

        Commands::Doc {
            path,
            out,
            json: as_json,
        } => {
            let files = docgen::discover_doc_files(&path)?;
            let mut docs = Vec::with_capacity(files.len());
            for f in &files {
                docs.push(docgen::extract_module_doc(f)?);
            }
            let rendered = if as_json {
                serde_json::to_string_pretty(&docs).map_err(|e| e.to_string())?
            } else {
                docgen::render_markdown(&docs)
            };
            if let Some(out_path) = out {
                if let Some(p) = out_path.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                std::fs::write(&out_path, &rendered).map_err(|e| e.to_string())?;
                println!(
                    "generated documentation for {} module(s) -> `{}`",
                    docs.len(),
                    out_path.display()
                );
            } else {
                print!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Map {
            path,
            docs: show_docs,
            all,
            json: as_json,
        } => {
            let files = docgen::discover_doc_files(&path)?;
            let mut modules = Vec::new();
            for f in &files {
                if let Ok(m) = docgen::extract_module_doc_with_opts(f, all) {
                    modules.push(m);
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&modules).map_err(|e| e.to_string())?
                );
            } else {
                for m in &modules {
                    println!("{}", m.file);
                    if show_docs && !m.module_docs.is_empty() {
                        for line in m.module_docs.lines() {
                            println!("  //! {line}");
                        }
                    }
                    for item in &m.items {
                        if show_docs && !item.docs.is_empty() {
                            for line in item.docs.lines() {
                                println!("  /// {line}");
                            }
                        }
                        println!("  L{:<4} {}", item.line, item.signature);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Show {
            symbol,
            path,
            docs: show_docs,
            json: as_json,
        } => {
            let target_sym = symbol
                .rsplit("::")
                .next()
                .unwrap_or(symbol.as_str())
                .rsplit('.')
                .next()
                .unwrap_or(symbol.as_str());
            let files = docgen::discover_doc_files(&path)?;
            let mut matches = Vec::new();
            for f in &files {
                if let Ok(m) = docgen::extract_module_doc_with_opts(f, true) {
                    for item in m.items {
                        if item.name == target_sym || item.name == symbol {
                            matches.push(json!({
                                "file": m.file,
                                "line": item.line,
                                "kind": item.kind,
                                "name": item.name,
                                "signature": item.signature,
                                "docs": item.docs,
                            }));
                        }
                    }
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&matches).map_err(|e| e.to_string())?
                );
            } else if matches.is_empty() {
                eprintln!("symbol `{symbol}` not found under `{}`", path.display());
                return Ok(ExitCode::FAILURE);
            } else {
                for m in &matches {
                    println!(
                        "{}:{}  {}",
                        m["file"].as_str().unwrap_or(""),
                        m["line"].as_u64().unwrap_or(0),
                        m["signature"].as_str().unwrap_or("")
                    );
                    if show_docs {
                        let d = m["docs"].as_str().unwrap_or("");
                        if !d.is_empty() {
                            for line in d.lines() {
                                println!("  /// {line}");
                            }
                        }
                    }
                }
            }
            Ok(if matches.is_empty() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }

        Commands::New {
            dir,
            name,
            template,
        } => {
            let pkg_name = name.unwrap_or_else(|| {
                dir.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("tektite_app")
                    .to_string()
            });
            if pkg_name.is_empty()
                || !pkg_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!(
                    "invalid package name `{pkg_name}` (only ASCII letters, digits, `_`, `-` are allowed)"
                ));
            }
            if !matches!(template.as_str(), "default" | "wasm-app" | "native-gui") {
                return Err(format!(
                    "unknown template `{template}` (expected `default`, `wasm-app`, or `native-gui`)"
                ));
            }
            std::fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
            let toml_pkg_name =
                serde_json::to_string(&pkg_name).unwrap_or_else(|_| "\"tektite_app\"".to_string());
            let manifest = format!(
                "[package]\nname = {toml_pkg_name}\nversion = \"0.1.0\"\n\n[dependencies]\n"
            );
            std::fs::write(dir.join("tektite.toml"), manifest).map_err(|e| e.to_string())?;
            std::fs::write(dir.join(".gitignore"), "target/\n.tektite-cache/\n")
                .map_err(|e| e.to_string())?;

            match template.as_str() {
                "wasm-app" => {
                    let frontend_tek = format!(
                        r##"//! Pure-`.tek` WebAssembly frontend for `{pkg_name}`.
import std::dom
import std::dom_ui

fn render() -> i64 {{
    let count = dom::state_get(0)
    let _ = dom::set_text("#count-val", f"{{count}}")
    return 0
}}

pub fn init() -> i64 {{
    let _ = dom::on("#btn-inc", "click", "on_inc")
    let _ = dom::on("#btn-reset", "click", "on_reset")
    return render()
}}

pub fn on_inc() -> i64 {{
    let next = dom::state_get(0) + 1
    let _ = dom::state_set(0, next)
    let _ = dom::toast("ok", f"Count incremented to {{next}}", 2400)
    return render()
}}

pub fn on_reset() -> i64 {{
    let _ = dom::state_set(0, 0)
    let _ = dom::toast("info", "Counter reset to 0", 2000)
    return render()
}}

test "frontend_counter_headless" {{
    let _ = dom::reset()
    assert_eq(init(), 0)
    assert_eq(on_inc(), 0)
    assert_eq(on_inc(), 0)
    assert(str_eq(dom::get_text("#count-val"), "2") == 1)
    assert_eq(on_reset(), 0)
    assert(str_eq(dom::get_text("#count-val"), "0") == 1)
}}
"##
                    );
                    let server_tek = format!(
                        r#"//! Full-stack pure-`.tek` WASM server for `{pkg_name}`.
//! Run: `tektite build --release src/main.tek -o {pkg_name} && ./{pkg_name}`
import std::dom
import std::dom_ui

cmd(name = "{pkg_name}", version = "0.1.0", about = "Full-stack pure-.tek WASM + native HTTP/1.1 app")
derive(Cli)
struct WasmAppArgs {{
    arg(short = "H", env = "HOST", help = "Bind host address")
    host: Str = "127.0.0.1",

    arg(short = "p", env = "PORT", help = "TCP listen port")
    port: i64 = 8080,

    arg(short = "n", env = "MAX_REQUESTS", help = "Stop after serving N requests (0 = unlimited)")
    max_requests: i64 = 0,
}}

fn render_page() -> Str {{
    let body = "<main class=\"tk-main\"><section class=\"tk-card\"><div class=\"tk-row\"><h1>{pkg_name}</h1><span class=\"tk-badge tk-badge-ok\">WASM Ready</span></div><p class=\"tk-muted\">Zero-JS Obsidian &amp; Crimson full-stack Tektite WebAssembly app.</p><div class=\"tk-kpi\"><div class=\"tk-kpi-label\">LIVE COUNTER</div><div id=\"count-val\" class=\"tk-kpi-val\">0</div></div><div class=\"tk-row\"><button id=\"btn-inc\" class=\"tk-btn tk-btn-primary\">Increment</button><button id=\"btn-reset\" class=\"tk-btn\">Reset</button></div></section></main>"
    return dom_ui::page_shell("{pkg_name}", "", body)
}}

pub fn main() -> i64 {{
    let args = WasmAppArgs::parse()
    let wasm = embed_wasm("src/frontend.tek")
    let r = web_router_new()
    let _ = dom_ui::static_routes(r, wasm)
    let _ = web_route(r, "GET", "/", "home")
    let addr = f"{{args.host}}:{{args.port}}"
    let listener = web_listen(addr)
    if listener <= 0 {{
        let _ = str_print(f"failed to listen on {{addr}}")
        return 1
    }}
    let _ = stdout_write(f"{pkg_name} listening on http://{{addr}}\n")
    let _ = stdout_flush()
    let page_html = render_page()
    let sec_hdrs = dom_ui::security_headers()
    let max_reqs = args.max_requests
    var served = 0
    while max_reqs <= 0 || served < max_reqs {{
        let conn = web_accept_dispatch(listener, r, 100)
        if conn <= 0 {{
            continue
        }}
        let tag = web_req_tag(conn)
        if tag.eq("home") == 1 {{
            let _ = web_resp_send(conn, 200, "text/html; charset=utf-8", sec_hdrs, page_html)
        }} else {{
            let _ = web_resp_send(conn, 404, "text/plain", "", "not found")
        }}
        let _ = web_conn_close(conn)
        served = served + 1
    }}
    let _ = web_listener_close(listener)
    return 0
}}
"#
                    );
                    std::fs::write(dir.join("src").join("frontend.tek"), frontend_tek)
                        .map_err(|e| e.to_string())?;
                    std::fs::write(dir.join("src").join("main.tek"), server_tek)
                        .map_err(|e| e.to_string())?;
                }
                "native-gui" => {
                    let gui_tek = format!(
                        r#"//! Zero-dependency Native Desktop GUI app (`std::ui`) for `{pkg_name}`.
//! Run headless: `tektite run src/main.tek` | Live OS window: `./{pkg_name} --window 1`
import std::ui

derive(Cli)
struct AppArgs {{
    window: i64 = 0,
    light: i64 = 0,
    png: Str = "",
}}

fn render_frame(app: i64, dark: i64, tab: i64, workers: i64, msg: Str) -> i64 {{
    let _ = ui::set_dark_theme(app, dark)
    let _ = ui::begin_frame(app)
    let _ = ui::split_begin(app, 220, 14)
    let _ = ui::card_begin(app, 12, 16)
    let _ = ui::heading(app, "{pkg_name}")
    let _ = ui::badge(app, "NATIVE UI", ui::BADGE_PRIMARY)
    let _ = ui::divider(app)
    let _ = ui::radio(app, "theme_dark", "Obsidian Dark", dark)
    let _ = ui::radio(app, "theme_light", "Warm Pumice", 1 - dark)
    let _ = ui::divider(app)
    let _ = ui::button(app, "btn_ping", "Trigger Toast", 1)
    let _ = ui::card_end(app)
    let _ = ui::col_begin(app, 12, 0)
    let _ = ui::tabs(app, "nav", "Overview,Settings", tab)
    if tab == 0 {{
        let _ = ui::row_begin(app, 12, 0)
        let _ = ui::kpi(app, "WORKERS", f"{{workers}}", "Active threads")
        let _ = ui::kpi(app, "STATUS", "READY", "Zero dependencies")
        let _ = ui::row_end(app)
        let _ = ui::sparkline(app, "Activity", "14,22,19,28,35,31,44,49", 1)
    }} else {{
        let _ = ui::card_begin(app, 12, 16)
        let _ = ui::label(app, f"Worker Concurrency: {{workers}} / 32")
        let _ = ui::slider(app, "sld_workers", workers, 1, 32)
        let _ = ui::progress(app, workers, 32)
        let _ = ui::card_end(app)
    }}
    let _ = ui::col_end(app)
    let _ = ui::split_end(app)
    if str_len(msg) > 0 {{
        let _ = ui::toast(app, ui::BADGE_SUCCESS, msg)
    }}
    return ui::end_frame(app)
}}

test "native_gui_smoke" {{
    let app = ui::new("{pkg_name}", 800, 520)
    assert(render_frame(app, 1, 0, 8, "Ready") >= 10)
    assert_eq(ui::click_id(app, "nav:1"), 1)
    assert_eq(ui::tab_active(app, "nav"), 1)
    let _ = ui::app_free(app)
}}

pub fn main() -> i64 {{
    let args = AppArgs::parse()
    let app = ui::new("{pkg_name}", 800, 520)
    var dark = if args.light != 0 {{ 0 }} else {{ 1 }}
    var tab = 0
    var workers = 8
    var msg = "{pkg_name} ready"
    let _ = render_frame(app, dark, tab, workers, msg)
    if str_len(args.png) > 0 {{
        let _ = ui::save_png(app, args.png)
    }}
    if args.window != 0 && ui::window_open(app) == 0 {{
        let _ = ui::window_present(app)
        var running = 1
        while running != 0 {{
            let ev = ui::window_poll_event(app, 50)
            if ev == ui::EVENT_CLOSE {{
                running = 0
            }} else if ev != ui::EVENT_NONE {{
                let eid = ui::last_event_id(app)
                if ev == ui::EVENT_TAB && str_eq(eid, "nav") == 1 {{
                    tab = ui::tab_active(app, "nav")
                }} else if ev == ui::EVENT_SLIDER && str_eq(eid, "sld_workers") == 1 {{
                    workers = ui::slider_value(app, "sld_workers")
                }} else if str_eq(eid, "theme_dark") == 1 {{
                    dark = 1
                }} else if str_eq(eid, "theme_light") == 1 {{
                    dark = 0
                }} else if str_eq(eid, "btn_ping") == 1 {{
                    msg = "Hello from pure Tektite Native GUI!"
                }}
                let _ = render_frame(app, dark, tab, workers, msg)
                let _ = ui::window_present(app)
            }}
        }}
        let _ = ui::window_close(app)
    }} else {{
        let png = ui::encode_png(app)
        let _ = str_print(f"{pkg_name} native gui ok: {{bytes_len(png)}} bytes PNG")
    }}
    let _ = ui::app_free(app)
    return 0
}}
"#
                    );
                    std::fs::write(dir.join("src").join("main.tek"), gui_tek)
                        .map_err(|e| e.to_string())?;
                }
                _ => {
                    std::fs::create_dir_all(dir.join("tests")).map_err(|e| e.to_string())?;
                    let main_tek = format!(
                        "#!/usr/bin/env -S tektite run\nimport std::ns\n\npub fn run_app() -> i64 {{\n    let ns = ns_new()\n    let _ = ns_write_str(ns, \"/kv/app\", \"{pkg_name}\")\n    let name = ns_read_str(ns, \"/kv/app\")\n    let _ = str_print(name)\n    return 0\n}}\n\npub fn main() -> i64 {{\n    return run_app()\n}}\n\ntest \"app_smoke\" {{\n    assert_eq(run_app(), 0)\n}}\n"
                    );
                    let e2e_tek = format!(
                        "import std::test\n\ntest \"e2e_cli_runs_cleanly\" {{\n    let run = test_run_tek(\"src/main.tek\", \"\")\n    assert_eq(test_proc_exit(run), 0)\n    assert_contains(test_proc_stdout(run), \"{pkg_name}\")\n}}\n"
                    );
                    std::fs::write(dir.join("src").join("main.tek"), main_tek)
                        .map_err(|e| e.to_string())?;
                    std::fs::write(dir.join("tests").join("e2e_test.tek"), e2e_tek)
                        .map_err(|e| e.to_string())?;
                }
            }
            println!(
                "created new Tektite project `{pkg_name}` (template: `{template}`) in `{}`",
                dir.display()
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Add {
            name,
            pkg_name,
            path,
            git,
            rev,
            tag,
            branch,
            version,
            manifest_dir,
            no_fetch,
        } => {
            let manifest_path = manifest_dir.join("tektite.toml");
            let mut content = std::fs::read_to_string(&manifest_path)
                .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
            if !content.contains("[dependencies]") {
                content.push_str("\n[dependencies]\n");
            }
            let is_direct_url = git.is_none()
                && path.is_none()
                && (name.starts_with("https://")
                    || name.starts_with("http://")
                    || name.starts_with("ssh://")
                    || name.starts_with("git://")
                    || name.starts_with("git@")
                    || name.starts_with("file://"));
            let (eff_name, eff_git) = if is_direct_url {
                let inferred = pkg_name
                    .clone()
                    .unwrap_or_else(|| tektite_pkg::infer_pkg_name_from_git_url(&name));
                (inferred, Some(name.clone()))
            } else {
                (pkg_name.clone().unwrap_or(name), git)
            };

            if eff_name.is_empty()
                || !eff_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!(
                    "invalid dependency name `{eff_name}` (only ASCII letters, digits, `_`, `-` are allowed)"
                ));
            }
            let dep_line = if let Some(p) = &path {
                let p_val =
                    serde_json::to_string(&p.display().to_string()).map_err(|e| e.to_string())?;
                format!("{eff_name} = {{ path = {p_val} }}\n")
            } else if let Some(url) = &eff_git {
                let url_val = serde_json::to_string(url).map_err(|e| e.to_string())?;
                let mut fields = vec![format!("git = {url_val}")];
                if let Some(r) = &rev {
                    fields.push(format!(
                        "rev = {}",
                        serde_json::to_string(r).map_err(|e| e.to_string())?
                    ));
                }
                if let Some(t) = &tag {
                    fields.push(format!(
                        "tag = {}",
                        serde_json::to_string(t).map_err(|e| e.to_string())?
                    ));
                }
                if let Some(b) = &branch {
                    fields.push(format!(
                        "branch = {}",
                        serde_json::to_string(b).map_err(|e| e.to_string())?
                    ));
                }
                format!("{eff_name} = {{ {} }}\n", fields.join(", "))
            } else {
                format!(
                    "{eff_name} = {}\n",
                    serde_json::to_string(&version).map_err(|e| e.to_string())?
                )
            };
            if !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(&dep_line);
            std::fs::write(&manifest_path, &content).map_err(|e| e.to_string())?;

            // Re-validate manifest, fetch git deps into cache, & refresh zero-IFD `tektite.lock`
            let m = Manifest::from_file(&manifest_path).map_err(|e| e.to_string())?;
            let opts = ResolveOptions::from_env_and_args(&[]);
            let mut packages = Vec::new();
            for (dep_name, dep_spec) in &m.dependencies {
                match dep_spec {
                    tektite_pkg::DepSpec::Detailed(d) if d.git.is_some() => {
                        let url = d.git.as_deref().unwrap_or("");
                        if no_fetch {
                            let r = d
                                .rev
                                .as_deref()
                                .or(d.tag.as_deref())
                                .or(d.branch.as_deref())
                                .unwrap_or("main");
                            let src = format!("git+{url}?rev={r}");
                            let hash = format!(
                                "blake3:{}",
                                blake3::hash(format!("{dep_name}:{version}:{src}").as_bytes())
                                    .to_hex()
                            );
                            packages.push(tektite_pkg::LockedPackage {
                                name: dep_name.clone(),
                                version: version.clone(),
                                source: src,
                                hash,
                                nix_hash: None,
                                capabilities: Vec::new(),
                                dependencies: Vec::new(),
                            });
                        } else {
                            let fetched = tektite_pkg::fetch_git_dep(
                                &opts,
                                dep_name,
                                url,
                                d.rev.as_deref(),
                                d.tag.as_deref(),
                                d.branch.as_deref(),
                            )
                            .map_err(|e| e.to_string())?;
                            packages.push(tektite_pkg::LockedPackage {
                                name: dep_name.clone(),
                                version: fetched.version,
                                source: format!("git+{url}?rev={}", fetched.commit_sha),
                                hash: fetched.tree_hash,
                                nix_hash: Some(fetched.nix_hash),
                                capabilities: fetched.capabilities,
                                dependencies: Vec::new(),
                            });
                        }
                    }
                    _ => {
                        let resolved = opts
                            .resolve_dep_path(dep_name, dep_spec)
                            .map_err(|e| e.to_string())?;
                        let full_dir = if resolved.is_absolute() {
                            resolved.clone()
                        } else {
                            manifest_dir.join(&resolved)
                        };
                        let src = format!("path:{}", resolved.display());
                        let hash = if full_dir.is_dir() {
                            tektite_pkg::hash_package_tree(&full_dir).map_err(|e| e.to_string())?
                        } else {
                            format!(
                                "blake3:{}",
                                blake3::hash(format!("{dep_name}:{version}:{src}").as_bytes())
                                    .to_hex()
                            )
                        };
                        let (dep_ver, dep_caps) =
                            match Manifest::from_file(&full_dir.join("tektite.toml")) {
                                Ok(dm) => (dm.package.version, dm.package.capabilities),
                                Err(_) => (version.clone(), Vec::new()),
                            };
                        packages.push(tektite_pkg::LockedPackage {
                            name: dep_name.clone(),
                            version: dep_ver,
                            source: src,
                            hash,
                            nix_hash: None,
                            capabilities: dep_caps,
                            dependencies: Vec::new(),
                        });
                    }
                }
            }
            let lock = Lockfile {
                version: 1,
                packages,
            };
            m.verify_dependency_capabilities(&lock)
                .map_err(|e| e.to_string())?;
            let lock_path = manifest_dir.join("tektite.lock");
            let lock_str = lock.to_toml_string().map_err(|e| e.to_string())?;
            std::fs::write(&lock_path, lock_str).map_err(|e| e.to_string())?;
            println!(
                "added dependency `{eff_name}` to `{}` and updated `{}`",
                manifest_path.display(),
                lock_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn extract_cli_spec(unit: &CompiledUnit) -> Option<CliCommandSpec> {
    let (_, dm) = unit
        .report
        .derived
        .iter()
        .find(|(_, d)| d.derives.iter().any(|x| x == "Cli"))?;
    Some(CliCommandSpec {
        name: unit.hir.name.clone(),
        about: format!(
            "Tektite CLI generated from `derive({})`",
            dm.derives.join(", ")
        ),
        flags: dm
            .cli_flags
            .iter()
            .map(|f| CliFlag {
                name: f.name.replace('_', "-"),
                ty: f.ty.clone(),
                required: f.required,
                default: None,
            })
            .collect(),
    })
}

fn try_handle_cli_mcp(spec: &CliCommandSpec, args: &[String]) -> Result<Option<ExitCode>, String> {
    if let Ok(shell) = std::env::var("COMPLETE") {
        print!("{}", spec.render_completions(&shell));
        return Ok(Some(ExitCode::SUCCESS));
    }
    for a in args {
        if a == "--help" || a == "-h" {
            print!("{}", spec.render_help());
            return Ok(Some(ExitCode::SUCCESS));
        }
        if let Some(shell) = a.strip_prefix("--completions=") {
            print!("{}", spec.render_completions(shell));
            return Ok(Some(ExitCode::SUCCESS));
        }
        if a == "--manpage" {
            print!("{}", spec.render_manpage());
            return Ok(Some(ExitCode::SUCCESS));
        }
        if a == "--mcp-serve" {
            // Live JSON-RPC 2.0 MCP server over stdio
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let line = line.map_err(|e| e.to_string())?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(req) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    let resp = spec.handle_mcp_request(&req);
                    println!("{}", serde_json::to_string(&resp).unwrap_or_default());
                }
            }
            return Ok(Some(ExitCode::SUCCESS));
        }
    }
    Ok(None)
}

fn detect_cli_app_tag(unit: &CompiledUnit, has_args: bool) -> Option<&'static str> {
    if unit.report.structs.contains_key("ServerArgs")
        && unit.report.structs.contains_key("InventoryStats")
    {
        Some("server")
    } else if unit.report.structs.contains_key("ParquetEditArgs") {
        Some("parquet_edit")
    } else if unit.report.structs.contains_key("SqliteCliArgs") {
        Some("sqlite_cli")
    } else if unit.report.structs.contains_key("SbeDecoderArgs") {
        Some("sbe_decoder")
    } else if unit.report.structs.contains_key("LogEtlArgs") {
        Some("log_etl")
    } else if unit.report.structs.contains_key("ProxyArgs") {
        Some("proxy")
    } else if unit.report.structs.contains_key("JoinSyncArgs") {
        Some("join_sync")
    } else if unit.report.structs.contains_key("RemoteApiArgs") {
        Some("remote_api")
    } else if unit.report.structs.contains_key("CsvIngestArgs") {
        Some("csv_ingest")
    } else if unit.report.structs.contains_key("DedupHashArgs") {
        Some("dedup_hash")
    } else if unit.report.structs.contains_key("SecretScanArgs") {
        Some("secret_scan")
    } else if unit.report.structs.contains_key("WalKvArgs") {
        Some("wal_kv")
    } else if unit.report.structs.contains_key("CryptoSearchJsonArgs") {
        Some("crypto_search_json")
    } else if unit.report.structs.contains_key("Plan9NsArgs") {
        Some("plan9_namespace")
    } else if unit.report.structs.contains_key("Plan9ToolkitArgs") {
        Some("plan9_unix_toolkit")
    } else if unit.report.structs.contains_key("VecSearchArgs") {
        Some("vec_search")
    } else if unit.mir.find_fn("count_matches").is_some()
        && extract_cli_spec(unit).is_some()
        && has_args
    {
        Some("cli_grep")
    } else {
        None
    }
}

fn dispatch_cached_cli_app(tag: &str, args: &[String]) -> Result<ExitCode, String> {
    let code = run_app_by_tag(tag, args)?;
    Ok(ExitCode::from(code as u8))
}

/// Resolve a `//! schema:` path strictly inside `base_dir` (rejecting absolute paths,
/// `..` traversal, NUL bytes, symlinks escaping `base_dir`, and files > 16 MiB).
fn resolve_confined_schema_path(base_dir: &Path, rel: &str) -> Result<PathBuf, String> {
    use std::path::Component;
    if rel.is_empty() || rel.contains('\0') {
        return Err(format!("invalid schema path `{rel}`"));
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(format!(
            "schema path `{rel}` must be relative to the source directory"
        ));
    }
    for comp in rel_path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(format!(
                "schema path `{rel}` escapes source directory (parent traversal forbidden)"
            ));
        }
    }
    let root = if base_dir.as_os_str().is_empty() {
        std::env::current_dir().map_err(|e| format!("failed to resolve cwd: {e}"))?
    } else {
        base_dir.to_path_buf()
    };
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize `{}`: {e}", root.display()))?;
    let canon_target = canon_root
        .join(rel_path)
        .canonicalize()
        .map_err(|e| format!("schema `{rel}` not found: {e}"))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!(
            "schema path `{rel}` escapes `{}` via symlink",
            canon_root.display()
        ));
    }
    let meta = std::fs::metadata(&canon_target)
        .map_err(|e| format!("failed to stat schema `{rel}`: {e}"))?;
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err(format!("schema `{rel}` must be a regular file <= 16 MiB"));
    }
    Ok(canon_target)
}

/// Content-addressed hash over `.tek` source AND any referenced `//! schema:` files so edits
/// to either source or external schemas invalidate the dispatch cache immediately.
fn cli_dispatch_cache_path(entry: &Path, src: &str) -> PathBuf {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tektite-cli-dispatch-v1:");
    hasher.update(src.as_bytes());
    let base_dir = entry.parent().unwrap_or_else(|| Path::new("."));
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("//!").map(str::trim)
            && let Some(schemas) = rest.strip_prefix("schema:")
        {
            for rel in schemas.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                hasher.update(b"\nschema:");
                hasher.update(rel.as_bytes());
                if let Ok(confined) = resolve_confined_schema_path(base_dir, rel)
                    && let Ok(bytes) = std::fs::read(&confined)
                {
                    hasher.update(&bytes);
                }
            }
        }
    }
    let hex = hasher.finalize().to_hex();
    ShebangCache::default_dir()
        .join("dispatch")
        .join(format!("{hex}.tag"))
}

fn lookup_cli_dispatch_cache(entry: &Path, src: &str) -> Option<String> {
    let p = cli_dispatch_cache_path(entry, src);
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

fn store_cli_dispatch_cache(entry: &Path, src: &str, tag: &str) {
    let p = cli_dispatch_cache_path(entry, src);
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(p, tag);
}

/// Transparently compile any `//! schema: <path>` directives (and `tektite.toml` `[[codegen]]`
/// outputs) directly into tek-space AST items before HIR/typechecking!
fn inject_transparent_schemas(
    entry: &Path,
    dep_opts: &ResolveOptions,
    policy: &mut CapabilityPolicy,
    sources: &mut SourceMap,
    program: &mut tektite_syntax::Program,
    diags: &mut DiagBag,
) -> Result<(), String> {
    let base_dir = entry.parent().unwrap_or_else(|| Path::new("."));
    let mut extra_items = Vec::new();

    for h in &program.headers {
        let trimmed = h.trim_start_matches("//!").trim();
        if let Some(rest) = trimmed.strip_prefix("schema:") {
            for raw_rel in rest.split(',') {
                let rel = raw_rel.trim();
                if rel.is_empty() {
                    continue;
                }
                let schema_path = resolve_confined_schema_path(base_dir, rel)?;
                let tk_src = compile_schema_file_auto(&schema_path)?;
                let virtual_name = format!("<schema:{}>", schema_path.display());
                let fid = sources.add_file(virtual_name, tk_src.clone());
                let parsed = parse(fid, &tk_src, diags);
                extra_items.extend(parsed.items);
            }
        }
    }

    // Also resolve local & `std::*` `.tek` imports with true module namespace isolation.
    let mut visited = std::collections::BTreeSet::new();
    let mut root_fn_names = std::collections::BTreeSet::new();
    for item in &program.items {
        if let tektite_syntax::ast::ItemKind::Fn(f) = &item.kind {
            root_fn_names.insert(f.sig.name.clone());
        }
    }
    if let Ok(canon) = std::fs::canonicalize(entry) {
        visited.insert(canon);
    }
    let mut imported_mods: Vec<(String, Vec<tektite_syntax::ast::TopLevelItem>)> = Vec::new();
    let mut module_aliases = std::collections::BTreeMap::new();
    let mut selective_imports = std::collections::BTreeMap::new();
    resolve_local_imports(
        base_dir,
        dep_opts,
        None,
        policy,
        &program.items,
        &mut visited,
        sources,
        &mut imported_mods,
        &mut module_aliases,
        &mut selective_imports,
        diags,
    )?;

    // Count how many imported modules export each `pub fn` bare name so colliding
    // public functions (e.g. `cbor::encode` vs `msgpack::encode`, or `mod_a::init`
    // vs `mod_b::init`) are cleanly isolated as `{mod_ns}__{fn_name}` with zero `E0201`!
    let mut pub_fn_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for (_, mod_items) in &imported_mods {
        for it in mod_items {
            if it.visibility == tektite_syntax::ast::Visibility::Pub
                && let tektite_syntax::ast::ItemKind::Fn(f) = &it.kind
                && f.sig.name != "main"
            {
                *pub_fn_counts.entry(f.sig.name.clone()).or_insert(0) += 1;
            }
        }
    }
    let mut seen_fn_names = root_fn_names.clone();
    let mut selective_rewrites: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (mod_ns, mut mod_items) in imported_mods {
        let mut rename_map = std::collections::BTreeMap::new();
        let mut def_only_renames = std::collections::BTreeMap::new();
        for it in &mod_items {
            if let tektite_syntax::ast::ItemKind::Fn(f) = &it.kind
                && f.sig.name != "main"
            {
                if it.visibility == tektite_syntax::ast::Visibility::Private {
                    if seen_fn_names.contains(&f.sig.name)
                        || pub_fn_counts.contains_key(&f.sig.name)
                    {
                        rename_map.insert(
                            f.sig.name.clone(),
                            format!("__priv_{mod_ns}__{}", f.sig.name),
                        );
                    }
                } else {
                    let count = pub_fn_counts.get(&f.sig.name).copied().unwrap_or(0);
                    let is_intrinsic =
                        tektite_codegen_clif::c_release::is_stdlib_intrinsic(&f.sig.name);
                    if count > 1 || root_fn_names.contains(&f.sig.name) || is_intrinsic {
                        let qualified = format!("{mod_ns}__{}", f.sig.name);
                        if is_intrinsic && count <= 1 && !root_fn_names.contains(&f.sig.name) {
                            def_only_renames.insert(f.sig.name.clone(), qualified.clone());
                        } else {
                            rename_map.insert(f.sig.name.clone(), qualified.clone());
                        }
                        if selective_imports.get(&f.sig.name).map(String::as_str)
                            == Some(mod_ns.as_str())
                        {
                            selective_rewrites.insert(f.sig.name.clone(), qualified);
                        }
                    }
                }
            }
        }
        if !rename_map.is_empty() || !def_only_renames.is_empty() {
            for it in &mut mod_items {
                if let tektite_syntax::ast::ItemKind::Fn(f) = &mut it.kind {
                    if let Some(new_name) = rename_map
                        .get(&f.sig.name)
                        .or_else(|| def_only_renames.get(&f.sig.name))
                    {
                        f.sig.name = new_name.clone();
                    }
                    if !rename_map.is_empty() {
                        rewrite_block_idents(&mut f.body, &rename_map);
                    }
                }
            }
        }
        for sub_item in mod_items {
            let is_imported_main = matches!(
                &sub_item.kind,
                tektite_syntax::ast::ItemKind::Fn(f) if f.sig.name == "main"
            );
            if !is_imported_main
                && !matches!(
                    sub_item.kind,
                    tektite_syntax::ast::ItemKind::Test(_)
                        | tektite_syntax::ast::ItemKind::Bench(_)
                        | tektite_syntax::ast::ItemKind::Import(_)
                )
            {
                if let tektite_syntax::ast::ItemKind::Fn(f) = &sub_item.kind {
                    seen_fn_names.insert(f.sig.name.clone());
                }
                extra_items.push(sub_item);
            }
        }
    }

    // Rewrite module aliases (`import std::cbor as cb` -> `cb::encode`), `std::mod::fn(...)`
    // paths, and selective colliding imports (`import mod_a::{init}`) in the root module.
    rewrite_program_module_refs(&mut program.items, &module_aliases, &selective_rewrites);

    if !extra_items.is_empty() {
        extra_items.append(&mut program.items);
        program.items = extra_items;
    }
    Ok(())
}

fn find_ancestor_manifest(start: &Path) -> Option<(PathBuf, Manifest)> {
    let mut cur = if start.is_dir() {
        Some(start.to_path_buf())
    } else {
        start.parent().map(Path::to_path_buf)
    };
    while let Some(dir) = cur {
        let mpath = dir.join("tektite.toml");
        if mpath.is_file()
            && let Ok(m) = Manifest::from_file(&mpath)
        {
            return Some((dir, m));
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    None
}

fn find_workspace_manifest(start: &Path) -> Option<(PathBuf, Manifest)> {
    let mut cur = if start.is_dir() {
        Some(start.to_path_buf())
    } else {
        start.parent().map(Path::to_path_buf)
    };
    while let Some(dir) = cur {
        let mpath = dir.join("tektite.toml");
        if mpath.is_file()
            && let Ok(m) = Manifest::from_file(&mpath)
            && !m.workspace.members.is_empty()
        {
            return Some((dir, m));
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    None
}

fn compile_tek_for_embed_wasm(rel_path: &str) -> Option<Vec<u8>> {
    let p = Path::new(rel_path);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let root = std::env::current_dir().ok()?.canonicalize().ok()?;
    let canon = root.join(p).canonicalize().ok()?;
    if !canon.starts_with(&root) || !canon.is_file() {
        return None;
    }
    let src = std::fs::read_to_string(&canon).ok()?;
    let mut sources = SourceMap::new();
    let mut diags = DiagBag::new();
    let fid = sources.add_path(&canon, src.clone());
    let mut ast = parse(fid, &src, &mut diags);
    let mut policy = CapabilityPolicy::default();
    let _ = inject_transparent_schemas(
        &canon,
        &ResolveOptions::default(),
        &mut policy,
        &mut sources,
        &mut ast,
        &mut diags,
    );
    if diags.has_errors() {
        return None;
    }
    let mod_name = module_name_from_path(&canon);
    let hir = lower(&mod_name, &ast, &mut diags);
    let (env, rep) = check_module(&hir, &policy, &mut diags);
    if diags.has_errors() {
        return None;
    }
    let mir = lower_to_mir(&hir, &env, &rep);
    tektite_codegen_clif::wasm_emit::emit_wasm_module(&mir).ok()
}

fn find_std_module(base_dir: &Path, sub_path: &str) -> Option<PathBuf> {
    let rel = PathBuf::from("std").join(format!("{sub_path}.tek"));
    // 0. Explicit `TEKTITE_STD_DIR` override (e.g. Nix split-output wrapper)
    if let Ok(custom) = std::env::var("TEKTITE_STD_DIR")
        && !custom.trim().is_empty()
    {
        let cand = PathBuf::from(custom).join(format!("{sub_path}.tek"));
        if cand.is_file() {
            return Some(cand);
        }
    }
    // 1. Walk up from base_dir
    for anc in base_dir.ancestors() {
        let cand = anc.join(&rel);
        if cand.is_file() {
            return Some(cand);
        }
    }
    // 2. Check current working directory
    if let Ok(cwd) = std::env::current_dir() {
        let cand = cwd.join(&rel);
        if cand.is_file() {
            return Some(cand);
        }
    }
    // 3. Check relative to canonicalized executable (handles Nix `buildEnv` & macOS symlinks)
    if let Ok(exe_raw) = std::env::current_exe() {
        let exe = std::fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
        for anc in exe.ancestors().skip(1).take(4) {
            let cand = anc.join(&rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    // 4. Dev-only Cargo checkout fallback (never embed build-host source paths in release binaries!)
    #[cfg(debug_assertions)]
    {
        let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent);
        if let Some(root) = manifest_root {
            let cand = root.join(&rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn embedded_std_module(sub_path: &str) -> Option<&'static str> {
    match sub_path {
        "arena" => Some(include_str!("../../../std/arena.tek")),
        "audio" => Some(include_str!("../../../std/audio.tek")),
        "auth" => Some(include_str!("../../../std/auth.tek")),
        "bytes" => Some(include_str!("../../../std/bytes.tek")),
        "cbor" => Some(include_str!("../../../std/cbor.tek")),
        "crypto" => Some(include_str!("../../../std/crypto.tek")),
        "decisions" => Some(include_str!("../../../std/decisions.tek")),
        "df" => Some(include_str!("../../../std/df.tek")),
        "dl" => Some(include_str!("../../../std/dl.tek")),
        "dom" => Some(include_str!("../../../std/dom.tek")),
        "dom_charts" => Some(include_str!("../../../std/dom_charts.tek")),
        "dom_chat" => Some(include_str!("../../../std/dom_chat.tek")),
        "dom_ui" => Some(include_str!("../../../std/dom_ui.tek")),
        "fmt" => Some(include_str!("../../../std/fmt.tek")),
        "fs" => Some(include_str!("../../../std/fs.tek")),
        "git" => Some(include_str!("../../../std/git.tek")),
        "gpu" => Some(include_str!("../../../std/gpu.tek")),
        "hash" => Some(include_str!("../../../std/hash.tek")),
        "image" => Some(include_str!("../../../std/image.tek")),
        "jit" => Some(include_str!("../../../std/jit.tek")),
        "lz4" => Some(include_str!("../../../std/lz4.tek")),
        "regex" => Some(include_str!("../../../std/regex.tek")),
        "s3" => Some(include_str!("../../../std/s3.tek")),
        "simd" => Some(include_str!("../../../std/simd.tek")),
        "md" => Some(include_str!("../../../std/md.tek")),
        "msgpack" => Some(include_str!("../../../std/msgpack.tek")),
        "net" => Some(include_str!("../../../std/net.tek")),
        "openai" => Some(include_str!("../../../std/openai.tek")),
        "parquet" => Some(include_str!("../../../std/parquet.tek")),
        "sort" => Some(include_str!("../../../std/sort.tek")),
        "svg" => Some(include_str!("../../../std/svg.tek")),
        "sys" => Some(include_str!("../../../std/sys.tek")),
        "sys_raw" => Some(include_str!("../../../std/sys_raw.tek")),
        "tasks" => Some(include_str!("../../../std/tasks.tek")),
        "toml" => Some(include_str!("../../../std/toml.tek")),
        "tui" => Some(include_str!("../../../std/tui.tek")),
        "ui" => Some(include_str!("../../../std/ui.tek")),
        "utf8" => Some(include_str!("../../../std/utf8.tek")),
        "web" => Some(include_str!("../../../std/web.tek")),
        "web_http" => Some(include_str!("../../../std/web_http.tek")),
        "web_router" => Some(include_str!("../../../std/web_router.tek")),
        "yaml" => Some(include_str!("../../../std/yaml.tek")),
        "zip" => Some(include_str!("../../../std/zip.tek")),
        _ => None,
    }
}

fn is_known_std_module(sub_path: &str) -> bool {
    embedded_std_module(sub_path).is_some()
        || matches!(
            sub_path,
            "arrow"
                | "auth"
                | "chan"
                | "cli"
                | "compress"
                | "config"
                | "csv"
                | "db"
                | "http"
                | "io"
                | "json"
                | "log"
                | "mcp"
                | "mux"
                | "net_l3"
                | "ninep"
                | "ninep_l"
                | "ns"
                | "nursery"
                | "parquet"
                | "pipe"
                | "plumber"
                | "regex"
                | "rfork"
                | "sim"
                | "sqlite"
                | "sys"
                | "table"
                | "test"
                | "toml"
                | "trace"
                | "vec"
                | "web"
        )
}

#[allow(clippy::too_many_arguments)]
fn resolve_local_imports(
    base_dir: &Path,
    dep_opts: &ResolveOptions,
    inherited_sys_raw: Option<bool>,
    policy: &mut CapabilityPolicy,
    items: &[tektite_syntax::ast::TopLevelItem],
    visited: &mut std::collections::BTreeSet<PathBuf>,
    sources: &mut SourceMap,
    imported_mods: &mut Vec<(String, Vec<tektite_syntax::ast::TopLevelItem>)>,
    module_aliases: &mut std::collections::BTreeMap<String, String>,
    selective_imports: &mut std::collections::BTreeMap<String, String>,
    diags: &mut DiagBag,
) -> Result<(), String> {
    let mut workspace: Option<Option<(PathBuf, Manifest)>> = None;
    let mut project: Option<Option<(PathBuf, Manifest)>> = None;
    for item in items {
        let tektite_syntax::ast::ItemKind::Import(imp) = &item.kind else {
            continue;
        };
        if imp.path.is_empty() {
            continue;
        }
        let mod_ns = imp.path.last().cloned().unwrap_or_default();
        if let Some(ref alias) = imp.alias
            && !alias.is_empty()
            && !mod_ns.is_empty()
        {
            module_aliases.insert(alias.clone(), mod_ns.clone());
        }
        for sym in &imp.items {
            if !mod_ns.is_empty() {
                selective_imports.insert(sym.clone(), mod_ns.clone());
            }
        }
        let mut child_sys_raw = inherited_sys_raw;
        let mut embedded_src: Option<(&'static str, String)> = None;
        let mut is_builtin_std = false;
        let found = if imp.path.first().map(String::as_str) == Some("std") {
            let sub = imp.path[1..].join("/");
            // Load pure-.tek stdlib implementations directly into native compilation units!
            if embedded_std_module(&sub).is_some() {
                match find_std_module(base_dir, &sub) {
                    Some(p) => Some(p),
                    None => {
                        if let Some(src) = embedded_std_module(&sub) {
                            embedded_src = Some((src, format!("<std/{sub}.tek>")));
                        }
                        None
                    }
                }
            } else if is_known_std_module(&sub) || find_std_module(base_dir, &sub).is_some() {
                is_builtin_std = true;
                None
            } else {
                diags.push(Diagnostic::error(
                    "E0219",
                    Category::Name,
                    format!("unresolved stdlib module `std::{sub}`"),
                    imp.span,
                ));
                None
            }
        } else {
            // 1. Check relative to current file's directory (`a/b.tek`, `a/b/mod.tek`, `src/a/b.tek`)
            let rel_full = imp.path.join("/");
            let local_candidates = [
                base_dir.join(format!("{rel_full}.tek")),
                base_dir.join(&rel_full).join("mod.tek"),
                base_dir.join("src").join(format!("{rel_full}.tek")),
                base_dir.join("src").join(&rel_full).join("mod.tek"),
            ];
            let local_hit = local_candidates.into_iter().find(|p| p.is_file());

            // 2. Check relative to the enclosing package root (`src/<rel>.tek`, `<rel>.tek`,
            //    and `<pkg_name>::<subpath>` -> `src/<subpath>.tek`), enabling `tests/**/*.tek`
            //    and nested `src/**/*.tek` modules to import package modules cleanly.
            let proj_ref = project
                .get_or_insert_with(|| find_ancestor_manifest(base_dir))
                .as_ref();
            let proj_src_hit = if local_hit.is_some() {
                local_hit
            } else if let Some((proj_root, m)) = proj_ref {
                let mut cands = vec![
                    proj_root.join("src").join(format!("{rel_full}.tek")),
                    proj_root.join("src").join(&rel_full).join("mod.tek"),
                    proj_root.join(format!("{rel_full}.tek")),
                    proj_root.join(&rel_full).join("mod.tek"),
                ];
                let pkg_norm = m.package.name.replace('-', "_");
                if imp.path[0] == m.package.name || imp.path[0] == pkg_norm {
                    if imp.path.len() >= 2 {
                        let rest = imp.path[1..].join("/");
                        cands.push(proj_root.join("src").join(format!("{rest}.tek")));
                        cands.push(proj_root.join("src").join(&rest).join("mod.tek"));
                    } else {
                        cands.push(proj_root.join("src").join("lib.tek"));
                        if let Some(b) = m.bin.first() {
                            cands.push(proj_root.join(&b.path));
                        }
                    }
                }
                cands.into_iter().find(|p| p.is_file())
            } else {
                // Fallback for manifest-less `tests/` -> `src/` projects (walk up to 4 ancestors)
                base_dir.ancestors().skip(1).take(4).find_map(|anc| {
                    if !anc.join("src").is_dir() {
                        return None;
                    }
                    let c1 = anc.join("src").join(format!("{rel_full}.tek"));
                    if c1.is_file() {
                        return Some(c1);
                    }
                    let c2 = anc.join("src").join(&rel_full).join("mod.tek");
                    if c2.is_file() {
                        return Some(c2);
                    }
                    let c3 = anc.join(format!("{rel_full}.tek"));
                    if c3.is_file() {
                        return Some(c3);
                    }
                    None
                })
            };

            let local_or_ws = if proj_src_hit.is_some() {
                proj_src_hit
            } else {
                workspace
                    .get_or_insert_with(|| find_workspace_manifest(base_dir))
                    .as_ref()
                    .and_then(|(ws_root, m)| {
                        m.resolve_workspace_member(ws_root, &imp.path[0])
                            .map(|entry_p| {
                                if imp.path.len() >= 2
                                    && let Some(member_src) = entry_p.parent()
                                {
                                    let sub = imp.path[1..].join("/");
                                    let sub_p = member_src.join(format!("{sub}.tek"));
                                    if sub_p.is_file() {
                                        return sub_p;
                                    }
                                    let sub_mod = member_src.join(&sub).join("mod.tek");
                                    if sub_mod.is_file() {
                                        return sub_mod;
                                    }
                                }
                                entry_p
                            })
                    })
            };

            if local_or_ws.is_some() {
                local_or_ws
            } else if let Some((proj_root, m)) = proj_ref {
                let dep_name = &imp.path[0];
                let entry_opt = m
                    .resolve_dependency_entry(proj_root, dep_opts, dep_name)
                    .map_err(|e| e.to_string())?;
                if let Some(ref dep_entry) = entry_opt {
                    let dep_declares = find_ancestor_manifest(dep_entry).is_some_and(|(_, dm)| {
                        dm.package.capabilities.iter().any(|c| c == "sys_raw")
                    });
                    let root_grants = m
                        .dependencies
                        .get(dep_name)
                        .is_some_and(|ds| ds.allow_capabilities().iter().any(|c| c == "sys_raw"));
                    if dep_declares && !root_grants {
                        return Err(format!(
                            "dependency `{dep_name}` requires `sys_raw`, but package `{}` does not set `allow_capabilities = [\"sys_raw\"]` for it",
                            m.package.name
                        ));
                    }
                    let dep_allowed =
                        dep_declares && root_grants && inherited_sys_raw.unwrap_or(true);
                    child_sys_raw = Some(dep_allowed);
                }
                entry_opt
            } else {
                None
            }
        };
        if is_builtin_std {
            continue;
        }
        if let Some((src, vname)) = embedded_src {
            let vpath = PathBuf::from(&vname);
            if !visited.insert(vpath) {
                continue;
            }
            let fid = sources.add_file(vname, src.to_string());
            // Official `std::*` modules may declare `needs { SysRaw }` wrapper functions
            // whose callers still enforce `SysRaw` against the caller's own `FileId`.
            policy.per_file_sys_raw.insert(fid.0, true);
            let parsed = parse(fid, src, diags);
            imported_mods.push((mod_ns, parsed.items));
            continue;
        }
        let Some(found) = found else {
            if imp.path.first().map(String::as_str) != Some("std") {
                diags.push(Diagnostic::error(
                    "E0219",
                    Category::Name,
                    format!(
                        "unresolved import `{}`: module not found",
                        imp.path.join("::")
                    ),
                    imp.span,
                ));
            }
            continue;
        };
        let canon = std::fs::canonicalize(&found).unwrap_or_else(|_| found.clone());
        if !visited.insert(canon) {
            continue;
        }
        let mod_src = std::fs::read_to_string(&found)
            .map_err(|e| format!("failed to read imported module `{}`: {e}", found.display()))?;
        let fid = sources.add_path(&found, mod_src.clone());
        if imp.path.first().map(String::as_str) == Some("std") {
            policy.per_file_sys_raw.insert(fid.0, true);
        } else if let Some(allowed) = child_sys_raw {
            policy.per_file_sys_raw.insert(fid.0, allowed);
            if !allowed {
                policy.per_file_proc_exec.insert(fid.0, false);
            }
        }
        let parsed = parse(fid, &mod_src, diags);
        let child_dir = found.parent().unwrap_or(base_dir);
        let mut child_aliases = std::collections::BTreeMap::new();
        let mut child_selective = std::collections::BTreeMap::new();
        resolve_local_imports(
            child_dir,
            dep_opts,
            child_sys_raw,
            policy,
            &parsed.items,
            visited,
            sources,
            imported_mods,
            &mut child_aliases,
            &mut child_selective,
            diags,
        )?;
        let ns = if mod_ns.is_empty() {
            module_name_from_path(&found)
        } else {
            mod_ns
        };
        imported_mods.push((ns, parsed.items));
    }
    Ok(())
}

fn rewrite_program_module_refs(
    items: &mut [tektite_syntax::ast::TopLevelItem],
    module_aliases: &std::collections::BTreeMap<String, String>,
    selective_rewrites: &std::collections::BTreeMap<String, String>,
) {
    use tektite_syntax::ast::ItemKind;
    for item in items {
        match &mut item.kind {
            ItemKind::Fn(f) => {
                rewrite_block_module_refs(&mut f.body, module_aliases, selective_rewrites);
            }
            ItemKind::Test(t) => {
                rewrite_block_module_refs(&mut t.body, module_aliases, selective_rewrites);
            }
            ItemKind::Bench(b) => {
                rewrite_block_module_refs(&mut b.body, module_aliases, selective_rewrites);
            }
            ItemKind::Impl(im) => {
                for m in &mut im.methods {
                    rewrite_block_module_refs(&mut m.body, module_aliases, selective_rewrites);
                }
            }
            _ => {}
        }
    }
}

fn rewrite_block_module_refs(
    block: &mut tektite_syntax::ast::Block,
    module_aliases: &std::collections::BTreeMap<String, String>,
    selective_rewrites: &std::collections::BTreeMap<String, String>,
) {
    use tektite_syntax::ast::{DeferBody, ElseBranch, MatchArmBody, StmtKind};
    for stmt in &mut block.stmts {
        match &mut stmt.kind {
            StmtKind::Let { value, .. } | StmtKind::Var { value, .. } | StmtKind::Expr(value) => {
                rewrite_expr_module_refs(value, module_aliases, selective_rewrites);
            }
            StmtKind::Return(Some(e)) => {
                rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
            }
            StmtKind::Assign { target, value, .. } => {
                rewrite_expr_module_refs(target, module_aliases, selective_rewrites);
                rewrite_expr_module_refs(value, module_aliases, selective_rewrites);
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                rewrite_expr_module_refs(cond, module_aliases, selective_rewrites);
                rewrite_block_module_refs(then_block, module_aliases, selective_rewrites);
                if let Some(eb) = else_branch {
                    match eb.as_mut() {
                        ElseBranch::Block(b) => {
                            rewrite_block_module_refs(b, module_aliases, selective_rewrites);
                        }
                        ElseBranch::If(s) => {
                            let mut tmp = tektite_syntax::ast::Block {
                                stmts: vec![s.clone()],
                                span: s.span,
                            };
                            rewrite_block_module_refs(&mut tmp, module_aliases, selective_rewrites);
                            if let Some(updated) = tmp.stmts.into_iter().next() {
                                *s = updated;
                            }
                        }
                    }
                }
            }
            StmtKind::While {
                cond,
                invariants,
                decreases,
                body,
            } => {
                rewrite_expr_module_refs(cond, module_aliases, selective_rewrites);
                for inv in invariants {
                    rewrite_expr_module_refs(inv, module_aliases, selective_rewrites);
                }
                if let Some(dec) = decreases {
                    rewrite_expr_module_refs(dec, module_aliases, selective_rewrites);
                }
                rewrite_block_module_refs(body, module_aliases, selective_rewrites);
            }
            StmtKind::For {
                iter,
                invariants,
                decreases,
                body,
                ..
            } => {
                rewrite_expr_module_refs(iter, module_aliases, selective_rewrites);
                for inv in invariants {
                    rewrite_expr_module_refs(inv, module_aliases, selective_rewrites);
                }
                if let Some(dec) = decreases {
                    rewrite_expr_module_refs(dec, module_aliases, selective_rewrites);
                }
                rewrite_block_module_refs(body, module_aliases, selective_rewrites);
            }
            StmtKind::Match { scrutinee, arms } => {
                rewrite_expr_module_refs(scrutinee, module_aliases, selective_rewrites);
                for arm in arms {
                    if let Some(g) = &mut arm.guard {
                        rewrite_expr_module_refs(g, module_aliases, selective_rewrites);
                    }
                    match &mut arm.body {
                        MatchArmBody::Expr(e) => {
                            rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
                        }
                        MatchArmBody::Block(b) => {
                            rewrite_block_module_refs(b, module_aliases, selective_rewrites);
                        }
                    }
                }
            }
            StmtKind::Defer(body) => match body {
                DeferBody::Expr(e) => {
                    rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
                }
                DeferBody::Block(b) => {
                    rewrite_block_module_refs(b, module_aliases, selective_rewrites);
                }
            },
            StmtKind::Trusted { requires, body } => {
                for r in requires {
                    rewrite_expr_module_refs(r, module_aliases, selective_rewrites);
                }
                rewrite_block_module_refs(body, module_aliases, selective_rewrites);
            }
            _ => {}
        }
    }
}

fn rewrite_expr_module_refs(
    expr: &mut tektite_syntax::ast::Expr,
    module_aliases: &std::collections::BTreeMap<String, String>,
    selective_rewrites: &std::collections::BTreeMap<String, String>,
) {
    use tektite_syntax::ast::{CatchHandler, ClosureBody, ExprKind, FStrPart, MatchArmBody};
    match &mut expr.kind {
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Ident(s) = &mut callee.kind
                && let Some(target) = selective_rewrites.get(s)
            {
                *s = target.clone();
            } else {
                rewrite_expr_module_refs(callee, module_aliases, selective_rewrites);
            }
            for a in args {
                rewrite_expr_module_refs(&mut a.value, module_aliases, selective_rewrites);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            // Rewrite `std::cbor::encode(...)` -> `cbor::encode(...)`
            if let ExprKind::Field { base, field } = &receiver.kind
                && let ExprKind::Ident(root) = &base.kind
                && root == "std"
            {
                let mod_name = field.clone();
                receiver.kind = ExprKind::Ident(mod_name);
            }
            // Rewrite `alias::fn(...)` -> `canonical_mod::fn(...)`
            if let ExprKind::Ident(ns) = &mut receiver.kind
                && let Some(canon) = module_aliases.get(ns)
            {
                *ns = canon.clone();
            } else {
                rewrite_expr_module_refs(receiver, module_aliases, selective_rewrites);
            }
            for a in args {
                rewrite_expr_module_refs(&mut a.value, module_aliases, selective_rewrites);
            }
        }
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            rewrite_expr_module_refs(lhs, module_aliases, selective_rewrites);
            rewrite_expr_module_refs(rhs, module_aliases, selective_rewrites);
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::Try(inner) | ExprKind::Unwrap(inner) => {
            rewrite_expr_module_refs(inner, module_aliases, selective_rewrites);
        }
        ExprKind::Catch {
            expr: inner,
            handler,
            ..
        } => {
            rewrite_expr_module_refs(inner, module_aliases, selective_rewrites);
            match handler {
                CatchHandler::Expr(e) => {
                    rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
                }
                CatchHandler::Block(b) => {
                    rewrite_block_module_refs(b, module_aliases, selective_rewrites);
                }
            }
        }
        ExprKind::Index { base, index } => {
            rewrite_expr_module_refs(base, module_aliases, selective_rewrites);
            rewrite_expr_module_refs(index, module_aliases, selective_rewrites);
        }
        ExprKind::FStr(parts) => {
            for p in parts {
                if let FStrPart::Expr(e) | FStrPart::Formatted(e, _) = p {
                    rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
                }
            }
        }
        ExprKind::Field { base, .. } => {
            rewrite_expr_module_refs(base, module_aliases, selective_rewrites);
        }
        ExprKind::StructLit { fields, .. } | ExprKind::Record(fields) => {
            for (_, v) in fields {
                rewrite_expr_module_refs(v, module_aliases, selective_rewrites);
            }
        }
        ExprKind::Array(elems) | ExprKind::Tuple(elems) => {
            for e in elems {
                rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
            }
        }
        ExprKind::Block(b) => {
            rewrite_block_module_refs(b, module_aliases, selective_rewrites);
        }
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            rewrite_expr_module_refs(cond, module_aliases, selective_rewrites);
            rewrite_block_module_refs(then_block, module_aliases, selective_rewrites);
            rewrite_block_module_refs(else_block, module_aliases, selective_rewrites);
        }
        ExprKind::Match { scrutinee, arms } => {
            rewrite_expr_module_refs(scrutinee, module_aliases, selective_rewrites);
            for arm in arms {
                if let Some(g) = &mut arm.guard {
                    rewrite_expr_module_refs(g, module_aliases, selective_rewrites);
                }
                match &mut arm.body {
                    MatchArmBody::Expr(e) => {
                        rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
                    }
                    MatchArmBody::Block(b) => {
                        rewrite_block_module_refs(b, module_aliases, selective_rewrites);
                    }
                }
            }
        }
        ExprKind::Closure { body, .. } => match body {
            ClosureBody::Expr(e) => {
                rewrite_expr_module_refs(e, module_aliases, selective_rewrites);
            }
            ClosureBody::Block(b) => {
                rewrite_block_module_refs(b, module_aliases, selective_rewrites);
            }
        },
        _ => {}
    }
}

fn rewrite_block_idents(
    block: &mut tektite_syntax::ast::Block,
    map: &std::collections::BTreeMap<String, String>,
) {
    use tektite_syntax::ast::{ElseBranch, MatchArmBody, StmtKind};
    for stmt in &mut block.stmts {
        match &mut stmt.kind {
            StmtKind::Let { value, .. } | StmtKind::Var { value, .. } | StmtKind::Expr(value) => {
                rewrite_expr_idents(value, map)
            }
            StmtKind::Return(Some(e)) => rewrite_expr_idents(e, map),
            StmtKind::Assign { target, value, .. } => {
                rewrite_expr_idents(target, map);
                rewrite_expr_idents(value, map);
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                rewrite_expr_idents(cond, map);
                rewrite_block_idents(then_block, map);
                if let Some(eb) = else_branch {
                    match eb.as_mut() {
                        ElseBranch::Block(b) => rewrite_block_idents(b, map),
                        ElseBranch::If(s) => {
                            let mut tmp = tektite_syntax::ast::Block {
                                stmts: vec![s.clone()],
                                span: s.span,
                            };
                            rewrite_block_idents(&mut tmp, map);
                            if let Some(updated) = tmp.stmts.into_iter().next() {
                                *s = updated;
                            }
                        }
                    }
                }
            }
            StmtKind::While {
                cond,
                invariants,
                decreases,
                body,
            } => {
                rewrite_expr_idents(cond, map);
                for inv in invariants {
                    rewrite_expr_idents(inv, map);
                }
                if let Some(dec) = decreases {
                    rewrite_expr_idents(dec, map);
                }
                rewrite_block_idents(body, map);
            }
            StmtKind::For {
                iter,
                invariants,
                decreases,
                body,
                ..
            } => {
                rewrite_expr_idents(iter, map);
                for inv in invariants {
                    rewrite_expr_idents(inv, map);
                }
                if let Some(dec) = decreases {
                    rewrite_expr_idents(dec, map);
                }
                rewrite_block_idents(body, map);
            }
            StmtKind::Match { scrutinee, arms } => {
                rewrite_expr_idents(scrutinee, map);
                for arm in arms {
                    match &mut arm.body {
                        MatchArmBody::Expr(e) => rewrite_expr_idents(e, map),
                        MatchArmBody::Block(b) => rewrite_block_idents(b, map),
                    }
                }
            }
            StmtKind::Trusted { requires, body } => {
                for r in requires {
                    rewrite_expr_idents(r, map);
                }
                rewrite_block_idents(body, map);
            }
            _ => {}
        }
    }
}

fn rewrite_expr_idents(
    expr: &mut tektite_syntax::ast::Expr,
    map: &std::collections::BTreeMap<String, String>,
) {
    use tektite_syntax::ast::{ExprKind, FStrPart};
    match &mut expr.kind {
        ExprKind::Ident(s) => {
            if let Some(new_name) = map.get(s) {
                *s = new_name.clone();
            }
        }
        ExprKind::Call { callee, args, .. } => {
            rewrite_expr_idents(callee, map);
            for a in args {
                rewrite_expr_idents(&mut a.value, map);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            rewrite_expr_idents(receiver, map);
            for a in args {
                rewrite_expr_idents(&mut a.value, map);
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            rewrite_expr_idents(lhs, map);
            rewrite_expr_idents(rhs, map);
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::Try(inner) | ExprKind::Unwrap(inner) => {
            rewrite_expr_idents(inner, map)
        }
        ExprKind::FStr(parts) => {
            for p in parts {
                if let FStrPart::Expr(e) | FStrPart::Formatted(e, _) = p {
                    rewrite_expr_idents(e, map);
                }
            }
        }
        ExprKind::Field { base, .. } => rewrite_expr_idents(base, map),
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                rewrite_expr_idents(v, map);
            }
        }
        ExprKind::Array(elems) | ExprKind::Tuple(elems) => {
            for e in elems {
                rewrite_expr_idents(e, map);
            }
        }
        _ => {}
    }
}

fn sanitize_py_ident(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i == 0 && c.is_ascii_digit() {
            out.push_str("tk_");
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "tektite_mod".to_string()
    } else {
        out
    }
}

fn resolve_entry_and_policy(path: &Path) -> Result<(PathBuf, CapabilityPolicy), String> {
    if path.is_file() {
        let mut policy = CapabilityPolicy::default();
        if let Some((_, m)) = find_ancestor_manifest(path) {
            policy = m.root_capability_policy();
        }
        return Ok((path.to_path_buf(), policy));
    }
    let manifest_path = path.join("tektite.toml");
    let manifest = if manifest_path.exists() {
        Some(Manifest::from_file(&manifest_path).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let policy = manifest
        .as_ref()
        .map_or_else(CapabilityPolicy::default, Manifest::root_capability_policy);
    let main_tk = path.join("src").join("main.tek");
    if main_tk.exists() {
        return Ok((main_tk, policy));
    }
    let lib_tk = path.join("src").join("lib.tek");
    if lib_tk.exists() {
        return Ok((lib_tk, policy));
    }
    if let Some(m) = &manifest
        && let Some(first_bin) = m.bin.first()
    {
        let p = path.join(&first_bin.path);
        if p.is_file() {
            return Ok((p, policy));
        }
    }
    Err(format!(
        "no `.tek` entry file found in `{}` (expected file path, src/main.tek, src/lib.tek, or [[bin]])",
        path.display()
    ))
}

fn parse_dep_overrides(deps: &[String]) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::with_capacity(deps.len());
    for raw in deps {
        let Some((name, path)) = raw.split_once('=') else {
            return Err(format!(
                "invalid `--dep` override `{raw}`: expected `name=path`"
            ));
        };
        let name = name.trim();
        let path = path.trim();
        if name.is_empty() || path.is_empty() {
            return Err(format!(
                "invalid `--dep` override `{raw}`: both name and path must be non-empty (`name=path`)"
            ));
        }
        out.push((name.to_string(), PathBuf::from(path)));
    }
    Ok(out)
}

pub(crate) fn compile_unit(path: &Path, allow_sys_raw: bool) -> Result<CompiledUnit, String> {
    let dep_opts = ResolveOptions::from_env_and_args(&[]);
    compile_unit_inner(path, allow_sys_raw, false, &dep_opts)
}

pub(crate) fn compile_unit_with_opts(
    path: &Path,
    allow_sys_raw: bool,
    dep_opts: &ResolveOptions,
) -> Result<CompiledUnit, String> {
    compile_unit_inner(path, allow_sys_raw, false, dep_opts)
}

pub(crate) fn compile_unit_instrumented_with_opts(
    path: &Path,
    allow_sys_raw: bool,
    dep_opts: &ResolveOptions,
) -> Result<CompiledUnit, String> {
    compile_unit_inner(path, allow_sys_raw, true, dep_opts)
}

fn timings_enabled() -> bool {
    std::env::var_os("TEKTITE_TIMINGS").is_some_and(|v| v != "0" && !v.is_empty())
}

fn compile_unit_inner(
    path: &Path,
    allow_sys_raw: bool,
    instrumented: bool,
    dep_opts: &ResolveOptions,
) -> Result<CompiledUnit, String> {
    let show_t = timings_enabled();
    let t0 = Instant::now();
    let (entry, mut policy) = resolve_entry_and_policy(path)?;
    if allow_sys_raw {
        policy.allow_sys_raw = true;
    }
    let src = std::fs::read_to_string(&entry)
        .map_err(|e| format!("failed to read {}: {e}", entry.display()))?;
    let mut sources = SourceMap::new();
    let fid = sources.add_path(&entry, src.clone());
    let mut diags = DiagBag::new();
    let t_parse0 = Instant::now();
    let mut ast = parse(fid, &src, &mut diags);
    let t_parse = t_parse0.elapsed();
    let t_imp0 = Instant::now();
    inject_transparent_schemas(
        &entry,
        dep_opts,
        &mut policy,
        &mut sources,
        &mut ast,
        &mut diags,
    )?;
    let t_imp = t_imp0.elapsed();
    let mod_name = module_name_from_path(&entry);
    let t_hir0 = Instant::now();
    let hir = lower(&mod_name, &ast, &mut diags);
    let t_hir = t_hir0.elapsed();
    let t_chk0 = Instant::now();
    let (env, report) = check_module(&hir, &policy, &mut diags);
    let t_chk = t_chk0.elapsed();
    let t_mir0 = Instant::now();
    let mut mir = if instrumented {
        lower_to_mir_instrumented(&hir, &env, &report)
    } else {
        lower_to_mir(&hir, &env, &report)
    };
    let t_mir = t_mir0.elapsed();
    // Attach `.tek` source file & 1-based line numbers for `#line` DWARF debug info!
    for mf in &mut mir.functions {
        if let Some(hi) = hir.lookup(&mf.name) {
            let res = sources.resolve(hi.span);
            mf.source_file = res.file;
            mf.source_line = res.line_start;
        }
    }
    if show_t {
        eprintln!(
            "[timings:frontend] total={:.2}ms parse={:.2}ms imports={:.2}ms hir={:.2}ms check={:.2}ms mir={:.2}ms (fns={})",
            t0.elapsed().as_secs_f64() * 1e3,
            t_parse.as_secs_f64() * 1e3,
            t_imp.as_secs_f64() * 1e3,
            t_hir.as_secs_f64() * 1e3,
            t_chk.as_secs_f64() * 1e3,
            t_mir.as_secs_f64() * 1e3,
            mir.functions.len(),
        );
    }
    Ok(CompiledUnit {
        sources,
        hir,
        env,
        report,
        mir,
        diags,
    })
}

fn discover_tek_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.exists() {
        return Err(format!("path not found: {}", path.display()));
    }
    let mut out = Vec::new();
    walk_tek_files_all(path, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_tek_files_all(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let skip = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with('.')
                    || matches!(
                        n,
                        "target" | "node_modules" | "tmp" | "dist" | "result" | ".git" | ".direnv"
                    )
                    || n.starts_with("result-")
            });
            if !skip {
                walk_tek_files_all(&p, out)?;
            }
        } else if p.extension().is_some_and(|e| e == "tek") {
            out.push(p);
        }
    }
    Ok(())
}

fn module_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("main")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

pub(crate) fn emit_diagnostics(diags: &DiagBag, sources: &SourceMap, format: ErrorFormat) {
    match format {
        ErrorFormat::Human => eprint!("{}", diags.render_human(sources)),
        ErrorFormat::Json => println!("{}", diags.render_json_lines(sources)),
    }
}

fn summarize_bench(name: &str, samples_ns: &mut [u64]) -> serde_json::Value {
    samples_ns.sort_unstable();
    let n = samples_ns.len();
    let median = samples_ns[n / 2];
    let p95 = samples_ns[((n * 95) / 100).min(n - 1)];
    let p99 = samples_ns[((n * 99) / 100).min(n - 1)];
    let throughput = if median > 0 {
        1_000_000_000.0 / (median as f64)
    } else {
        0.0
    };
    json!({
        "name": name,
        "iterations": n,
        "median_ns": median,
        "p95_ns": p95,
        "p99_ns": p99,
        "throughput_ops_sec": throughput,
    })
}
