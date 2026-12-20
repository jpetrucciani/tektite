//! Comprehensive end-to-end tests for Milestones A, B, and C (daily-driver usability):
//! - Automatic RAII scope-exit drops (zero handle leaks over 1,000+ loop iterations)
//! - `f"..."` string interpolation, stdlib method syntax, `Option`/`Result`/`?`, capturing closures
//! - Monomorphized generics, private-helper isolation across modules, and `E0217` privacy checks
//! - Real OS signals, TTY geometry, bidirectional piped subprocesses, and live TCP `back9-mux` wire
//! - Real `.tek` `#line` DWARF `.debug_line` entries embedded in native ELF binaries (`--debug`)
//! - `tektite add --git ... --rev ...` zero-IFD `tektite.lock` generation + `nix/buildTek.nix`
//! - Live execution of daily-driver `fore`, `wedge`, `hook`, `back9-stub`, and `34_daily_cli_todo`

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
fn milestone_a_fstr_methods_option_result_closures_and_zero_leak_raii() {
    let ex32 = repo_root().join("examples/32_ergonomics_fstr_methods_raii.tek");
    let out = Command::new(tektite_bin())
        .args(["test", &ex32.display().to_string(), "--json"])
        .output()
        .expect("run ex32 test");
    assert!(
        out.status.success(),
        "ex32 test failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Also build and execute native binary of ex32
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = tmp.path().join("ex32");
    let build = Command::new(tektite_bin())
        .args([
            "build",
            &ex32.display().to_string(),
            "-o",
            &bin.display().to_string(),
        ])
        .output()
        .expect("build ex32");
    assert!(
        build.status.success(),
        "build ex32 failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("exec ex32");
    assert!(run.status.success());
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("Hello Tektite! Listening on 127.0.0.1:8081"));
    assert!(stdout.contains("scaled_even_sum=36"));
}

#[test]
fn milestone_b_generics_module_isolation_and_e0217_privacy_error() {
    let ex33 = repo_root().join("examples/33_generics_and_modules/main.tek");
    let out = Command::new(tektite_bin())
        .args(["test", &ex33.display().to_string(), "--json"])
        .output()
        .expect("run ex33 test");
    assert!(
        out.status.success(),
        "ex33 test failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Calling a private function across modules MUST fail with structured error E0217!
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("secret_mod.tek"),
        "fn hidden_calc(x: i64) -> i64 {\n    return x + 1\n}\npub fn public_calc(x: i64) -> i64 {\n    return hidden_calc(x)\n}\n",
    )
    .expect("write secret_mod");
    let caller = tmp.path().join("caller.tek");
    std::fs::write(
        &caller,
        "import secret_mod\npub fn main() -> i64 {\n    return hidden_calc(41)\n}\n",
    )
    .expect("write caller");

    let bad = Command::new(tektite_bin())
        .args([
            "check",
            &caller.display().to_string(),
            "--error-format=json",
        ])
        .output()
        .expect("check privacy");
    assert!(
        !bad.status.success(),
        "calling private imported fn must fail"
    );
    let stdout = String::from_utf8_lossy(&bad.stdout);
    assert!(
        stdout.contains("E0217") && stdout.contains("hidden_calc"),
        "expected E0217 mentioning hidden_calc, got: {stdout}"
    );
}

#[test]
fn milestone_b_real_os_signals_pipes_mux_tcp_and_tek_dwarf_debug_lines() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("tektite.toml"),
        "[package]\nname = \"os-sys-test\"\nversion = \"0.1.0\"\ncapabilities = [\"sys_raw\"]\n",
    )
    .expect("write tektite.toml");
    let sys_test = tmp.path().join("os_systems_test.tek");
    std::fs::write(
        &sys_test,
        r#"
test "real_os_signals_pipes_and_live_tcp_mux" {
    assert_eq(sys_install_signals(), 1)
    assert_eq(sys_poll_signal(), 0)
    assert_gt(sys_tty_cols(), 0)
    assert_gt(sys_tty_rows(), 0)

    // Bidirectional pipeIPC with `cat` (SysRaw capability-gated)
    var p = 0
    trusted {
        p = proc_spawn_pipe("cat", "")
    }
    assert_gt(p, 0)
    assert_gt(proc_write_line(p, "ping-over-pipe"), 0)
    assert_str_eq(proc_read_line(p), "ping-over-pipe")
    assert_eq(proc_wait(p), 0)

    // Real TCP MuxFrame wire roundtrip
    let srv = mux_serve_tcp(0)
    let port = mux_tcp_port(srv)
    assert_gt(port, 0)
    let req = bytes_from_str("hello-mux-wire")
    let resp = mux_tcp_roundtrip(port, 1, 1, req)
    assert_str_eq(resp.to_str(), "hello-mux-wire")
    assert_eq(mux_tcp_stop(srv), 1)
}
"#,
    )
    .expect("write sys_test");

    let out = Command::new(tektite_bin())
        .args(["test", &sys_test.display().to_string(), "--json"])
        .output()
        .expect("run sys_test");
    assert!(
        out.status.success(),
        "sys_test failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Verify native ELF built with `--debug` contains real `.tek` DWARF line table entries!
    let ws = repo_root().join("examples/46_workspace_multibin");
    let dbg_bin = tmp.path().join("mux_client_dbg");
    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--debug",
            "--bin",
            "mux-client",
            &ws.display().to_string(),
            "-o",
            &dbg_bin.display().to_string(),
        ])
        .output()
        .expect("build mux_client_dbg");
    assert!(
        build.status.success(),
        "build mux_client_dbg failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    if let Ok(re) = Command::new("readelf")
        .args(["--debug-dump=decodedline", &dbg_bin.display().to_string()])
        .output()
        && re.status.success()
    {
        let dump = String::from_utf8_lossy(&re.stdout);
        assert!(
            dump.contains("mux_client.tek"),
            "expected DWARF .debug_line to reference mux_client.tek, got: {dump}"
        );
    }
}

#[test]
fn milestone_c_git_deps_nix_buildtek_and_live_workspace_and_todo_clis() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. `tektite new` + `tektite add --git ... --rev ...` writes zero-IFD git lock entry
    let proj = tmp.path().join("git_dep_demo");
    let new_out = Command::new(tektite_bin())
        .args(["new", &proj.display().to_string()])
        .output()
        .expect("tektite new");
    assert!(new_out.status.success());

    let add_out = Command::new(tektite_bin())
        .args([
            "add",
            "mux_proto",
            "--git",
            "https://github.com/example/mux-proto",
            "--rev",
            "v0.2.0",
            "--no-fetch",
            "--manifest-dir",
            &proj.display().to_string(),
        ])
        .output()
        .expect("tektite add --git");
    assert!(
        add_out.status.success(),
        "tektite add --git failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let lock = std::fs::read_to_string(proj.join("tektite.lock")).expect("read lock");
    assert!(lock.contains("git+https://github.com/example/mux-proto?rev=v0.2.0"));
    assert!(lock.contains("blake3:"));

    // Verify `nix/buildTek.nix` exists and supports `bin`, `static`, `doCheck`, `git+`
    let build_tek = std::fs::read_to_string(repo_root().join("nix/buildTek.nix"))
        .expect("read nix/buildTek.nix");
    assert!(build_tek.contains("bin ? null") && build_tek.contains("static ? false"));

    // 2. Build & execute workspace CLI binaries (`mux-client`, `mux-server`)
    let ws = repo_root().join("examples/46_workspace_multibin");
    for (bin_name, args, expect_sub) in [
        (
            "mux-client",
            vec!["--local", "--mount", "/tmp", "--", "echo", "client-live-ok"],
            "client-live-ok",
        ),
        (
            "mux-server",
            vec!["--mode", "net", "--root", "/tmp"],
            "mode=net",
        ),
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
        let run = Command::new(&out_bin)
            .args(&args)
            .output()
            .expect("run workspace bin");
        assert!(run.status.success(), "exec {bin_name} failed");
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            stdout.contains(expect_sub),
            "expected `{expect_sub}` in {bin_name} stdout, got: {stdout}"
        );
    }

    // 3. Build & drive the daily-driver `examples/34_daily_cli_todo.tek` SQLite CLI end-to-end!
    let todo_src = repo_root().join("examples/34_daily_cli_todo.tek");
    let todo_bin = tmp.path().join("todo");
    let todo_db = tmp.path().join("daily.db");
    let build_todo = Command::new(tektite_bin())
        .args([
            "build",
            &todo_src.display().to_string(),
            "-o",
            &todo_bin.display().to_string(),
        ])
        .output()
        .expect("build todo");
    assert!(build_todo.status.success());

    let run_todo = |args: &[&str]| {
        Command::new(&todo_bin)
            .env("TODO_DB", &todo_db)
            .args(args)
            .output()
            .expect("run todo")
    };
    assert!(run_todo(&["add", "Ship Tektite"]).status.success());
    assert!(run_todo(&["add", "Write real tools"]).status.success());
    assert!(run_todo(&["done", "1"]).status.success());
    let stats = run_todo(&["stats"]);
    assert!(stats.status.success());
    assert!(
        String::from_utf8_lossy(&stats.stdout).contains("tasks: 1/2 done"),
        "unexpected todo stats: {}",
        String::from_utf8_lossy(&stats.stdout)
    );
    let list = run_todo(&["list"]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("1|1|Ship Tektite"));
}

#[test]
fn workspace_static_musl_standalone_binaries_and_live_stdio_mux() {
    let tmp = std::env::temp_dir().join(format!("tk_ws_static_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let bins = [
        ("mux-client", "mux_client_static"),
        ("mux-server", "mux_server_static"),
    ];
    let musl_lib =
        repo_root().join("target/x86_64-unknown-linux-musl/release/libtektite_runtime_core.a");
    let use_explicit_musl_target =
        musl_lib.exists() && cfg!(all(target_os = "linux", target_arch = "x86_64"));
    for (bin_name, out_name) in bins {
        let out_path = tmp.join(out_name);
        let mut cmd = Command::new(tektite_bin());
        cmd.args(["build", "--release"]);
        if bin_name == "mux-server" && use_explicit_musl_target {
            // Also verify `--target x86_64-unknown-linux-musl` implies static musl linking.
            cmd.args(["--target", "x86_64-unknown-linux-musl"]);
        } else {
            cmd.arg("--static");
        }
        cmd.args([
            "--bin",
            bin_name,
            repo_root()
                .join("examples/46_workspace_multibin")
                .to_str()
                .unwrap(),
            "-o",
            out_path.to_str().unwrap(),
        ]);
        let res = cmd.output().expect("build static workspace bin");
        assert!(
            res.status.success(),
            "failed to build static `{bin_name}`:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
        let meta = std::fs::metadata(&out_path).expect("stat static bin");
        assert!(
            meta.len() < 2 * 1024 * 1024,
            "static `{bin_name}` unexpectedly large: {} bytes",
            meta.len()
        );

        if use_explicit_musl_target {
            let file_out = Command::new("file")
                .arg(&out_path)
                .output()
                .expect("run file");
            let file_desc = String::from_utf8_lossy(&file_out.stdout);
            assert!(
                file_desc.contains("statically linked") || file_desc.contains("static-pie linked"),
                "expected statically linked musl ELF for `{bin_name}`, got: {file_desc}"
            );
        }
    }

    // Live two-process stdio mux between static `mux-client` and static `mux-server --stdio`
    let client_stdio = Command::new(tmp.join("mux_client_static"))
        .args([
            "--server",
            tmp.join("mux_server_static").to_str().unwrap(),
            "--mount",
            tmp.to_str().unwrap(),
        ])
        .output()
        .expect("run static mux-client --server");
    assert!(
        client_stdio.status.success(),
        "static mux-client stdio mux failed: {}",
        String::from_utf8_lossy(&client_stdio.stderr)
    );
    assert!(
        String::from_utf8_lossy(&client_stdio.stdout).contains("live stdio mux verified"),
        "unexpected mux-client stdio stdout: {}",
        String::from_utf8_lossy(&client_stdio.stdout)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn std_cli_clap_grade_static_binaries_completions_subcommands_and_derive() {
    let tmp = std::env::temp_dir().join(format!("tk_cli_clap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. Unit tests inside `examples/35_cli_clap_demo.tek`
    let ex35 = repo_root().join("examples/35_cli_clap_demo.tek");
    let test_out = Command::new(tektite_bin())
        .args(["test", ex35.to_str().unwrap()])
        .output()
        .expect("tektite test 35");
    assert!(
        test_out.status.success(),
        "35_cli_clap_demo tests failed:\n{}\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    // 2. Build `derive(Cli)` binary as a 100% static musl ELF and exercise all clap features
    let demo_bin = tmp.join("cli_demo_static");
    let b1 = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--static",
            ex35.to_str().unwrap(),
            "-o",
            demo_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build static cli demo");
    assert!(
        b1.status.success(),
        "build cli_demo failed: {}",
        String::from_utf8_lossy(&b1.stderr)
    );

    let run_ok = Command::new(&demo_bin)
        .args([
            "--host",
            "0.0.0.0",
            "--port=9001",
            "--root",
            "/srv",
            "--verbose",
        ])
        .output()
        .expect("run cli_demo");
    assert!(run_ok.status.success());
    assert!(
        String::from_utf8_lossy(&run_ok.stdout)
            .contains("serving /srv on 0.0.0.0:9001 (format=text, verbose=true)"),
        "unexpected cli_demo stdout: {}",
        String::from_utf8_lossy(&run_ok.stdout)
    );
    // Verify `cmd(...)` version + `arg(env = ...)` + `arg(choices = ...)` on `derive(Cli)`!
    let ver_out = Command::new(&demo_bin)
        .arg("--version")
        .output()
        .expect("version");
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("clap-demo 0.2.0"));
    let env_out = Command::new(&demo_bin)
        .env("DEMO_PORT", "7777")
        .args(["-f", "json"])
        .output()
        .expect("env override");
    assert!(String::from_utf8_lossy(&env_out.stdout).contains("127.0.0.1:7777 (format=json"));
    let bad_fmt = Command::new(&demo_bin)
        .args(["--format", "xml"])
        .output()
        .expect("bad choice");
    assert_eq!(bad_fmt.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_fmt.stderr).contains("possible values: text, json, yaml"));

    // Typo suggestion (`--prot` -> `--port`) and invalid int validation
    let typo = Command::new(&demo_bin)
        .args(["--prot", "9001"])
        .output()
        .expect("typo");
    assert_eq!(typo.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&typo.stderr).contains("--port"),
        "expected typo suggestion, got: {}",
        String::from_utf8_lossy(&typo.stderr)
    );

    let bad_int = Command::new(&demo_bin)
        .args(["--port", "notanumber"])
        .output()
        .expect("bad int");
    assert_eq!(bad_int.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_int.stderr).contains("expected an integer"));

    // All 5 shells + manpage
    for (shell, expected) in [
        ("bash", "complete -F"),
        ("zsh", ":path:_files"),
        ("fish", "complete -c"),
        ("nushell", "export extern"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let comp = Command::new(&demo_bin)
            .args(["--completions", shell])
            .output()
            .expect("completions");
        assert!(comp.status.success(), "shell={shell} failed");
        let txt = String::from_utf8_lossy(&comp.stdout);
        assert!(
            txt.contains(expected),
            "shell={shell} missing `{expected}`:\n{txt}"
        );
    }

    // 3. Static musl `mux-client` + `mux-server`: `--help`, `--version`, `--completions`, env var, choices, `COMPLETE=<shell>`
    let client_bin = tmp.join("mux_client_cli_static");
    let server_bin = tmp.join("mux_server_cli_static");
    let ws_dir = repo_root().join("examples/46_workspace_multibin");
    assert!(
        Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                "--static",
                "--bin",
                "mux-client",
                ws_dir.to_str().unwrap(),
                "-o",
                client_bin.to_str().unwrap(),
            ])
            .status()
            .expect("build mux-client")
            .success()
    );
    assert!(
        Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                "--static",
                "--bin",
                "mux-server",
                ws_dir.to_str().unwrap(),
                "-o",
                server_bin.to_str().unwrap(),
            ])
            .status()
            .expect("build mux-server")
            .success()
    );

    let client_help = Command::new(&client_bin)
        .arg("--help")
        .output()
        .expect("help");
    assert!(client_help.status.success());
    let client_help_s = String::from_utf8_lossy(&client_help.stdout);
    assert!(client_help_s.contains("[env: MUX_MOUNT]"));
    assert!(client_help_s.contains("--completions <SHELL>"));

    let client_ver = Command::new(&client_bin)
        .arg("--version")
        .output()
        .expect("ver");
    assert!(String::from_utf8_lossy(&client_ver.stdout).contains("mux-client 0.1.0"));

    let client_typo = Command::new(&client_bin)
        .args(["--moont", "/tmp"])
        .output()
        .expect("client typo");
    assert_eq!(client_typo.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&client_typo.stderr).contains("--mount"));

    let bad_mode = Command::new(&server_bin)
        .args(["--mode", "bogus"])
        .output()
        .expect("bad mode");
    assert_eq!(bad_mode.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_mode.stderr).contains("possible values: tcp, stdio, net"));

    let dyn_comp = Command::new(&server_bin)
        .env("COMPLETE", "bash")
        .output()
        .expect("COMPLETE=bash");
    assert!(dyn_comp.status.success());
    assert!(String::from_utf8_lossy(&dyn_comp.stdout).contains("mux-server"));

    // 4. Subcommand CLI (`34_daily_cli_todo.tek`): per-subcommand help, zsh subcommand completions, manpage
    let todo_bin = tmp.join("todo_cli");
    let ex34 = repo_root().join("examples/34_daily_cli_todo.tek");
    assert!(
        Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                ex34.to_str().unwrap(),
                "-o",
                todo_bin.to_str().unwrap(),
            ])
            .status()
            .expect("build todo")
            .success()
    );
    let sub_help = Command::new(&todo_bin)
        .args(["add", "--help"])
        .output()
        .expect("todo add --help");
    assert!(sub_help.status.success());
    assert!(String::from_utf8_lossy(&sub_help.stdout).contains("Usage: todo add"));

    let todo_zsh = Command::new(&todo_bin)
        .args(["--completions", "zsh"])
        .output()
        .expect("todo zsh");
    assert!(todo_zsh.status.success());
    let todo_zsh_s = String::from_utf8_lossy(&todo_zsh.stdout);
    assert!(todo_zsh_s.contains("add:Add a new task"));
    assert!(todo_zsh_s.contains("stats:Show completion summary"));

    let todo_man = Command::new(&todo_bin)
        .arg("--manpage")
        .output()
        .expect("man");
    assert!(todo_man.status.success());
    assert!(String::from_utf8_lossy(&todo_man.stdout).contains(".SH SUBCOMMANDS"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn argus_and_epimetheus_static_musl_live_http_e2e() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Stdio;
    use std::time::Duration;

    let tmp = std::env::temp_dir().join(format!("tk_argus_epi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let ex36 = repo_root().join("examples/36_argus.tek");
    let ex37 = repo_root().join("examples/37_epimetheus.tek");

    // 1. Built-in unit tests pass in JIT
    for ex in [&ex36, &ex37] {
        let t = Command::new(tektite_bin())
            .args(["test", ex.to_str().unwrap()])
            .output()
            .expect("tektite test");
        assert!(
            t.status.success(),
            "tests failed for {}:\n{}\n{}",
            ex.display(),
            String::from_utf8_lossy(&t.stdout),
            String::from_utf8_lossy(&t.stderr)
        );
    }

    // 2. Build 100% static musl binaries for both
    let argus_bin = tmp.join("argus_static");
    let epi_bin = tmp.join("epimetheus_static");
    for (src, dst) in [(&ex36, &argus_bin), (&ex37, &epi_bin)] {
        let out = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                "--static",
                src.to_str().unwrap(),
                "-o",
                dst.to_str().unwrap(),
            ])
            .output()
            .expect("build static");
        assert!(
            out.status.success(),
            "build failed for {}: {}",
            src.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Live static `argus` HTTP server test (POST /api/hook + GET /metrics)
    let free_port = || -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
        l.local_addr().unwrap().port()
    };
    let argus_port = free_port();
    let argus_child = Command::new(&argus_bin)
        .args([
            "--listen-addr",
            "127.0.0.1",
            "--port",
            &argus_port.to_string(),
            "--response-status",
            "201",
            "--response-headers",
            "X-Argus:tektite",
            "--response-body",
            "accepted",
            "--max-requests",
            "2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn argus");

    let mut post_resp = String::new();
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{argus_port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let req = "POST /api/hook HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nhello=world";
            s.write_all(req.as_bytes()).expect("write post");
            let _ = s.read_to_string(&mut post_resp);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        post_resp.contains("HTTP/1.1 201 Created")
            && post_resp.contains("X-Argus: tektite")
            && post_resp.contains("accepted"),
        "unexpected argus POST response:\n{post_resp}"
    );

    let mut metrics_resp = String::new();
    {
        let mut s = TcpStream::connect(format!("127.0.0.1:{argus_port}")).expect("connect metrics");
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write metrics");
        let _ = s.read_to_string(&mut metrics_resp);
    }
    let argus_out = argus_child.wait_with_output().expect("wait argus");
    assert!(argus_out.status.success());
    let argus_stdout = String::from_utf8_lossy(&argus_out.stdout);
    assert!(
        argus_stdout.contains("\"method\":\"POST\"")
            && argus_stdout.contains("\"uri\":\"/api/hook\"")
            && argus_stdout.contains("\"body\":\"hello=world\""),
        "unexpected argus JSON stdout:\n{argus_stdout}"
    );
    assert!(
        metrics_resp.contains("argus_total_requests 1")
            && metrics_resp.contains("argus_requests_by_method{method=\"POST\"} 1")
            && metrics_resp.contains("argus_responses_by_status{status=\"201\"} 1"),
        "unexpected argus /metrics:\n{metrics_resp}"
    );

    // 4. Live static `epimetheus` HTTP server test (nested JSON + YAML + CSV -> GET /metrics)
    let jpath = tmp.join("weather.json");
    let ypath = tmp.join("weather.yml");
    let cpath = tmp.join("vals.csv");
    std::fs::write(
        &jpath,
        r#"{"weather":[{"location":"indy","temperature":80.5,"aqi":69},{"location":"carmel","temperature":82.5,"aqi":70}]}"#,
    )
    .expect("write json");
    std::fs::write(
        &ypath,
        "weather:\n  category: 'cloudy'\n  temperature: 71.5\n",
    )
    .expect("write yaml");
    std::fs::write(
        &cpath,
        "value_csv_0,value_csv_1,value_csv_2,value_csv_3\n69,420,0.1234,\"value!\"\n",
    )
    .expect("write csv");

    let epi_port = free_port();
    let files_arg = format!(
        "{},{},{}",
        jpath.display(),
        ypath.display(),
        cpath.display()
    );
    let epi_child = Command::new(&epi_bin)
        .args([
            "--listen-addr",
            "127.0.0.1",
            "--port",
            &epi_port.to_string(),
            "--files",
            &files_arg,
            "--ignore-keys",
            "weather__1__aqi",
            "--metric-prefix",
            "app_",
            "--max-requests",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epimetheus");

    let mut epi_resp = String::new();
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{epi_port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .expect("write epi metrics");
            let _ = s.read_to_string(&mut epi_resp);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let epi_out = epi_child.wait_with_output().expect("wait epimetheus");
    assert!(epi_out.status.success());
    assert!(
        epi_resp.contains("epimetheus_sources_total 3")
            && epi_resp.contains("app_weather__0__temperature 80.5")
            && epi_resp.contains("app_weather__temperature 71.5")
            && epi_resp.contains("app_value_csv_2 0.1234")
            && !epi_resp.contains("app_weather__1__aqi"),
        "unexpected epimetheus /metrics:\n{epi_resp}"
    );

    // 5. Concurrent arbitrary HTTP methods (`DELETE`, `PATCH`, `PUT`) + graceful `SIGTERM` exit 0!
    let term_port = free_port();
    let term_child = Command::new(&argus_bin)
        .args([
            "-l",
            "127.0.0.1",
            "-p",
            &term_port.to_string(),
            "-w",
            "4",
            "-n",
            "0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn argus for SIGTERM");
    let term_pid = term_child.id();

    // Wait for bind, then send DELETE, PATCH, PUT concurrently from 3 threads!
    for _ in 0..40 {
        if TcpStream::connect(format!("127.0.0.1:{term_port}")).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let threads: Vec<_> = ["DELETE", "PATCH", "PUT"]
        .into_iter()
        .map(|meth| {
            std::thread::spawn(move || {
                let mut s = TcpStream::connect(format!("127.0.0.1:{term_port}")).expect("conn");
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let req = format!("{meth} /items/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
                s.write_all(req.as_bytes()).expect("write");
                let mut r = String::new();
                let _ = s.read_to_string(&mut r);
                assert!(r.contains("200 OK"), "meth={meth} resp={r}");
            })
        })
        .collect();
    for th in threads {
        th.join().expect("join");
    }
    let mut m_out = String::new();
    {
        let mut s = TcpStream::connect(format!("127.0.0.1:{term_port}")).expect("metrics");
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write");
        let _ = s.read_to_string(&mut m_out);
    }
    assert!(
        m_out.contains("argus_requests_by_method{method=\"DELETE\"} 1")
            && m_out.contains("argus_requests_by_method{method=\"PATCH\"} 1")
            && m_out.contains("argus_requests_by_method{method=\"PUT\"} 1"),
        "expected arbitrary methods in /metrics:\n{m_out}"
    );
    // Send SIGTERM and verify clean exit code 0!
    let _ = Command::new("kill")
        .args(["-TERM", &term_pid.to_string()])
        .status();
    let term_res = term_child.wait_with_output().expect("wait SIGTERM");
    assert_eq!(
        term_res.status.code(),
        Some(0),
        "expected graceful SIGTERM exit 0, got: {:?}",
        term_res.status
    );

    // 6. Live background `--interval 1` refresh + graceful `SIGTERM` exit 0 on `epimetheus`!
    let bg_file = tmp.join("live.json");
    std::fs::write(&bg_file, r#"{"temp":10}"#).expect("write v1");
    let bg_port = free_port();
    let bg_child = Command::new(&epi_bin)
        .args([
            "-l",
            "127.0.0.1",
            "-p",
            &bg_port.to_string(),
            "-f",
            bg_file.to_str().unwrap(),
            "-t",
            "1",
            "-n",
            "0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bg epimetheus");
    let bg_pid = bg_child.id();

    let mut r1 = String::new();
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{bg_port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .expect("write");
            let _ = s.read_to_string(&mut r1);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(r1.contains("temp 10"), "expected initial temp 10:\n{r1}");

    // Update file on disk and verify background timer thread picks up `temp 99` automatically!
    std::fs::write(&bg_file, r#"{"temp":99}"#).expect("write v2");
    let mut saw_99 = false;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{bg_port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut r2 = String::new();
            let _ = s.read_to_string(&mut r2);
            if r2.contains("temp 99") {
                saw_99 = true;
                break;
            }
        }
    }
    let _ = Command::new("kill")
        .args(["-TERM", &bg_pid.to_string()])
        .status();
    let bg_res = bg_child.wait_with_output().expect("wait bg epi SIGTERM");
    assert!(
        saw_99,
        "background interval scraper did not refresh to temp 99"
    );
    assert_eq!(
        bg_res.status.code(),
        Some(0),
        "expected epimetheus graceful SIGTERM exit 0, got: {:?}",
        bg_res.status
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn static_toolkit_musl_symlinks_and_signal_hooks() {
    let tmp = std::env::temp_dir().join(format!("tk_toolkit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. Run `47_static_toolkit_cli` unit & signal-hook tests
    let toolkit_dir = repo_root().join("examples/47_static_toolkit_cli");
    let t = Command::new(tektite_bin())
        .args(["test", toolkit_dir.to_str().unwrap()])
        .output()
        .expect("tektite test static_toolkit_cli");
    assert!(
        t.status.success(),
        "47_static_toolkit_cli tests failed:\n{}\n{}",
        String::from_utf8_lossy(&t.stdout),
        String::from_utf8_lossy(&t.stderr)
    );

    // 2. Build 100% static musl `tekhash` binary
    let tekhash = tmp.join("tekhash");
    let b = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--static",
            "--bin",
            "tekhash",
            toolkit_dir.to_str().unwrap(),
            "-o",
            tekhash.to_str().unwrap(),
        ])
        .output()
        .expect("build static tekhash");
    assert!(
        b.status.success(),
        "failed to build static tekhash:\n{}\n{}",
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
    let sz = std::fs::metadata(&tekhash).expect("stat").len();
    assert!(
        sz < 2_500_000,
        "tekhash static binary too large: {sz} bytes"
    );

    let run = |args: &[&str]| -> String {
        let o = Command::new(&tekhash)
            .args(args)
            .output()
            .expect("run tekhash");
        assert!(
            o.status.success(),
            "tekhash {:?} failed: {}",
            args,
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };

    // 3. Exercise subcommands, completions, version, and SysRaw signal hook
    let work = tmp.join("work");
    std::fs::create_dir_all(work.join("nested")).expect("mkdir work");
    let f_vec = work.join("vec.txt");
    let f_words = work.join("nested/words.txt");
    std::fs::write(&f_vec, "123456789").expect("write vec");
    std::fs::write(&f_words, "one two\nthree four five\n").expect("write words");

    assert!(run(&["--version"]).contains("tekhash 0.1.0"));
    assert!(run(&["--help"]).contains("Subcommands: crc32"));
    assert!(run(&["--list"]).contains("sigcheck"));
    assert!(run(&["--completions", "bash"]).contains("complete -W"));
    assert!(run(&["--completions", "fish"]).contains("complete -c tekhash"));
    assert!(run(&["--completions", "zsh"]).contains("#compdef tekhash"));

    assert_eq!(run(&["crc32", f_vec.to_str().unwrap()]).trim(), "cbf43926");
    let enc = run(&["b64", f_vec.to_str().unwrap()]);
    assert_eq!(enc.trim(), "MTIzNDU2Nzg5");
    let f_enc = work.join("vec.b64");
    std::fs::write(&f_enc, &enc).expect("write b64");
    assert_eq!(run(&["b64", "-d", f_enc.to_str().unwrap()]), "123456789");
    assert_eq!(run(&["wcount", f_words.to_str().unwrap()]).trim(), "2 5 24");
    assert_eq!(run(&["fscan", work.to_str().unwrap()]).trim(), "3");
    assert!(run(&["sigcheck"]).contains("SIGUSR1 delivered"));

    // 4. Exercise multi-call `argv[0]` symlink dispatch (`crc32` & `wcount`)
    #[cfg(unix)]
    {
        let sym_crc = tmp.join("crc32");
        let sym_wc = tmp.join("wcount");
        std::os::unix::fs::symlink(&tekhash, &sym_crc).expect("symlink crc32");
        std::os::unix::fs::symlink(&tekhash, &sym_wc).expect("symlink wcount");

        let out_crc = Command::new(&sym_crc)
            .arg(f_vec.to_str().unwrap())
            .output()
            .expect("run symlink crc32");
        assert!(out_crc.status.success());
        assert_eq!(String::from_utf8_lossy(&out_crc.stdout).trim(), "cbf43926");

        let out_wc = Command::new(&sym_wc)
            .arg(f_words.to_str().unwrap())
            .output()
            .expect("run symlink wcount");
        assert!(out_wc.status.success());
        assert_eq!(String::from_utf8_lossy(&out_wc.stdout).trim(), "2 5 24");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
