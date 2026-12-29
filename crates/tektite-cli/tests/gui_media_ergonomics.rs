//! End-to-end JIT + AOT C11 + WASM integration tests for:
//! 1. Language ergonomics (`??`, `is`, `let-else`, brace/trailing-block closures)
//! 2. Native Desktop GUI (`std::ui` layout, hit-testing, PNG & SVG export)
//! 3. Media, Archive & Format stdlib (`std::image`, `std::audio`, `std::svg`, `std::yaml`,
//!    `std::cbor`, `std::msgpack`, `std::md`, `std::lz4`, `std::zip`, `std::git`)
//! 4. Flagship examples 51..=55 across Cranelift JIT, AOT C11 release, and wasm32-wasip2.

use std::path::{Path, PathBuf};
use std::process::Command;

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn tektite_cmd() -> Command {
    let mut cmd = Command::new(tektite_bin());
    cmd.env("TEKTITE_TEST_FAST_CC", "1");
    cmd
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn assert_jit_test_passes(example_rel: &str) {
    let path = workspace_root().join(example_rel);
    let out = tektite_cmd()
        .args(["test", path.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("run tektite test");
    assert!(
        out.status.success(),
        "tektite test failed on {example_rel}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_aot_release_runs(example_rel: &str, expected_stdout_sub: Option<&str>) {
    let path = workspace_root().join(example_rel);
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("app_bin");
    let build = tektite_cmd()
        .args([
            "build",
            path.to_str().unwrap(),
            "--release",
            "-o",
            bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("run tektite build --release");
    assert!(
        build.status.success(),
        "tektite build --release failed on {example_rel}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("run compiled binary");
    assert!(
        run.status.success(),
        "compiled binary failed on {example_rel}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    if let Some(sub) = expected_stdout_sub {
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            stdout.contains(sub),
            "expected `{sub}` in stdout of {example_rel}, got: {stdout}"
        );
    }
}

#[test]
fn example_51_native_gui_checklist_jit_and_aot() {
    assert_jit_test_passes("examples/51_native_gui_checklist.tek");
    assert_aot_release_runs(
        "examples/51_native_gui_checklist.tek",
        Some("gui checklist ok:"),
    );
}

#[test]
fn example_52_media_image_audio_svg_jit_and_aot() {
    assert_jit_test_passes("examples/52_media_image_audio_svg.tek");
    assert_aot_release_runs(
        "examples/52_media_image_audio_svg.tek",
        Some("media pipeline ok:"),
    );
}

#[test]
fn example_53_formats_yaml_cbor_msgpack_zip_lz4_md_jit_and_aot() {
    assert_jit_test_passes("examples/53_formats_yaml_cbor_msgpack_zip_lz4_md.tek");
    assert_aot_release_runs(
        "examples/53_formats_yaml_cbor_msgpack_zip_lz4_md.tek",
        Some("formats suite ok:"),
    );
}

#[test]
fn example_54_ergonomics_effects_race_budgets_jit_and_aot() {
    assert_jit_test_passes("examples/54_ergonomics_effects_race_budgets.tek");
    assert_aot_release_runs(
        "examples/54_ergonomics_effects_race_budgets.tek",
        Some("ergonomics ok: port=8088 sum_sq=30"),
    );
}

#[test]
fn example_55_wasm_compute_module_jit_aot_and_wasm() {
    assert_jit_test_passes("examples/55_wasm_compute_module.tek");
    assert_aot_release_runs("examples/55_wasm_compute_module.tek", None);

    let path = workspace_root().join("examples/55_wasm_compute_module.tek");
    let dir = tempfile::tempdir().expect("tempdir");
    let wasm = dir.path().join("compute.wasm");
    let out = tektite_cmd()
        .args([
            "build",
            path.to_str().unwrap(),
            "--target",
            "wasm32-wasip2",
            "-o",
            wasm.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("run tektite build --target wasm32-wasip2");
    assert!(
        out.status.success(),
        "wasm build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&wasm).expect("read wasm output");
    assert!(
        bytes.starts_with(b"\0asm"),
        "output must be valid WASM binary"
    );
    assert!(
        bytes.len() < 8192,
        "compact pure-compute WASM should be tiny (<8KiB), got {} bytes",
        bytes.len()
    );
}

#[test]
fn qualified_module_namespaces_prevent_collisions_and_support_aliases() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Two user modules defining colliding `pub fn init` and `pub fn compute`
    std::fs::write(
        dir.path().join("mod_a.tek"),
        "pub fn init() -> i64 { return 10 }\npub fn compute() -> i64 { return init() + 1 }\n",
    )
    .expect("write mod_a");
    std::fs::write(
        dir.path().join("mod_b.tek"),
        "pub fn init() -> i64 { return 20 }\npub fn compute() -> i64 { return init() + 2 }\n",
    )
    .expect("write mod_b");
    let main_path = dir.path().join("main.tek");
    std::fs::write(
        &main_path,
        r#"import std::cbor
import std::msgpack as mp
import std::yaml
import std::zip
import std::image as img
import std::svg
import std::ui
import mod_a
import mod_b

pub fn main() -> i64 {
    let c = cbor::encode("{\"k\":7}")
    let c_back = std::cbor::decode(c)
    let m = mp::encode("{\"k\":9}")
    let m_back = mp::decode(m)
    let y = yaml::decode("a: 1\n")
    let z = zip::new()
    let _ = zip::add_str(z, "hi.txt", "hello")
    let zb = zip::finish(z)
    let im = img::new(8, 8)
    let sv = svg::new(32, 16)
    let app = ui::new("NS", 320, 200)
    let v = Vec::new()
    let _ = v.push(mod_a::compute())
    let _ = v.push(mod_b::compute())
    let total = v.get(0) + v.get(1)
    let _ = str_print(f"ns ok: total={total} c={c_back} m={m_back} y={y} zlen={bytes_len(zb)} imw={img::width(im)} sv={str_len(svg::render(sv))} app={app > 0}")
    return 0
}
"#,
    )
    .expect("write main.tek");

    // 1. JIT run
    let jit = tektite_cmd()
        .args(["run", "--jit", main_path.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("run jit");
    assert!(
        jit.status.success(),
        "qualified namespace JIT failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );
    let jit_out = String::from_utf8_lossy(&jit.stdout);
    assert!(
        jit_out.contains("ns ok: total=33"),
        "expected total=33 (11+22) in JIT stdout, got:\n{jit_out}"
    );

    // 2. AOT C11 release build & run
    let bin = dir.path().join("ns_bin");
    let build = tektite_cmd()
        .args([
            "build",
            "--release",
            main_path.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build aot");
    assert!(
        build.status.success(),
        "qualified namespace AOT build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("run aot bin");
    assert!(run.status.success(), "qualified namespace AOT run failed");
    let aot_out = String::from_utf8_lossy(&run.stdout);
    assert!(
        aot_out.contains("ns ok: total=33"),
        "expected total=33 in AOT stdout, got:\n{aot_out}"
    );
    // Also verify Phase B size target (< 1 MB for RuntimeTier::Core release binaries!)
    let bin_size = std::fs::metadata(&bin).expect("metadata").len();
    assert!(
        bin_size < 1_000_000,
        "expected stripped RuntimeTier::Core release binary < 1 MB, got {bin_size} bytes"
    );

    // 3. Unqualified colliding call produces E0218 ambiguity diagnostic
    let ambig_path = dir.path().join("ambig.tek");
    std::fs::write(
        &ambig_path,
        "import mod_a\nimport mod_b\npub fn main() -> i64 { return init() }\n",
    )
    .expect("write ambig.tek");
    let chk = tektite_cmd()
        .args(["check", ambig_path.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("check ambig");
    assert!(
        !chk.status.success(),
        "expected E0218 ambiguity error on unqualified colliding call"
    );
    let stderr = String::from_utf8_lossy(&chk.stderr);
    assert!(
        stderr.contains("E0218")
            && stderr.contains("mod_a::init")
            && stderr.contains("mod_b::init"),
        "expected E0218 listing mod_a::init and mod_b::init, got:\n{stderr}"
    );
}

#[test]
fn std_ui_interactive_focus_typing_and_scroll_clipping_jit_and_aot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_path = dir.path().join("ui_interactive.tek");
    std::fs::write(
        &src_path,
        r#"import std::ui

pub fn render(app: i64) -> i64 {
    let _ = ui::begin_frame(app)
    let _ = ui::heading(app, "Tektite Scroll + Input")
    let _ = ui::input(app, "filter", "", "Filter items...")
    let _ = ui::scroll_begin(app, "list", 110, -1)
    for i in 0..8 {
        let _ = ui::button(app, f"item_{i}", f"Item {i}", 0)
    }
    let _ = ui::scroll_end(app)
    return ui::end_frame(app)
}

pub fn main() -> i64 {
    let app = ui::new("Interactive UI", 560, 380)
    let n1 = render(app)
    let _ = ui::click_id(app, "filter")
    let _ = ui::type_text(app, "hello!")
    let _ = ui::backspace(app)
    let val = ui::input_value(app, "filter")
    let y_before = ui_widget_bounds_y(app, "item_7")
    let sc = ui::scroll_by(app, "list", 240)
    let _ = render(app)
    let y_after = ui_widget_bounds_y(app, "item_7")
    let png = ui::encode_png(app)
    let svg = ui::export_svg(app)
    let has_clip = str_contains(svg, "clip_list")
    let _ = str_print(f"ui2 ok: n={n1} focus={ui::focused_id(app)} val={val} sc={sc} clip={y_before < 0 && y_after > 0} png={bytes_len(png)} svg_clip={has_clip}")
    let _ = ui::app_free(app)
    return 0
}
"#,
    )
    .expect("write ui_interactive.tek");

    // 1. JIT
    let jit = tektite_cmd()
        .args(["run", "--jit", src_path.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("run jit");
    assert!(
        jit.status.success(),
        "ui_interactive JIT failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&jit.stdout),
        String::from_utf8_lossy(&jit.stderr)
    );
    let jit_out = String::from_utf8_lossy(&jit.stdout);
    assert!(
        jit_out.contains("ui2 ok:")
            && jit_out.contains("focus=filter")
            && jit_out.contains("val=hello")
            && jit_out.contains("clip=true")
            && jit_out.contains("svg_clip=1"),
        "unexpected JIT output:\n{jit_out}"
    );

    // 2. AOT C11 release
    let bin = dir.path().join("ui_interactive_bin");
    let build = tektite_cmd()
        .args([
            "build",
            "--release",
            src_path.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build aot");
    assert!(
        build.status.success(),
        "ui_interactive AOT build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("run aot");
    assert!(run.status.success(), "ui_interactive AOT run failed");
    let aot_out = String::from_utf8_lossy(&run.stdout);
    assert!(
        aot_out.contains("focus=filter")
            && aot_out.contains("val=hello")
            && aot_out.contains("clip=true")
            && aot_out.contains("svg_clip=1"),
        "unexpected AOT output:\n{aot_out}"
    );
}

#[test]
fn example_56_fullstack_wasm_webapp_builds_serves_and_tests_headless() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    // 1. Native headless frontend test runs in < 5ms via Cranelift JIT
    assert_jit_test_passes("examples/56_fullstack_wasm_webapp/frontend.tek");

    // 2. Direct WASM compilation produces tiny valid browser module with memory + DOM imports
    let dir = tempfile::tempdir().expect("tempdir");
    let wasm_out = dir.path().join("frontend.wasm");
    let frontend = workspace_root().join("examples/56_fullstack_wasm_webapp/frontend.tek");
    let wbuild = tektite_cmd()
        .args([
            "build",
            frontend.to_str().unwrap(),
            "--target",
            "wasm32-wasip2",
            "-o",
            wasm_out.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build frontend wasm");
    assert!(
        wbuild.status.success(),
        "frontend wasm build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&wbuild.stdout),
        String::from_utf8_lossy(&wbuild.stderr)
    );
    let wasm_bytes = std::fs::read(&wasm_out).expect("read frontend.wasm");
    assert!(wasm_bytes.starts_with(b"\0asm\x01\x00\x00\x00"));
    assert!(
        wasm_bytes.len() < 8192,
        "full-stack reactive DOM WASM should be <8 KiB, got {} bytes",
        wasm_bytes.len()
    );

    // 3. Compile single-binary full-stack server (`embed_wasm(".../frontend.tek")`)
    let server = workspace_root().join("examples/56_fullstack_wasm_webapp/server.tek");
    let srv_bin = dir.path().join("fullstack_srv");
    let sbuild = tektite_cmd()
        .args([
            "build",
            "--release",
            server.to_str().unwrap(),
            "-o",
            srv_bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build fullstack server");
    assert!(
        sbuild.status.success(),
        "fullstack server build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&sbuild.stdout),
        String::from_utf8_lossy(&sbuild.stderr)
    );
    let srv_size = std::fs::metadata(&srv_bin).expect("stat srv").len();
    let max_srv_size: u64 = if cfg!(target_os = "macos") {
        1_650_000
    } else {
        1_300_000
    };
    assert!(
        srv_size < max_srv_size,
        "single-binary full-stack WASM server (with derive(Cli)) should be <{} bytes, got {srv_size} bytes",
        max_srv_size
    );

    // Verify auto-generated clap-grade --help flags
    let help = Command::new(&srv_bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success(), "--help should exit 0");
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("--host")
            && help_out.contains("--port")
            && help_out.contains("--max-requests")
    );

    // Pick a free ephemeral port
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().expect("local_addr").port();
    drop(probe);

    let mut child = Command::new(&srv_bin)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "-n",
            "8",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn fullstack server");

    let addr = format!("127.0.0.1:{port}");
    let http_req = |raw_req: &str| -> Vec<u8> {
        let mut last_err = String::new();
        for _ in 0..40 {
            match TcpStream::connect(&addr) {
                Ok(mut s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    s.write_all(raw_req.as_bytes()).expect("write req");
                    let mut buf = Vec::new();
                    let _ = s.read_to_end(&mut buf);
                    return buf;
                }
                Err(e) => {
                    last_err = e.to_string();
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        panic!("failed connecting to {addr}: {last_err}");
    };

    // (a) GET / returns HTML with WASM bootstrap loader
    let r_home = http_req("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let s_home = String::from_utf8_lossy(&r_home);
    assert!(
        s_home.starts_with("HTTP/1.1 200")
            && s_home.contains("Tektite Full-Stack WASM")
            && s_home.contains("/boot.js")
            && s_home.contains("script-src 'self' 'wasm-unsafe-eval'")
            && s_home.contains("X-Content-Type-Options: nosniff"),
        "unexpected GET / response:\n{s_home}"
    );
    let r_boot = http_req("GET /boot.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let s_boot = String::from_utf8_lossy(&r_boot);
    assert!(
        s_boot.starts_with("HTTP/1.1 200")
            && s_boot.contains("application/javascript")
            && s_boot.contains("/app.wasm")
            && s_boot.contains("X-CSRF-Token"),
        "unexpected GET /boot.js response:\n{s_boot}"
    );

    // (b) GET /app.wasm returns raw valid WebAssembly binary
    let r_wasm = http_req("GET /app.wasm HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let split = r_wasm
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let wasm_hdrs = String::from_utf8_lossy(&r_wasm[..split]);
    let wasm_body = &r_wasm[split + 4..];
    assert!(
        wasm_hdrs.starts_with("HTTP/1.1 200") && wasm_hdrs.contains("application/wasm"),
        "unexpected GET /app.wasm headers:\n{wasm_hdrs}"
    );
    assert!(
        wasm_body.starts_with(b"\0asm\x01\x00\x00\x00"),
        "GET /app.wasm body must be a valid WASM binary, got {} bytes",
        wasm_body.len()
    );

    // (c) GET /app.wasm with Accept-Encoding: br serves pre-compressed Brotli-11 from .rodata
    let r_br = http_req(
        "GET /app.wasm HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
    );
    let br_split = r_br
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("br header separator");
    let br_hdrs = String::from_utf8_lossy(&r_br[..br_split]);
    let br_body = &r_br[br_split + 4..];
    assert!(
        br_hdrs.contains("Content-Encoding: br") && br_body.len() < wasm_body.len(),
        "expected smaller Brotli-11 /app.wasm response:\n{br_hdrs}\nbr={} vs raw={}",
        br_body.len(),
        wasm_body.len()
    );

    // (d) GET /api/status & POST /api/ping hit live `.tek` backend state
    let r_st = http_req("GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let s_st = String::from_utf8_lossy(&r_st);
    assert!(
        s_st.contains("\"pings\":0"),
        "expected pings=0 on GET /api/status, got:\n{s_st}"
    );
    let r_ping = http_req(
        "POST /api/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 7\r\nConnection: close\r\n\r\ncount=2",
    );
    let s_ping = String::from_utf8_lossy(&r_ping);
    assert!(
        s_ping.contains("\"pings\":1"),
        "expected pings=1 on POST /api/ping, got:\n{s_ping}"
    );

    // (e) Real browser Keep-Alive reuse: 2 sequential requests on the same TCP connection
    let mut ka_sock = TcpStream::connect(&addr).expect("connect keep-alive");
    let _ = ka_sock.set_read_timeout(Some(Duration::from_secs(2)));
    ka_sock
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .expect("write ka req 1");
    let mut ka_buf = [0u8; 8192];
    let n1 = ka_sock.read(&mut ka_buf).expect("read ka resp 1");
    let s1 = String::from_utf8_lossy(&ka_buf[..n1]);
    assert!(
        s1.starts_with("HTTP/1.1 200") && s1.contains("Connection: keep-alive"),
        "expected keep-alive response 1, got:\n{s1}"
    );
    ka_sock
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write ka req 2");
    let mut ka_buf2 = Vec::new();
    let _ = ka_sock.read_to_end(&mut ka_buf2);
    let s2 = String::from_utf8_lossy(&ka_buf2);
    assert!(
        s2.starts_with("HTTP/1.1 200") && s2.contains("\"pings\":1"),
        "expected reused keep-alive socket to serve GET /api/status, got:\n{s2}"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn example_57_fullstack_auth_rbac_csrf_idempotent_offline_sync() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    use tempfile::TempDir;

    let dir = workspace_root().join("examples/57_fullstack_auth_offline_wasm");
    let frontend = dir.join("frontend.tek");
    let server = dir.join("server.tek");

    // 1. Headless unit test of offline-first XSS + AuthZ UI logic (<5ms, zero browser)
    let ftest = tektite_cmd()
        .args(["test", frontend.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test 57/frontend.tek");
    assert!(
        ftest.status.success(),
        "57 frontend headless test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ftest.stdout),
        String::from_utf8_lossy(&ftest.stderr)
    );

    // 2. Build single-binary server with compile-time `embed_wasm(".../57.../frontend.tek")`
    let tmp = TempDir::new().expect("tempdir");
    let srv_bin = tmp.path().join("auth-webapp");
    let sbuild = tektite_cmd()
        .args([
            "build",
            "--release",
            server.to_str().unwrap(),
            "-o",
            srv_bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build 57 auth server");
    assert!(
        sbuild.status.success(),
        "57 auth server build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&sbuild.stdout),
        String::from_utf8_lossy(&sbuild.stderr)
    );

    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().expect("local_addr").port();
    drop(probe);

    let mut child = Command::new(&srv_bin)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "-n",
            "28",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn 57 auth server");

    let addr = format!("127.0.0.1:{port}");
    let http_req = |raw_req: &str| -> String {
        let mut last_err = String::new();
        for _ in 0..40 {
            match TcpStream::connect(&addr) {
                Ok(mut s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    s.write_all(raw_req.as_bytes()).expect("write req");
                    let mut buf = Vec::new();
                    let _ = s.read_to_end(&mut buf);
                    return String::from_utf8_lossy(&buf).into_owned();
                }
                Err(e) => {
                    last_err = e.to_string();
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        panic!("failed connecting to {addr}: {last_err}");
    };
    let extract_cookie = |resp: &str| -> String {
        for line in resp.lines() {
            if let Some(rest) = line.strip_prefix("Set-Cookie: ")
                && let Some(pair) = rest.split(';').next()
            {
                return pair.trim().to_string();
            }
        }
        panic!("missing Set-Cookie header in:\n{resp}");
    };
    let extract_body = |resp: &str| -> String {
        resp.split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default()
    };

    // (1) Strict CSP + external /boot.js + zero-FFI fast-path /boot.js & Brotli /app.wasm
    let r_home = http_req("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(
        r_home.starts_with("HTTP/1.1 200")
            && r_home.contains("script-src 'self' 'wasm-unsafe-eval'")
            && r_home.contains("<script src=\"/boot.js\" defer></script>")
            && r_home.contains("meta name=\"csrf-token\"")
            && r_home.contains("Cache-Control: no-store")
            && r_home.contains("Cross-Origin-Opener-Policy: same-origin"),
        "unexpected GET /:\n{r_home}"
    );
    let r_boot = http_req("GET /boot.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(
        r_boot.starts_with("HTTP/1.1 200") && r_boot.contains("X-Idempotency-Key"),
        "fast-path /boot.js failed:\n{r_boot}"
    );
    let r_wasm = http_req(
        "GET /app.wasm HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_wasm.starts_with("HTTP/1.1 200")
            && r_wasm.contains("application/wasm")
            && r_wasm.contains("Content-Encoding: br"),
        "fast-path Brotli /app.wasm failed:\n{r_wasm}"
    );

    // (2) Unauthenticated GET /api/notes -> 401
    let r_unauth =
        http_req("GET /api/notes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(
        r_unauth.starts_with("HTTP/1.1 401"),
        "expected 401:\n{r_unauth}"
    );

    // (3) Bad password -> 401
    let bad_body = "username=alice&password=wrong";
    let r_bad = http_req(&format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
        bad_body.len()
    ));
    assert!(
        r_bad.starts_with("HTTP/1.1 401"),
        "expected 401 on bad pw:\n{r_bad}"
    );

    // (4) Login as alice (user role) -> sets HttpOnly SameSite=Lax JWT cookie
    let alice_login = "username=alice&password=alice123";
    let r_alice = http_req(&format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{alice_login}",
        alice_login.len()
    ));
    assert!(
        r_alice.starts_with("HTTP/1.1 200")
            && r_alice.contains("HttpOnly")
            && r_alice.contains("SameSite=Lax"),
        "expected 200 + HttpOnly cookie:\n{r_alice}"
    );
    let alice_cookie = extract_cookie(&r_alice);

    // (5) Fetch CSRF token for alice's session
    let r_csrf = http_req(&format!(
        "GET /api/csrf HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_csrf.starts_with("HTTP/1.1 200"),
        "expected 200 csrf:\n{r_csrf}"
    );
    let alice_csrf = extract_body(&r_csrf);
    assert!(!alice_csrf.is_empty());

    // (6) POST /api/notes WITHOUT X-CSRF-Token -> 403 Forbidden
    let note_body = "text=Buy+milk";
    let r_nocsrf = http_req(&format!(
        "POST /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{note_body}",
        note_body.len()
    ));
    assert!(
        r_nocsrf.starts_with("HTTP/1.1 403"),
        "expected 403 missing csrf:\n{r_nocsrf}"
    );

    // (7) alice GET /api/notes sees ONLY alice's seeded notes (n1, n2) and NEVER bob's (n3, n4)!
    let r_alice_list = http_req(&format!(
        "GET /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_alice_list.starts_with("HTTP/1.1 200")
            && r_alice_list.contains("\"owner\":\"alice\"")
            && !r_alice_list.contains("\"owner\":\"bob\""),
        "alice must only see alice's notes, got:\n{r_alice_list}"
    );

    // (7b) POST /api/notes WITH valid CSRF + X-Idempotency-Key + percent-encoded `&`/`=`/`+` -> 200 JSON
    let enc_note = "id=n10&text=C%2B%2B%20%26%20a%3D1";
    let r_note1 = http_req(&format!(
        "POST /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nX-Idempotency-Key: clientA-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{enc_note}",
        enc_note.len()
    ));
    assert!(
        r_note1.starts_with("HTTP/1.1 200")
            && r_note1.contains("\"owner\":\"alice\"")
            && r_note1.contains("\"text\":\"C++ & a=1\"")
            && r_note1.contains("\"count\":5"),
        "expected decoded JSON note with &, =, + preserved:\n{r_note1}"
    );

    // (8) Spotty-network retry with SAME X-Idempotency-Key -> 200 & count stays 5!
    let r_note_dup = http_req(&format!(
        "POST /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nX-Idempotency-Key: clientA-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{enc_note}",
        enc_note.len()
    ));
    assert!(
        r_note_dup.starts_with("HTTP/1.1 200") && r_note_dup.contains("\"count\":5"),
        "idempotency key must keep count=5 without duplicating:\n{r_note_dup}"
    );

    // (8a) Own-note Edit, Toggle & Delete CRUD endpoints (CSRF-protected!)
    let edit_own = "id=n10&text=Updated+by+alice";
    let r_edit_own = http_req(&format!(
        "POST /api/notes/edit HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{edit_own}",
        edit_own.len()
    ));
    assert!(
        r_edit_own.starts_with("HTTP/1.1 200") && r_edit_own.contains("Updated by alice"),
        "expected own note edit 200:\n{r_edit_own}"
    );
    let id_body = "id=n10";
    let r_tog = http_req(&format!(
        "POST /api/notes/toggle HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{id_body}",
        id_body.len()
    ));
    assert!(
        r_tog.starts_with("HTTP/1.1 200") && r_tog.contains("\"done\":\"1\""),
        "expected toggled done=1:\n{r_tog}"
    );
    let r_del = http_req(&format!(
        "POST /api/notes/delete HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{id_body}",
        id_body.len()
    ));
    assert!(
        r_del.starts_with("HTTP/1.1 200")
            && r_del.contains("\"deleted\":\"1\"")
            && r_del.contains("\"count\":4"),
        "expected deleted=1 count=4:\n{r_del}"
    );

    // (8b) Cross-user AuthZ isolation: alice CANNOT edit or delete bob's note n3 -> 403 Forbidden!
    let edit_bob = "id=n3&text=Hacked+by+alice";
    let r_edit_bob = http_req(&format!(
        "POST /api/notes/edit HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{edit_bob}",
        edit_bob.len()
    ));
    assert!(
        r_edit_bob.starts_with("HTTP/1.1 403"),
        "alice must get 403 trying to edit bob's note:\n{r_edit_bob}"
    );
    let del_bob = "id=n3";
    let r_del_bob = http_req(&format!(
        "POST /api/notes/delete HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{del_bob}",
        del_bob.len()
    ));
    assert!(
        r_del_bob.starts_with("HTTP/1.1 403"),
        "alice must get 403 trying to delete bob's note:\n{r_del_bob}"
    );

    // (8c) Oversized note (>512 bytes) -> 413 Payload Too Large!
    let huge = format!("text={}", "A".repeat(600));
    let r_huge = http_req(&format!(
        "POST /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge}",
        huge.len()
    ));
    assert!(
        r_huge.starts_with("HTTP/1.1 413"),
        "expected 413 on oversized note:\n{r_huge}"
    );

    // (9) RBAC check: alice (role=user) calling /api/admin/purge -> 403 Forbidden!
    let r_forbid = http_req(&format!(
        "POST /api/admin/purge HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_forbid.starts_with("HTTP/1.1 403") && r_forbid.contains("admin role required"),
        "expected 403 RBAC denial for alice:\n{r_forbid}"
    );

    // (10) Logout revokes alice's session jti
    let r_logout = http_req(&format!(
        "POST /api/logout HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_logout.starts_with("HTTP/1.1 200"),
        "expected 200 logout:\n{r_logout}"
    );

    // (11) Replaying revoked alice cookie -> 401 Unauthorized!
    let r_revoked = http_req(&format!(
        "GET /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {alice_cookie}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_revoked.starts_with("HTTP/1.1 401"),
        "revoked session cookie must be rejected with 401:\n{r_revoked}"
    );

    // (12-17) Login as bob (sees ONLY bob), then admin (sees BOTH alice & bob + edits alice + deletes bob + purges!)
    let bob_login = "username=bob&password=bob123";
    let r_bob = http_req(&format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bob_login}",
        bob_login.len()
    ));
    assert!(
        r_bob.starts_with("HTTP/1.1 200"),
        "bob login failed:\n{r_bob}"
    );
    let bob_cookie = extract_cookie(&r_bob);
    let r_bob_list = http_req(&format!(
        "GET /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {bob_cookie}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_bob_list.starts_with("HTTP/1.1 200")
            && r_bob_list.contains("\"owner\":\"bob\"")
            && !r_bob_list.contains("\"owner\":\"alice\""),
        "bob must only see bob's notes:\n{r_bob_list}"
    );

    let admin_login = "username=admin&password=admin123";
    let r_admin = http_req(&format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_login}",
        admin_login.len()
    ));
    assert!(
        r_admin.starts_with("HTTP/1.1 200"),
        "admin login failed:\n{r_admin}"
    );
    let admin_cookie = extract_cookie(&r_admin);
    let r_acsrf = http_req(&format!(
        "GET /api/csrf HTTP/1.1\r\nHost: localhost\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"
    ));
    let admin_csrf = extract_body(&r_acsrf);

    let r_admin_list = http_req(&format!(
        "GET /api/notes HTTP/1.1\r\nHost: localhost\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_admin_list.starts_with("HTTP/1.1 200")
            && r_admin_list.contains("\"owner\":\"alice\"")
            && r_admin_list.contains("\"owner\":\"bob\""),
        "admin must see BOTH alice and bob's notes:\n{r_admin_list}"
    );

    let admin_edit_alice = "id=n1&text=Edited+by+admin";
    let r_admin_edit = http_req(&format!(
        "POST /api/notes/edit HTTP/1.1\r\nHost: localhost\r\nCookie: {admin_cookie}\r\nX-CSRF-Token: {admin_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_edit_alice}",
        admin_edit_alice.len()
    ));
    assert!(
        r_admin_edit.starts_with("HTTP/1.1 200")
            && r_admin_edit.contains("\"owner\":\"alice\"")
            && r_admin_edit.contains("Edited by admin"),
        "admin must be allowed to edit alice's note:\n{r_admin_edit}"
    );

    let admin_del_bob = "id=n3";
    let r_admin_del = http_req(&format!(
        "POST /api/notes/delete HTTP/1.1\r\nHost: localhost\r\nCookie: {admin_cookie}\r\nX-CSRF-Token: {admin_csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_del_bob}",
        admin_del_bob.len()
    ));
    assert!(
        r_admin_del.starts_with("HTTP/1.1 200") && r_admin_del.contains("\"deleted\":\"1\""),
        "admin must be allowed to delete bob's note:\n{r_admin_del}"
    );

    let r_purge = http_req(&format!(
        "POST /api/admin/purge HTTP/1.1\r\nHost: localhost\r\nCookie: {admin_cookie}\r\nX-CSRF-Token: {admin_csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_purge.starts_with("HTTP/1.1 200") && r_purge.contains("purged"),
        "expected 200 admin purge:\n{r_purge}"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn example_58_wasm_component_studio_builds_serves_and_tests_headless() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    use tempfile::TempDir;

    let dir = workspace_root().join("examples/58_wasm_component_kitchen_sink");
    let frontend = dir.join("frontend.tek");
    let server = dir.join("server.tek");

    // 1. Headless unit test of Component Studio WASM logic (<5ms)
    let ftest = tektite_cmd()
        .args(["test", frontend.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test 58/frontend.tek");
    assert!(
        ftest.status.success(),
        "58 studio frontend headless test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ftest.stdout),
        String::from_utf8_lossy(&ftest.stderr)
    );

    // 2. Build single-binary studio server
    let tmp = TempDir::new().expect("tempdir");
    let srv_bin = tmp.path().join("tek-studio");
    let sbuild = tektite_cmd()
        .args([
            "build",
            "--release",
            server.to_str().unwrap(),
            "-o",
            srv_bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build 58 studio server");
    assert!(
        sbuild.status.success(),
        "58 studio server build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&sbuild.stdout),
        String::from_utf8_lossy(&sbuild.stderr)
    );

    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().expect("local_addr").port();
    drop(probe);

    let mut child = Command::new(&srv_bin)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "-n",
            "5",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn 58 studio server");

    let addr = format!("127.0.0.1:{port}");
    let http_req = |raw_req: &str| -> String {
        let mut last_err = String::new();
        for _ in 0..40 {
            match TcpStream::connect(&addr) {
                Ok(mut s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    s.write_all(raw_req.as_bytes()).expect("write req");
                    let mut buf = Vec::new();
                    let _ = s.read_to_end(&mut buf);
                    return String::from_utf8_lossy(&buf).into_owned();
                }
                Err(e) => {
                    last_err = e.to_string();
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        panic!("failed connecting to {addr}: {last_err}");
    };

    let r_home = http_req("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(
        r_home.starts_with("HTTP/1.1 200")
            && r_home.contains("style-src 'self'")
            && r_home.contains("Tektite WASM Component Studio")
            && r_home.contains("/ui.css"),
        "unexpected studio GET /:\n{r_home}"
    );
    let r_seed =
        http_req("GET /api/seed1k HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(
        r_seed.starts_with("HTTP/1.1 200") && r_seed.contains("worker-node-1000"),
        "unexpected GET /api/seed1k:\n{}",
        &r_seed[..r_seed.len().min(300)]
    );
    let r_wasm = http_req(
        "GET /app.wasm HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_wasm.starts_with("HTTP/1.1 200")
            && r_wasm.contains("application/wasm")
            && r_wasm.contains("Content-Encoding: br"),
        "unexpected studio /app.wasm:\n{r_wasm}"
    );
    let r_css = http_req(
        "GET /ui.css HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_css.starts_with("HTTP/1.1 200")
            && r_css.contains("text/css")
            && r_css.contains("Content-Encoding: gzip")
            && r_css.contains("Vary: Accept-Encoding"),
        "unexpected studio /ui.css gzip:\n{}",
        &r_css[..r_css.len().min(300)]
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn example_59_native_gui_studio_jit_and_aot() {
    let example = workspace_root().join("examples/59_native_gui_studio.tek");
    let test_out = tektite_cmd()
        .args(["test", example.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test 59");
    assert!(
        test_out.status.success(),
        "tektite test 59 failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join("native_gui_studio");
    let build = tektite_cmd()
        .args([
            "build",
            "--release",
            example.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build 59 aot");
    assert!(
        build.status.success(),
        "tektite build --release 59 failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let bin_size = std::fs::metadata(&bin).expect("metadata").len();
    assert!(
        bin_size < 1_000_000,
        "expected stripped native GUI Studio binary < 1 MB, got {bin_size} bytes"
    );

    let run = Command::new(&bin).output().expect("run 59 aot");
    assert!(
        run.status.success(),
        "59 aot run failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("native gui studio ok"),
        "unexpected 59 stdout:\n{stdout}"
    );
}

#[test]
fn tektite_new_wasm_app_and_native_gui_templates_build_and_test() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. `--template wasm-app`
    let wasm_dir = dir.path().join("my_wasm_app");
    let new_w = tektite_cmd()
        .args(["new", wasm_dir.to_str().unwrap(), "--template", "wasm-app"])
        .current_dir(workspace_root())
        .output()
        .expect("tektite new wasm-app");
    assert!(
        new_w.status.success(),
        "tektite new wasm-app failed: {}",
        String::from_utf8_lossy(&new_w.stderr)
    );
    let test_w = tektite_cmd()
        .args(["test", wasm_dir.join("src/frontend.tek").to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test wasm-app frontend");
    assert!(
        test_w.status.success(),
        "wasm-app frontend test failed:\n{}\n{}",
        String::from_utf8_lossy(&test_w.stdout),
        String::from_utf8_lossy(&test_w.stderr)
    );
    let wasm_bin = dir.path().join("my_wasm_app_bin");
    let build_w = tektite_cmd()
        .args([
            "build",
            "--release",
            "src/main.tek",
            "-o",
            wasm_bin.to_str().unwrap(),
        ])
        .current_dir(&wasm_dir)
        .env("TEKTITE_STD_DIR", workspace_root().join("std"))
        .output()
        .expect("tektite build wasm-app");
    assert!(
        build_w.status.success(),
        "wasm-app build failed:\n{}\n{}",
        String::from_utf8_lossy(&build_w.stdout),
        String::from_utf8_lossy(&build_w.stderr)
    );
    let help_w = Command::new(&wasm_bin)
        .arg("--help")
        .output()
        .expect("run wasm-app --help");
    assert!(help_w.status.success(), "wasm-app --help should exit 0");
    let help_w_out = String::from_utf8_lossy(&help_w.stdout);
    assert!(
        help_w_out.contains("--host")
            && help_w_out.contains("--port")
            && help_w_out.contains("--max-requests"),
        "expected WasmAppArgs --help output, got:\n{help_w_out}"
    );

    // 2. `--template native-gui`
    let gui_dir = dir.path().join("my_gui_app");
    let new_g = tektite_cmd()
        .args(["new", gui_dir.to_str().unwrap(), "--template", "native-gui"])
        .current_dir(workspace_root())
        .output()
        .expect("tektite new native-gui");
    assert!(
        new_g.status.success(),
        "tektite new native-gui failed: {}",
        String::from_utf8_lossy(&new_g.stderr)
    );
    let test_g = tektite_cmd()
        .args(["test", gui_dir.join("src/main.tek").to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test native-gui");
    assert!(
        test_g.status.success(),
        "native-gui test failed:\n{}\n{}",
        String::from_utf8_lossy(&test_g.stdout),
        String::from_utf8_lossy(&test_g.stderr)
    );
    let gui_bin = dir.path().join("my_gui_app_bin");
    let build_g = tektite_cmd()
        .args([
            "build",
            "--release",
            gui_dir.join("src/main.tek").to_str().unwrap(),
            "-o",
            gui_bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("tektite build native-gui");
    assert!(
        build_g.status.success(),
        "native-gui build failed:\n{}\n{}",
        String::from_utf8_lossy(&build_g.stdout),
        String::from_utf8_lossy(&build_g.stderr)
    );
    let run_g = Command::new(&gui_bin).output().expect("run native-gui");
    assert!(
        run_g.status.success()
            && String::from_utf8_lossy(&run_g.stdout).contains("my_gui_app native gui ok"),
        "native-gui run failed: {}",
        String::from_utf8_lossy(&run_g.stdout)
    );

    // 3. Static zero-backend `--target wasm-site` bundle (GitHub Pages / S3 / static hosting)
    let site_dir = dir.path().join("static_site");
    let build_site = tektite_cmd()
        .args([
            "build",
            "--target",
            "wasm-site",
            wasm_dir.join("src/frontend.tek").to_str().unwrap(),
            "-o",
            site_dir.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("tektite build --target wasm-site");
    assert!(
        build_site.status.success(),
        "wasm-site build failed:\n{}\n{}",
        String::from_utf8_lossy(&build_site.stdout),
        String::from_utf8_lossy(&build_site.stderr)
    );
    for fname in ["app.wasm", "boot.js", "ui.css", "favicon.svg", "index.html"] {
        assert!(
            site_dir.join(fname).exists(),
            "missing static wasm-site artifact `{fname}`"
        );
    }
    let wasm_hdr = std::fs::read(site_dir.join("app.wasm")).expect("read app.wasm");
    assert!(wasm_hdr.starts_with(b"\0asm"), "invalid wasm header");
    let boot_js = std::fs::read_to_string(site_dir.join("boot.js")).expect("read boot.js");
    assert!(
        boot_js.contains("./app.wasm"),
        "expected relative ./app.wasm in boot.js"
    );
}

#[test]
fn wasm_size_perf_bytecode_and_github_pages_drift_guards() {
    use tektite_runtime::core::dom_core;
    use tektite_runtime::core::toolbox_archive::gzip_compress;

    let root = workspace_root();
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Strict WASM binary size & structural export budgets across Examples 55, 56, 57, 58
    let wasm_cases: &[(&str, usize)] = &[
        ("examples/55_wasm_compute_module.tek", 2_048),
        ("examples/56_fullstack_wasm_webapp/frontend.tek", 10_000),
        (
            "examples/57_fullstack_auth_offline_wasm/frontend.tek",
            100_000,
        ),
        (
            "examples/58_wasm_component_kitchen_sink/frontend.tek",
            220_000,
        ),
    ];
    let mut studio_wasm_bytes = Vec::new();
    for &(rel, max_bytes) in wasm_cases {
        let out_wasm = dir.path().join(format!("{}.wasm", rel.replace('/', "_")));
        let b = tektite_cmd()
            .args([
                "build",
                "--target",
                "wasm32-wasip2",
                root.join(rel).to_str().unwrap(),
                "-o",
                out_wasm.to_str().unwrap(),
            ])
            .current_dir(&root)
            .output()
            .expect("wasm build");
        assert!(
            b.status.success(),
            "wasm build failed for {rel}:\n{}",
            String::from_utf8_lossy(&b.stderr)
        );
        let bytes = std::fs::read(&out_wasm).expect("read wasm");
        assert!(
            bytes.starts_with(b"\0asm\x01\0\0\0"),
            "{rel}: bad wasm magic"
        );
        assert!(
            bytes.len() <= max_bytes,
            "{rel}: wasm size {} exceeded ceiling {max_bytes}",
            bytes.len()
        );
        if rel.contains("56_") || rel.contains("57_") || rel.contains("58_") {
            // Verify mandatory zero-leak arena & linear memory exports exist in bytecode
            for exp in [
                "memory",
                "__tk_alloc",
                "__tk_arena_mark",
                "__tk_arena_reset",
            ] {
                assert!(
                    bytes.windows(exp.len()).any(|w| w == exp.as_bytes()),
                    "{rel}: missing required WASM export `{exp}`"
                );
            }
        }
        if rel.contains("58_") {
            let gz = gzip_compress(&bytes);
            assert!(
                gz.len() <= 115_000,
                "58 studio app.wasm gzipped size {} exceeded 115 KB budget",
                gz.len()
            );
            studio_wasm_bytes = bytes;
        }
    }

    // 2. Wire size budgets for shared UI CSS & boot.js loader
    let css_gz = gzip_compress(dom_core::dom_ui_css().as_bytes());
    let boot_gz = gzip_compress(dom_core::dom_boot_js("./app.wasm").as_bytes());
    assert!(
        css_gz.len() <= 28_000,
        "ui.css gzipped {} exceeded 28 KB budget",
        css_gz.len()
    );
    assert!(
        boot_gz.len() <= 18_500,
        "boot.js gzipped {} exceeded 18.5 KB budget",
        boot_gz.len()
    );

    // 3. GitHub Pages `docs/public/studio/` anti-drift parity check
    let gh_studio = root.join("docs/public/studio");
    let gh_wasm =
        std::fs::read(gh_studio.join("app.wasm")).expect("read docs/public/studio/app.wasm");
    assert_eq!(
        gh_wasm, studio_wasm_bytes,
        "docs/public/studio/app.wasm is out of sync with examples/58/frontend.tek — re-export via `tektite build --target wasm-site`"
    );
    let gh_boot = std::fs::read_to_string(gh_studio.join("boot.js")).expect("read studio boot.js");
    assert_eq!(
        gh_boot,
        dom_core::dom_boot_js("./app.wasm"),
        "docs/public/studio/boot.js drifted from dom_boot_js(\"./app.wasm\")"
    );
    let gh_css = std::fs::read_to_string(gh_studio.join("ui.css")).expect("read studio ui.css");
    assert_eq!(
        gh_css,
        dom_core::dom_ui_css(),
        "docs/public/studio/ui.css drifted from dom_ui_css()"
    );
    let gh_html =
        std::fs::read_to_string(gh_studio.join("index.html")).expect("read studio index.html");
    assert!(
        gh_html.contains("script-src 'self' 'wasm-unsafe-eval'")
            && gh_html.contains("style-src 'self'")
            && gh_html.contains("./ui.css")
            && gh_html.contains("./boot.js"),
        "docs/public/studio/index.html missing strict CSP or relative asset links"
    );
    let gh_seed =
        std::fs::read_to_string(gh_studio.join("seed1k.json")).expect("read studio seed1k.json");
    assert!(
        gh_seed.contains("worker-node-1000"),
        "seed1k.json missing 1,000th row"
    );

    // 4. 1,000-row DataGrid perf ceiling + Query DSL + adversarial regex & XSS safety
    dom_core::dom_reset();
    let t0 = std::time::Instant::now();
    assert_eq!(dom_core::dom_store_load_json("_svcs", &gh_seed), 1000);
    assert_eq!(dom_core::dom_store_sort("_svcs", "p95", 1), 1000);
    let hits = dom_core::dom_store_filter("_svcs", "service ~= \"worker-node-5\" p95 > 500", "");
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        hits > 0 && hits < 1000,
        "unexpected Query DSL hit count: {hits}"
    );
    assert!(
        elapsed_ms < 250,
        "1,000-row hydrate + numeric sort + Query DSL filter regressed to {elapsed_ms} ms"
    );
    // Adversarial unclosed regex must fall back gracefully without panicking
    let _ = dom_core::dom_store_filter("_svcs", "service ~= \"[unclosed\"", "");
    // XSS escaping must neutralize script & event-handler payloads
    let esc = dom_core::dom_escape_html("<img src=x onerror=\"alert('xss')\">");
    assert!(!esc.contains('<') && !esc.contains('"') && esc.contains("&lt;img"));
}

#[test]
fn webauthn_passkeys_p256_wasm_jit_and_aot_e2e() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Pure .tek WASM frontend calling dom::webauthn_supported / create / get
    let fe_src = dir.path().join("passkey_fe.tek");
    std::fs::write(
        &fe_src,
        r##"
import std::dom

pub fn mount() -> i64 {
    if dom::webauthn_supported() == 1 {
        let _ = dom::set_text("#pk-status", "passkeys-ready")
    }
    return 0
}

pub fn start_register() -> i64 {
    let opts = "{\"challenge\":\"AQIDBA\",\"rp\":{\"id\":\"localhost\",\"name\":\"Tektite\"},\"user\":{\"id\":\"dXNlci0x\",\"name\":\"alice\",\"displayName\":\"Alice\"},\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7}]}"
    return dom::webauthn_create(opts, "on_registered")
}

pub fn start_login() -> i64 {
    let opts = "{\"challenge\":\"AQIDBA\",\"rpId\":\"localhost\",\"userVerification\":\"preferred\"}"
    return dom::webauthn_get(opts, "on_logged_in")
}

pub fn on_registered(resp_json: Str) -> i64 {
    let _ = dom::set_text("#pk-status", resp_json)
    return 0
}

pub fn on_logged_in(resp_json: Str) -> i64 {
    let _ = dom::set_text("#pk-status", resp_json)
    return 0
}

test "headless passkey frontend invokes webauthn create and get" {
    let _ = dom::reset()
    let _ = mount()
    assert_str_eq(dom::get_text("#pk-status"), "passkeys-ready")
    assert_eq(start_register(), 1)
    assert_eq(start_login(), 1)
}
"##,
    )
    .expect("write fe");

    let fe_test = tektite_cmd()
        .args(["test", fe_src.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test fe");
    assert!(
        fe_test.status.success(),
        "passkey frontend test failed:\n{}\n{}",
        String::from_utf8_lossy(&fe_test.stdout),
        String::from_utf8_lossy(&fe_test.stderr)
    );

    let fe_wasm = dir.path().join("passkey_fe.wasm");
    let fe_build = tektite_cmd()
        .args([
            "build",
            "--target",
            "wasm32-wasip2",
            fe_src.to_str().unwrap(),
            "-o",
            fe_wasm.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build wasm");
    assert!(
        fe_build.status.success(),
        "passkey WASM build failed:\n{}\n{}",
        String::from_utf8_lossy(&fe_build.stdout),
        String::from_utf8_lossy(&fe_build.stderr)
    );
    let wasm_bytes = std::fs::read(&fe_wasm).expect("read wasm");
    assert_eq!(&wasm_bytes[..4], b"\0asm");
    let wasm_ascii = String::from_utf8_lossy(&wasm_bytes);
    assert!(wasm_ascii.contains("dom_webauthn_supported"));
    assert!(wasm_ascii.contains("dom_webauthn_create"));
    assert!(wasm_ascii.contains("dom_webauthn_get"));

    // 2. Pure .tek backend verifying P-256 (ES256, RFC 6979 vector) & WebAuthn challenge/assert in JIT + C11 AOT!
    let srv_src = dir.path().join("passkey_srv.tek");
    std::fs::write(
        &srv_src,
        r#"
import std::crypto
import std::auth

fn hex_nibble(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    return 0
}

fn push_hex(b: i64, h: Str) -> i64 {
    let n = str_len(h)
    var i: i64 = 0
    while i + 1 < n {
        let hi = hex_nibble(str_byte_at(h, i))
        let lo = hex_nibble(str_byte_at(h, i + 1))
        let _ = buf_push(b, hi * 16 + lo)
        i = i + 2
    }
    return 0
}

fn check_p256_rfc6979() -> i64 {
    let pk = buf_new(65)
    let _ = push_hex(pk, "0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
    let msg = buf_from_str("sample")
    let bad_msg = buf_from_str("Sample")
    let sig = buf_new(80)
    let _ = push_hex(sig, "3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716022100F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
    let ok = crypto::p256_verify_buf(pk, msg, sig)
    let bad = crypto::p256_verify_buf(pk, bad_msg, sig)
    let _ = buf_free(pk)
    let _ = buf_free(msg)
    let _ = buf_free(bad_msg)
    let _ = buf_free(sig)
    if ok == 1 && bad == 0 { return 1 }
    return 0
}

pub fn main() -> i64 {
    let ch = auth::webauthn_challenge()
    let p256_ok = check_p256_rfc6979()
    let bad_reg = auth::webauthn_verify_register("{}", ch, "https://localhost", "localhost")
    let bad_assert = auth::webauthn_verify_assert("{}", ch, "https://localhost", "localhost", "AAAA", -7, 0)
    if str_len(ch) >= 40 && p256_ok == 1 && str_len(bad_reg) == 0 && bad_assert == -1 {
        let _ = stdout_write("passkey-p256-ok\n")
        return 0
    }
    let _ = stdout_write("passkey-p256-fail\n")
    return 1
}

test "p256 and webauthn challenge/reject work in JIT" {
    assert_eq(check_p256_rfc6979(), 1)
    let ch = auth::webauthn_challenge()
    assert_eq(str_len(ch) >= 40, true)
    assert_eq(auth::webauthn_verify_assert("{}", ch, "https://localhost", "localhost", "AAAA", -7, 0), -1)
}
"#,
    )
    .expect("write srv");

    let srv_test = tektite_cmd()
        .args(["test", srv_src.to_str().unwrap()])
        .current_dir(workspace_root())
        .output()
        .expect("tektite test srv");
    assert!(
        srv_test.status.success(),
        "passkey server JIT test failed:\n{}\n{}",
        String::from_utf8_lossy(&srv_test.stdout),
        String::from_utf8_lossy(&srv_test.stderr)
    );

    let srv_bin = dir.path().join("passkey_srv");
    let srv_build = tektite_cmd()
        .args([
            "build",
            "--release",
            srv_src.to_str().unwrap(),
            "-o",
            srv_bin.to_str().unwrap(),
        ])
        .current_dir(workspace_root())
        .output()
        .expect("build srv");
    assert!(
        srv_build.status.success(),
        "passkey server C11 AOT build failed:\n{}\n{}",
        String::from_utf8_lossy(&srv_build.stdout),
        String::from_utf8_lossy(&srv_build.stderr)
    );
    let srv_run = Command::new(&srv_bin).output().expect("run srv");
    assert!(
        srv_run.status.success()
            && String::from_utf8_lossy(&srv_run.stdout).contains("passkey-p256-ok"),
        "unexpected srv output:\n{}\n{}",
        String::from_utf8_lossy(&srv_run.stdout),
        String::from_utf8_lossy(&srv_run.stderr)
    );
}
