//! Live End-to-End Integration Tests for Tektite v0.4 App Platform:
//! - Static musl `38_tektop` TUI system monitor (`--once`)
//! - Static musl `39_mcp_server` JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`)
//! - Static musl `40_job_queue` with `embed_str()`, `:id` router, retry/DLQ, SSE, RFC 6455 WebSocket, & JSON logs
//! - Static musl `41_reverse_proxy` with layered config, token-bucket rate limiting (`429`), `/metrics`, & native TLS
//! - Static musl `.tek` client talking live pure-wire Redis RESP3 & PostgreSQL `pgwire` v3 over TCP

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn tektite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tektite"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind 0")
        .local_addr()
        .expect("local_addr")
        .port()
}

fn build_static(src: &Path, out: &Path) {
    let b = Command::new(tektite_bin())
        .current_dir(repo_root())
        .args([
            "build",
            "--release",
            "--static",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ])
        .output()
        .expect("build static");
    assert!(
        b.status.success(),
        "failed to build {}:\n{}\n{}",
        src.display(),
        String::from_utf8_lossy(&b.stdout),
        String::from_utf8_lossy(&b.stderr)
    );
}

fn http_raw_bytes(port: u16, req: &str) -> Vec<u8> {
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            s.write_all(req.as_bytes()).expect("write req");
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            return resp;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("could not connect to 127.0.0.1:{port}");
}

fn http_raw(port: u16, req: &str) -> String {
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            s.write_all(req.as_bytes()).expect("write req");
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            return resp;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("could not connect to 127.0.0.1:{port}");
}

#[test]
fn flagship_tektop_tui_and_mcp_server_static_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_v04_tui_mcp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. Static musl `38_tektop` TUI snapshot
    let tektop = tmp.join("tektop");
    build_static(&repo_root().join("examples/38_tektop.tek"), &tektop);
    let top_out = Command::new(&tektop)
        .arg("--once")
        .output()
        .expect("run tektop");
    assert!(top_out.status.success());
    let top_txt = String::from_utf8_lossy(&top_out.stdout);
    assert!(
        top_txt.contains("tektop")
            && top_txt.contains("CPUs:")
            && top_txt.contains("RAM:")
            && top_txt.contains('╭')
            && top_txt.contains('█'),
        "unexpected tektop frame:\n{top_txt}"
    );

    // 2. Static musl `39_mcp_server` JSON-RPC 2.0 over stdio
    let mcp = tmp.join("tektite-mcp");
    build_static(&repo_root().join("examples/39_mcp_server.tek"), &mcp);
    let note_file = tmp.join("note.txt");
    std::fs::write(&note_file, "hello from mcp").expect("write note");
    let read_call = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"{}"}}}}}}"#,
        note_file.display()
    );
    let rpc_input = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"system_info","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cron_check","arguments":{"expr":"*/5 * * * *","epoch":300}}}"#,
        read_call
    );
    let mut child = Command::new(&mcp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(rpc_input.as_bytes())
        .unwrap();
    let mcp_out = child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(
        mcp_stdout.contains("\"protocolVersion\":\"2024-11-05\"")
            && mcp_stdout.contains("\"name\":\"system_info\"")
            && mcp_stdout.contains("CPUs:")
            && mcp_stdout.contains("match=1")
            && mcp_stdout.contains("hello from mcp"),
        "unexpected MCP output:\n{mcp_stdout}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn flagship_job_queue_embed_sse_ws_and_reverse_proxy_static_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_v04_web_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. Static musl `40_job_queue` (embed_str, router :id, retry/DLQ, SSE, RFC 6455 WebSocket, JSON logs)
    let jq_bin = tmp.join("jobqueue");
    build_static(&repo_root().join("examples/40_job_queue.tek"), &jq_bin);
    let jq_port = free_port();
    let store_path = tmp.join("jobs.log");
    let jq_child = Command::new(&jq_bin)
        .current_dir(&tmp) // Run OUTSIDE repo root to prove `embed_str` baked HTML into the ELF!
        .args([
            "-l",
            "127.0.0.1",
            "-p",
            &jq_port.to_string(),
            "-s",
            store_path.to_str().unwrap(),
            "-n",
            "7",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn jobqueue");

    // Req 1: Embedded HTML dashboard
    let dash = http_raw(jq_port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        dash.contains("200 OK") && dash.contains("Tektite Job Queue Dashboard"),
        "expected embedded dashboard:\n{dash}"
    );
    // Req 2: Enqueue job
    let enq = http_raw(
        jq_port,
        "POST /jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\nsend-mail",
    );
    assert!(
        enq.contains("201 Created") && enq.contains("\"id\":1"),
        "{enq}"
    );
    // Req 3: Fetch job via :id path parameter
    let got = http_raw(jq_port, "GET /jobs/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(got.contains("200 OK") && got.contains("send-mail"), "{got}");
    // Req 4 & 5: Backoff retry then DLQ
    let r1 = http_raw(
        jq_port,
        "POST /jobs/1/fail?attempt=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        r1.contains("\"status\":\"retry\"") && r1.contains("backoff_ms"),
        "{r1}"
    );
    let r3 = http_raw(
        jq_port,
        "POST /jobs/1/fail?attempt=3 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(r3.contains("\"status\":\"dlq\""), "{r3}");
    // Req 6: Server-Sent Events (SSE)
    let sse = http_raw(jq_port, "GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        sse.contains("text/event-stream")
            && sse.contains("event: stats")
            && sse.contains("\"enqueued\":1"),
        "{sse}"
    );
    // Req 7: Live RFC 6455 WebSocket upgrade + masked client frame -> server echo!
    {
        let mut ws = TcpStream::connect(format!("127.0.0.1:{jq_port}")).expect("ws conn");
        let _ = ws.set_read_timeout(Some(Duration::from_secs(3)));
        let hs = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws.write_all(hs.as_bytes()).unwrap();
        let mut hbuf = [0u8; 512];
        let hn = ws.read(&mut hbuf).unwrap();
        let htxt = String::from_utf8_lossy(&hbuf[..hn]);
        assert!(
            htxt.contains("101 Switching Protocols")
                && htxt.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            "bad RFC 6455 accept header:\n{htxt}"
        );
        // Send masked text frame "ping"
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let payload = b"ping";
        let mut frame = vec![0x81u8, 0x80 | (payload.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        ws.write_all(&frame).unwrap();
        let mut rbuf = [0u8; 64];
        let rn = ws.read(&mut rbuf).unwrap();
        assert!(
            rn >= 10 && &rbuf[2..rn] == b"ack:ping",
            "ws echo: {:?}",
            &rbuf[..rn]
        );
    }
    let jq_out = jq_child.wait_with_output().unwrap();
    assert!(jq_out.status.success());
    let jq_logs = String::from_utf8_lossy(&jq_out.stderr);
    assert!(
        jq_logs.contains("\"level\":\"INFO\"") && jq_logs.contains("enqueued job"),
        "expected structured JSON logs:\n{jq_logs}"
    );

    // 2. Static musl `41_reverse_proxy` (layered config + rate limiter 429 + upstream forwarding + /metrics)
    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = up_listener.accept().unwrap();
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            let body = "{\"upstream\":\"ok\"}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let cfg_path = tmp.join("proxy.toml");
    std::fs::write(
        &cfg_path,
        format!("upstream = \"http://127.0.0.1:{up_port}\"\n"),
    )
    .unwrap();
    let proxy_bin = tmp.join("tekproxy");
    build_static(
        &repo_root().join("examples/41_reverse_proxy.tek"),
        &proxy_bin,
    );
    let proxy_port = free_port();
    let proxy_child = Command::new(&proxy_bin)
        .args([
            "-l",
            "127.0.0.1",
            "-p",
            &proxy_port.to_string(),
            "-c",
            cfg_path.to_str().unwrap(),
            "-b",
            "2",
            "-n",
            "5",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");

    assert!(
        http_raw(
            proxy_port,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .contains("200 OK")
    );
    let p1 = http_raw(
        proxy_port,
        "GET /api/v1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        p1.contains("X-Proxied-By: tektite") && p1.contains("\"upstream\":\"ok\""),
        "{p1}"
    );
    let p2 = http_raw(
        proxy_port,
        "GET /api/v2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(p2.contains("\"upstream\":\"ok\""), "{p2}");
    // 3rd rapid request exceeds burst=2 -> 429 Too Many Requests!
    let p3 = http_raw(
        proxy_port,
        "GET /api/v3 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(p3.contains("429 Too Many Requests"), "expected 429:\n{p3}");
    let met = http_raw(
        proxy_port,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        met.contains("tekproxy_proxied_total 2") && met.contains("tekproxy_rate_limited_total 1"),
        "{met}"
    );
    assert!(proxy_child.wait_with_output().unwrap().status.success());
    up_thread.join().unwrap();

    // 3. Static musl `.tek` client talking live pure-wire Redis RESP3 + PostgreSQL pgwire v3
    let db_src = tmp.join("wire_db_client.tek");
    std::fs::write(
        &db_src,
        r#"pub fn main() -> i64 {
    let raddr = cli_arg(0)
    let paddr = cli_arg(1)
    let r = redis_connect(raddr)
    let pong = redis_cmd(r, "PING")
    let _ = redis_close(r)
    let p = pg_connect(paddr, "postgres", "app", "")
    let rows = pg_query(p, "SELECT 1")
    let _ = pg_close(p)
    let _ = stdout_write(f"{pong}|{rows}\n")
    let _ = stdout_flush()
    return 0
}
"#,
    )
    .unwrap();
    let db_bin = tmp.join("wire_db_client");
    build_static(&db_src, &db_bin);

    let rl = TcpListener::bind("127.0.0.1:0").unwrap();
    let raddr = rl.local_addr().unwrap();
    let rth = std::thread::spawn(move || {
        let (mut s, _) = rl.accept().unwrap();
        let mut b = [0u8; 128];
        let _ = s.read(&mut b);
        let _ = s.write_all(b"+PONG\r\n");
    });

    let pl = TcpListener::bind("127.0.0.1:0").unwrap();
    let paddr = pl.local_addr().unwrap();
    let pth = std::thread::spawn(move || {
        let (mut s, _) = pl.accept().unwrap();
        let mut lb = [0u8; 4];
        s.read_exact(&mut lb).unwrap();
        let mut sb = vec![0u8; u32::from_be_bytes(lb) as usize - 4];
        s.read_exact(&mut sb).unwrap();
        let send_pg = |st: &mut TcpStream, tag: u8, pay: &[u8]| {
            let mut m = vec![tag];
            m.extend_from_slice(&((pay.len() + 4) as u32).to_be_bytes());
            m.extend_from_slice(pay);
            st.write_all(&m).unwrap();
        };
        send_pg(&mut s, b'R', &0u32.to_be_bytes());
        send_pg(&mut s, b'Z', b"I");
        let mut qh = [0u8; 5];
        s.read_exact(&mut qh).unwrap();
        let mut qb = vec![0u8; u32::from_be_bytes([qh[1], qh[2], qh[3], qh[4]]) as usize - 4];
        s.read_exact(&mut qb).unwrap();
        let mut td = Vec::new();
        td.extend_from_slice(&1u16.to_be_bytes());
        td.extend_from_slice(b"ok\0");
        td.extend_from_slice(&[0u8; 18]);
        send_pg(&mut s, b'T', &td);
        let mut dr = Vec::new();
        dr.extend_from_slice(&1u16.to_be_bytes());
        dr.extend_from_slice(&3i32.to_be_bytes());
        dr.extend_from_slice(b"yes");
        send_pg(&mut s, b'D', &dr);
        send_pg(&mut s, b'C', b"SELECT 1\0");
        send_pg(&mut s, b'Z', b"I");
    });

    let db_out = Command::new(&db_bin)
        .args([&raddr.to_string(), &paddr.to_string()])
        .output()
        .expect("run wire_db_client");
    assert!(db_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&db_out.stdout).trim(),
        r#"PONG|[{"ok":"yes"}]"#
    );
    rth.join().unwrap();
    pth.join().unwrap();

    // 4. Native zero-dep `rustls` HTTPS/TLS server live test (self-signed cert via openssl if installed)
    let has_openssl = Command::new("sh")
        .args(["-c", "command -v openssl >/dev/null 2>&1"])
        .status()
        .is_ok_and(|s| s.success());
    if has_openssl {
        let cert_p = tmp.join("cert.pem");
        let key_p = tmp.join("key.pem");
        let cert_gen = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_p.to_str().unwrap(),
                "-out",
                cert_p.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("openssl");
        if cert_gen.success() {
            let tls_port = free_port();
            let tls_child = Command::new(&proxy_bin)
                .args([
                    "-l",
                    "127.0.0.1",
                    "-p",
                    &tls_port.to_string(),
                    "--tls-cert",
                    cert_p.to_str().unwrap(),
                    "--tls-key",
                    key_p.to_str().unwrap(),
                    "-n",
                    "1",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn tls proxy");
            std::thread::sleep(Duration::from_millis(120));
            let mut cli = Command::new("openssl")
                .args([
                    "s_client",
                    "-connect",
                    &format!("127.0.0.1:{tls_port}"),
                    "-quiet",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("openssl s_client");
            cli.stdin
                .take()
                .unwrap()
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let tls_resp = cli.wait_with_output().unwrap();
            let tls_txt = String::from_utf8_lossy(&tls_resp.stdout);
            assert!(
                tls_txt.contains("200 OK") && tls_txt.contains("\"status\":\"ok\""),
                "unexpected HTTPS TLS response:\n{tls_txt}"
            );
            assert!(tls_child.wait_with_output().unwrap().status.success());
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn flagship_htmx_todo_webapp_authn_authz_static_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_v04_htmx_todo_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let app_bin = tmp.join("todo-webapp");
    build_static(
        &repo_root().join("examples/42_htmx_todo_webapp.tek"),
        &app_bin,
    );

    let port = free_port();
    let child = Command::new(&app_bin)
        .current_dir(&tmp) // Run outside repo root to prove `embed_asset`/`embed_str` baked both HTML templates into the ELF
        .args(["-l", "127.0.0.1", "-p", &port.to_string(), "-n", "27"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn todo-webapp");

    // 1. Unauthenticated browser home -> Login page (embedded HTML)
    let r1 = http_raw(port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        r1.contains("200 OK") && r1.contains("Sign In") && r1.contains("name=\"username\""),
        "expected login page:\n{r1}"
    );

    // 2. Unauthenticated REST API -> 401 Unauthorized
    let r2 = http_raw(
        port,
        "GET /api/v1/todos HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(r2.contains("401 Unauthorized"), "expected 401:\n{r2}");

    // 3. Browser login with wrong password -> 401
    let bad_form = "username=alice&password=wrong";
    let r3 = http_raw(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{bad_form}",
            bad_form.len()
        ),
    );
    assert!(
        r3.contains("401 Unauthorized") && r3.contains("Invalid username or password"),
        "expected bad login 401:\n{r3}"
    );

    // 4. Browser login with alice/alice123 (PBKDF2) -> 302 + signed HttpOnly cookie
    let good_form = "username=alice&password=alice123";
    let r4 = http_raw(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{good_form}",
            good_form.len()
        ),
    );
    assert!(
        r4.contains("302 Found")
            && r4.contains("Set-Cookie: tk_session=")
            && r4.contains("HttpOnly"),
        "expected signed session cookie:\n{r4}"
    );
    let cookie_val = r4
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("extract tk_session cookie")
        .to_string();

    // 5. Authenticated browser home -> responsive HTMX Todo WebApp + security headers + CSRF token
    let r5 = http_raw(
        port,
        &format!("GET / HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\n\r\n"),
    );
    assert!(
        r5.contains("200 OK")
            && r5.contains("X-Frame-Options: DENY")
            && r5.contains("X-Content-Type-Options: nosniff")
            && r5.contains("Cache-Control: no-store")
            && r5.contains("alice")
            && r5.contains("hx-post=\"/partials/todos\"")
            && r5.contains("Ship static musl HTMX + REST WebApp"),
        "expected authenticated app page:\n{r5}"
    );
    let csrf_tok = r5
        .split("name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("extract csrf meta token")
        .to_string();
    assert!(
        csrf_tok.len() >= 32,
        "expected strong CSRF token: {csrf_tok}"
    );

    // 6a. Security: HTMX partial add WITHOUT CSRF token -> 403 Forbidden!
    let xss_form = "title=%3Cscript%3Exss%3C%2Fscript%3E&priority=high";
    let r6a = http_raw(
        port,
        &format!(
            "POST /partials/todos HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{xss_form}",
            xss_form.len()
        ),
    );
    assert!(
        r6a.contains("403 Forbidden"),
        "expected CSRF rejection without token:\n{r6a}"
    );

    // 6b. HTMX partial add WITH valid CSRF & XSS payload -> HTML-escaped safely!
    let r6 = http_raw(
        port,
        &format!(
            "POST /partials/todos HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nX-CSRF-Token: {csrf_tok}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{xss_form}",
            xss_form.len()
        ),
    );
    assert!(
        r6.contains("200 OK")
            && r6.contains("&lt;script&gt;xss&lt;/script&gt;")
            && !r6.contains("<script>xss</script>"),
        "expected escaped XSS in partial:\n{r6}"
    );

    // 7a. Security IDOR: alice trying to toggle admin's todo #1 via HTMX partial -> 403 Forbidden!
    let r7a = http_raw(
        port,
        &format!(
            "PATCH /partials/todos/1/toggle HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nX-CSRF-Token: {csrf_tok}\r\n\r\n"
        ),
    );
    assert!(
        r7a.contains("403 Forbidden"),
        "expected HTMX toggle IDOR 403:\n{r7a}"
    );

    // 7b. HTMX partial toggle alice's own todo #2 -> done
    let r7 = http_raw(
        port,
        &format!(
            "PATCH /partials/todos/2/toggle HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nX-CSRF-Token: {csrf_tok}\r\n\r\n"
        ),
    );
    assert!(
        r7.contains("200 OK") && r7.contains("todo-item done"),
        "expected toggled done item:\n{r7}"
    );

    // 8a. Security IDOR: alice trying to delete admin's todo #1 via HTMX partial -> 403 Forbidden!
    let r8a = http_raw(
        port,
        &format!(
            "DELETE /partials/todos/1 HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nX-CSRF-Token: {csrf_tok}\r\n\r\n"
        ),
    );
    assert!(
        r8a.contains("403 Forbidden"),
        "expected HTMX delete IDOR 403:\n{r8a}"
    );

    // 8b. HTMX partial delete alice's own todo #2 -> removed
    let r8 = http_raw(
        port,
        &format!(
            "DELETE /partials/todos/2 HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nX-CSRF-Token: {csrf_tok}\r\n\r\n"
        ),
    );
    assert!(
        r8.contains("200 OK") && !r8.contains("&lt;script&gt;xss"),
        "expected deleted item:\n{r8}"
    );

    // 9. REST API login -> HS256 JWT
    let login_json = r#"{"username":"alice","password":"alice123"}"#;
    let r9 = http_raw(
        port,
        &format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{login_json}",
            login_json.len()
        ),
    );
    assert!(r9.contains("200 OK") && r9.contains("\"token\":\""), "{r9}");
    let jwt = r9
        .split("\"token\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("extract jwt")
        .to_string();

    // 10. REST API list with Bearer JWT -> 200 OK + ETag
    let r10 = http_raw(
        port,
        &format!(
            "GET /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {jwt}\r\n\r\n"
        ),
    );
    assert!(
        r10.contains("200 OK") && r10.contains("ETag: ") && r10.contains("Ship static musl"),
        "{r10}"
    );
    let etag = r10
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .expect("extract ETag")
        .trim()
        .to_string();

    // 11. Conditional GET with If-None-Match -> 304 Not Modified
    let r11 = http_raw(
        port,
        &format!(
            "GET /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {jwt}\r\nIf-None-Match: {etag}\r\n\r\n"
        ),
    );
    assert!(r11.contains("304 Not Modified"), "expected 304:\n{r11}");

    // 12. REST API create todo as alice -> 201 Created
    let add_json = r#"{"title":"API task","priority":"low"}"#;
    let r12 = http_raw(
        port,
        &format!(
            "POST /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {jwt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{add_json}",
            add_json.len()
        ),
    );
    assert!(
        r12.contains("201 Created") && r12.contains("\"owner\":\"alice\""),
        "{r12}"
    );

    // 13. RBAC check: alice (role=user) accessing admin stats -> 403 Forbidden
    let r13 = http_raw(
        port,
        &format!(
            "GET /api/v1/admin/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {jwt}\r\n\r\n"
        ),
    );
    assert!(r13.contains("403 Forbidden"), "expected RBAC 403:\n{r13}");

    // 14. Ownership AuthZ check: alice trying to delete admin's todo #1 -> 403 Forbidden
    let r14 = http_raw(
        port,
        &format!(
            "DELETE /api/v1/todos/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {jwt}\r\n\r\n"
        ),
    );
    assert!(
        r14.contains("403 Forbidden"),
        "expected ownership 403:\n{r14}"
    );

    // 15. HTTP Basic Auth as admin:admin123 (YWRtaW46YWRtaW4xMjM=) -> 200 OK on admin stats
    let r15 = http_raw(
        port,
        "GET /api/v1/admin/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic YWRtaW46YWRtaW4xMjM=\r\n\r\n",
    );
    assert!(
        r15.contains("200 OK") && r15.contains("\"role\":\"admin\""),
        "expected admin Basic auth 200:\n{r15}"
    );

    // 16. X-API-Key AuthN -> 200 OK with newly created API task
    let r16 = http_raw(
        port,
        "GET /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nX-API-Key: tk_live_demo_key_123\r\n\r\n",
    );
    assert!(
        r16.contains("200 OK") && r16.contains("API task"),
        "expected X-API-Key 200:\n{r16}"
    );

    // 17. Tampered JWT signature -> 401 Unauthorized
    let tampered = format!("{jwt}x");
    let r17 = http_raw(
        port,
        &format!(
            "GET /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tampered}\r\n\r\n"
        ),
    );
    assert!(
        r17.contains("401 Unauthorized"),
        "expected tampered JWT 401:\n{r17}"
    );

    // 17a. Cross-surface token separation: browser session JWT rejected as REST API Bearer!
    let raw_sess_tok = cookie_val.strip_prefix("tk_session=").expect("sess value");
    let r17a = http_raw(
        port,
        &format!(
            "GET /api/v1/todos HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {raw_sess_tok}\r\n\r\n"
        ),
    );
    assert!(
        r17a.contains("401 Unauthorized"),
        "expected browser session cookie rejected on REST API:\n{r17a}"
    );

    // 17b. Logout with CSRF -> 302 + Max-Age=0 + server-side jti revocation
    let lo_body = format!("_csrf={csrf_tok}");
    let r17b = http_raw(
        port,
        &format!(
            "POST /logout HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{lo_body}",
            lo_body.len()
        ),
    );
    assert!(
        r17b.contains("302 Found") && r17b.contains("Max-Age=0"),
        "expected logout cookie clear:\n{r17b}"
    );

    // 17c. Post-logout cookie replay MUST be rejected with 401 Unauthorized!
    let r17c = http_raw(
        port,
        &format!("GET /partials/todos HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\n\r\n"),
    );
    assert!(
        r17c.contains("401 Unauthorized"),
        "expected revoked session cookie replay to fail 401:\n{r17c}"
    );

    // 18. Healthz
    let r18 = http_raw(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        r18.contains("200 OK") && r18.contains("\"status\":\"ok\""),
        "{r18}"
    );

    // 19-21. Pre-compressed compile-time `embed_asset` (Brotli-11 > Gzip-9 > ETag 304) over ONE Keep-Alive socket!
    {
        let mut ka = TcpStream::connect(format!("127.0.0.1:{port}")).expect("ka conn");
        ka.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let read_http = |s: &mut TcpStream| -> (String, Vec<u8>) {
            let mut buf = Vec::new();
            let mut tmp_b = [0u8; 4096];
            let mut he = None;
            loop {
                let n = s.read(&mut tmp_b).unwrap();
                assert!(n > 0, "unexpected EOF on Keep-Alive socket");
                buf.extend_from_slice(&tmp_b[..n]);
                if he.is_none()
                    && let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    he = Some(p);
                }
                if let Some(pos) = he {
                    let h = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    let cl: usize = h
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        return (h, buf[pos + 4..pos + 4 + cl].to_vec());
                    }
                }
            }
        };

        // 19. Accept-Encoding: gzip, br -> pre-compressed Brotli-11 straight from `.rodata`!
        ka.write_all(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAccept-Encoding: gzip, br\r\n\r\n",
        )
        .unwrap();
        let (h19, b19) = read_http(&mut ka);
        assert!(
            h19.contains("200 OK")
                && h19.contains("Content-Encoding: br")
                && h19.contains("Vary: Accept-Encoding")
                && h19.contains("Connection: keep-alive")
                && h19.contains("ETag: \"b3-"),
            "expected pre-compressed br response:\n{h19}"
        );
        assert!(
            !b19.is_empty() && b19.len() < 1400,
            "expected compact Brotli payload (<1400 B vs ~2.7 KB raw), got {} B",
            b19.len()
        );
        let asset_etag = h19
            .lines()
            .find_map(|l| l.strip_prefix("ETag: "))
            .expect("asset ETag")
            .trim()
            .to_string();

        // 20. Accept-Encoding: gzip (reusing SAME Keep-Alive socket!) -> pre-compressed Gzip-9!
        ka.write_all(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAccept-Encoding: gzip\r\n\r\n",
        )
        .unwrap();
        let (h20, b20) = read_http(&mut ka);
        assert!(
            h20.contains("200 OK")
                && h20.contains("Content-Encoding: gzip")
                && h20.contains("Connection: keep-alive"),
            "expected pre-compressed gzip response:\n{h20}"
        );
        assert!(
            b20.len() >= 2 && b20[0] == 0x1f && b20[1] == 0x8b && b20.len() < 1500,
            "expected valid gzip header & compressed payload, len={}",
            b20.len()
        );

        // 21. Conditional GET with compile-time BLAKE3 ETag (SAME Keep-Alive socket!) -> 304 Not Modified!
        ka.write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nIf-None-Match: {asset_etag}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let (h21, b21) = read_http(&mut ka);
        assert!(
            h21.contains("304 Not Modified") && b21.is_empty(),
            "expected 304 on compile-time ETag:\n{h21}"
        );
    }

    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "server exited non-zero: {:?}", out);

    // 22. Verify CLI > Env > Default precedence + colored `logfmt` + multi-core SO_REUSEPORT (`-w 4`)!
    let mp_port = free_port();
    let mp_child = Command::new(&app_bin)
        .current_dir(&tmp)
        .env("TODO_PORT", "19999") // MUST be overridden by `-p <mp_port>` (CLI > Env > Default)
        .env("LOG_FORMAT", "logfmt")
        .env("LOG_COLOR", "always")
        .args([
            "-l",
            "127.0.0.1",
            "-p",
            &mp_port.to_string(),
            "-w",
            "4",
            "-n",
            "8",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn multi-worker todo-webapp");
    for _ in 0..8 {
        let r = http_raw(mp_port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            r.contains("200 OK") && r.contains("\"status\":\"ok\""),
            "{r}"
        );
    }
    let mp_out = mp_child.wait_with_output().unwrap();
    assert!(
        mp_out.status.success(),
        "4-worker server exited non-zero: {:?}",
        mp_out
    );
    let mp_err = String::from_utf8_lossy(&mp_out.stderr);
    assert!(
        mp_err.contains("\x1b[36mlevel\x1b[0m=\x1b[32minfo\x1b[0m")
            && mp_err.contains("\x1b[36mmsg\x1b[0m=\"todo-webapp ready\"")
            && mp_err.contains("\x1b[36mworkers\x1b[0m=4"),
        "expected ANSI-colored logfmt output with workers=4:\n{mp_err:?}"
    );

    // 23. Verify CLI `--log-format=pretty --log-color=never` overrides `LOG_FORMAT=logfmt` & `LOG_COLOR=always`!
    let p_port = free_port();
    let p_child = Command::new(&app_bin)
        .current_dir(&tmp)
        .env("LOG_FORMAT", "logfmt")
        .env("LOG_COLOR", "always")
        .args([
            "-l",
            "127.0.0.1",
            "-p",
            &p_port.to_string(),
            "-n",
            "1",
            "--log-format",
            "pretty",
            "--log-color",
            "never",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pretty-log todo-webapp");
    let rp = http_raw(p_port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(rp.contains("200 OK"), "{rp}");
    let p_out = p_child.wait_with_output().unwrap();
    assert!(p_out.status.success());
    let p_err = String::from_utf8_lossy(&p_out.stderr);
    assert!(
        p_err.contains("INFO  todo-webapp ready") && !p_err.contains("\x1b["),
        "expected uncolored pretty log overriding env:\n{p_err}"
    );

    // 24. Native CLI subcommands (`hash-password`, `gen-jwt`, `serve --help`) with global flags!
    let hash_out = Command::new(&app_bin)
        .args(["hash-password", "my-super-secret"])
        .output()
        .expect("run hash-password");
    assert!(hash_out.status.success());
    let hash_txt = String::from_utf8_lossy(&hash_out.stdout);
    assert!(
        hash_txt
            .trim()
            .starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "expected OWASP 2024 Argon2id PHC hash:\n{hash_txt}"
    );

    let jwt_out = Command::new(&app_bin)
        .args([
            "--secret",
            "custom-global-key",
            "gen-jwt",
            "--sub",
            "bob",
            "--role",
            "admin",
            "--ttl",
            "600",
        ])
        .output()
        .expect("run gen-jwt");
    assert!(jwt_out.status.success());
    let jwt_txt = String::from_utf8_lossy(&jwt_out.stdout).trim().to_string();
    assert_eq!(
        jwt_txt.split('.').count(),
        3,
        "expected HS256 JWT: {jwt_txt}"
    );

    let serve_help = Command::new(&app_bin)
        .args(["serve", "--help"])
        .output()
        .expect("run serve --help");
    assert!(serve_help.status.success());
    let sh_txt = String::from_utf8_lossy(&serve_help.stdout);
    assert!(
        sh_txt.contains("todo-webapp serve")
            && sh_txt.contains("[env: TODO_PORT]")
            && sh_txt.contains("[env: TODO_WORKERS]"),
        "expected subcommand help:\n{sh_txt}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn teknews_hn_full_webapp_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_teknews_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let app_bin = tmp.join("teknews");
    let src = repo_root().join("examples/43_teknews_hn.tek");

    let build = Command::new(tektite_bin())
        .current_dir(repo_root())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            app_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build teknews");
    assert!(
        build.status.success(),
        "teknews build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let port = free_port();
    let mut srv = Command::new(&app_bin)
        .args([
            "serve",
            "--port",
            &port.to_string(),
            "--workers",
            "4",
            "--seed-posts",
            "200",
            "--seed-comments",
            "600",
            "--seed-users",
            "40",
            "--log-level",
            "error",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn teknews");

    // Wait for server startup
    let mut ready = false;
    for _ in 0..80 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "teknews server did not start on port {port}");

    // 1. Pre-compressed Brotli-11 CSS + JS assets + security headers
    let css = http_raw_bytes(
        port,
        "GET /assets/teknews.css HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
    );
    let css_hdr = String::from_utf8_lossy(&css);
    assert!(
        css_hdr.contains("200 OK") && css_hdr.contains("Content-Encoding: br"),
        "expected Brotli CSS:\n{css_hdr}"
    );

    // 2. Front page renders 30 ranked stories + strict CSP + security headers
    let home = http_raw(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        home.contains("200 OK")
            && home.contains("X-Frame-Options: DENY")
            && home.contains("Content-Security-Policy:")
            && home.matches("class=\"story-row\"").count() == 30,
        "expected 30 stories + security headers"
    );

    // 3. Story detail page renders nested comment tree (depth classes d1/d2/d3)
    let item1 = http_raw(
        port,
        "GET /item/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        item1.contains("200 OK")
            && item1.contains("comment-node d1")
            && item1.contains("comment-node d2")
            && item1.contains("comment-node d3"),
        "expected nested comment tree on /item/1"
    );

    // 4. Live HTMX search returns partial fragment
    let search = http_raw(
        port,
        "GET /search?q=TLA%2B HTTP/1.1\r\nHost: localhost\r\nHX-Request: true\r\nConnection: close\r\n\r\n",
    );
    assert!(
        search.contains("200 OK")
            && search.contains("class=\"story-row\"")
            && !search.contains("<!doctype html>"),
        "expected HTMX partial search result"
    );

    // 5. Register a new salted PBKDF2 user + sign in -> HttpOnly cookie + CSRF token
    let reg_body = "username=newdev&password=securepassword99";
    let reg = http_raw(
        port,
        &format!(
            "POST /register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reg_body}",
            reg_body.len()
        ),
    );
    assert!(
        reg.contains("303 See Other")
            && reg.contains("Set-Cookie: tk_hn_sess=")
            && reg.contains("HttpOnly"),
        "expected registration session cookie:\n{reg}"
    );
    let cookie = reg
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("extract tk_hn_sess")
        .to_string();

    let auth_home = http_raw(
        port,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        auth_home.contains("newdev") && auth_home.contains("name=\"csrf-token\""),
        "expected authenticated user and csrf token"
    );
    let csrf = auth_home
        .split("name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("extract csrf token")
        .to_string();

    // 6. CSRF protection: forged POST without token -> 403 Forbidden!
    let bad_vote = http_raw(
        port,
        &format!(
            "POST /partials/items/1/vote HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        bad_vote.contains("403 Forbidden"),
        "expected 403 without CSRF:\n{bad_vote}"
    );

    // 7. Legitimate HTMX vote WITH CSRF token -> 200 OK with voted state!
    let ok_vote = http_raw(
        port,
        &format!(
            "POST /partials/items/1/vote HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        ok_vote.contains("200 OK") && ok_vote.contains("vote-btn voted"),
        "expected voted fragment:\n{ok_vote}"
    );

    // 8. XSS comment escaping + URL scheme guard (`javascript:` rejected)
    let xss_cm = "parent_id=0&text=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E";
    let cm_res = http_raw(
        port,
        &format!(
            "POST /partials/items/1/comment HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xss_cm}",
            xss_cm.len()
        ),
    );
    assert!(
        cm_res.contains("200 OK")
            && cm_res.contains("&lt;img src=x onerror=alert(1)&gt;")
            && !cm_res.contains("<img src=x"),
        "expected escaped XSS comment:\n{cm_res}"
    );

    let bad_url = format!("_csrf={csrf}&title=Evil&url=javascript%3Aalert(1)&kind=link");
    let sub_res = http_raw(
        port,
        &format!(
            "POST /submit HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_url}",
            bad_url.len()
        ),
    );
    assert!(
        sub_res.contains("400 Bad Request"),
        "expected javascript: URL rejection:\n{sub_res}"
    );

    // 9. JSON API login (HS256 JWT) + authenticated story creation + /metrics
    let api_login_body = r#"{"username":"alice","password":"alice123"}"#;
    let api_login = http_raw(
        port,
        &format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{api_login_body}",
            api_login_body.len()
        ),
    );
    assert!(api_login.contains("200 OK") && api_login.contains("\"token\":\""));
    let jwt = api_login
        .split("\"token\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("extract jwt")
        .to_string();

    let new_story = r#"{"title":"Benchmarking TekNews API","url":"https://tektite.dev/bench"}"#;
    let created = http_raw(
        port,
        &format!(
            "POST /api/v1/stories HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {jwt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new_story}",
            new_story.len()
        ),
    );
    assert!(
        created.contains("201 Created") && created.contains("\"id\":201"),
        "expected 201 story created:\n{created}"
    );

    let metrics = http_raw(
        port,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        metrics.contains("teknews_stories_total 201")
            && metrics.contains("teknews_comments_total 601")
            && metrics.contains("teknews_users_total 41"),
        "expected updated metrics:\n{metrics}"
    );

    let _ = srv.kill();
    let _ = srv.wait();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn teknews_hn_security_and_fuzz_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_teknews_sec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let app_bin = tmp.join("teknews");
    let src = repo_root().join("examples/43_teknews_hn.tek");

    let build = Command::new(tektite_bin())
        .current_dir(repo_root())
        .args([
            "build",
            "--release",
            src.to_str().unwrap(),
            "-o",
            app_bin.to_str().unwrap(),
        ])
        .output()
        .expect("build teknews");
    assert!(build.status.success(), "build teknews failed");

    let port = free_port();
    let mut srv = Command::new(&app_bin)
        .args([
            "serve",
            "--port",
            &port.to_string(),
            "--workers",
            "4",
            "--seed-posts",
            "100",
            "--seed-comments",
            "200",
            "--seed-users",
            "20",
            "--log-level",
            "error",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn teknews");

    let mut ready = false;
    for _ in 0..80 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "teknews server did not start");

    // 1. Colon-delimiter privilege escalation ("alice:admin") -> 400 Bad Request
    let body_colon = "username=alice%3Aadmin&password=password123";
    let r_colon = http_raw(
        port,
        &format!(
            "POST /register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_colon}",
            body_colon.len()
        ),
    );
    assert!(
        r_colon.contains("400 Bad Request"),
        "expected colon username rejected:\n{r_colon}"
    );

    // 2. JWT claim-injection username with quotes -> 400 Bad Request
    let body_quote = "username=eve%22%2C%22role%22%3A%22admin&password=password123";
    let r_quote = http_raw(
        port,
        &format!(
            "POST /register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_quote}",
            body_quote.len()
        ),
    );
    assert!(
        r_quote.contains("400 Bad Request"),
        "expected quote username rejected:\n{r_quote}"
    );

    // 3. HTTP/1.1 Content-Length usize::MAX overflow -> 413 Payload Too Large
    let r_ovf = http_raw(
        port,
        "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 18446744073709551615\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_ovf.contains("413 Payload Too Large"),
        "expected 413 on usize::MAX CL:\n{r_ovf}"
    );

    // 4. CL.CL & TE.CL smuggling attempts -> 400 Bad Request
    let r_clcl = http_raw(
        port,
        "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 20\r\nConnection: close\r\n\r\nhello",
    );
    assert!(
        r_clcl.contains("400 Bad Request"),
        "expected 400 on CL.CL:\n{r_clcl}"
    );

    let r_tecl = http_raw(
        port,
        "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    );
    assert!(
        r_tecl.contains("400 Bad Request"),
        "expected 400 on TE.CL:\n{r_tecl}"
    );

    // 5. Negative Content-Length & header flooding -> 400 / 431
    let r_neg = http_raw(
        port,
        "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: -5\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_neg.contains("400 Bad Request"),
        "expected 400 on negative CL:\n{r_neg}"
    );

    let mut flood = String::from("GET / HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..140 {
        flood.push_str(&format!("X-H{i}: v\r\n"));
    }
    flood.push_str("Connection: close\r\n\r\n");
    let r_flood = http_raw(port, &flood);
    assert!(
        r_flood.contains("431 Request Header Fields Too Large"),
        "expected 431 on header flood:\n{r_flood}"
    );

    // 6. Server-side session revocation on /logout: stolen cookie stops working immediately!
    let login_body = "username=alice&password=alice123";
    let r_login = http_raw(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    let cookie = r_login
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("cookie")
        .to_string();
    let home_auth = http_raw(
        port,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    );
    let csrf = home_auth
        .split("name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf")
        .to_string();

    // Logout with valid CSRF revokes the session jti server-side
    let lo_body = format!("_csrf={csrf}");
    let r_lo = http_raw(
        port,
        &format!(
            "POST /logout HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lo_body}",
            lo_body.len()
        ),
    );
    assert!(
        r_lo.contains("303 See Other"),
        "expected logout redirect:\n{r_lo}"
    );

    // Replaying the logged-out cookie + old CSRF token MUST fail with 401 Unauthorized!
    let replay = http_raw(
        port,
        &format!(
            "POST /partials/items/1/vote HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        replay.contains("401 Unauthorized"),
        "expected revoked session cookie rejected:\n{replay}"
    );

    // 7. Oversized comment (> 4000 chars) rejected with 400 Bad Request
    let r_login2 = http_raw(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    let cookie2 = r_login2
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("cookie2")
        .to_string();
    let home2 = http_raw(
        port,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie2}\r\nConnection: close\r\n\r\n"
        ),
    );
    let csrf2 = home2
        .split("name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf2")
        .to_string();
    let huge_cm = format!("parent_id=0&text={}", "A".repeat(4500));
    let r_huge = http_raw(
        port,
        &format!(
            "POST /partials/items/1/comment HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie2}\r\nX-CSRF-Token: {csrf2}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_cm}",
            huge_cm.len()
        ),
    );
    assert!(
        r_huge.contains("400 Bad Request"),
        "expected oversized comment rejected:\n{r_huge}"
    );

    // 8. Live randomized binary/malformed HTTP fuzz burst (server must stay alive & healthy!)
    let mut seed: u64 = 0x1234_5678_9abc_def0;
    for i in 0..80 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(150)));
            let mut payload = Vec::new();
            if i % 2 == 0 {
                payload.extend_from_slice(b"GET /");
            }
            for _ in 0..((seed % 96) + 4) {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                payload.push((seed >> 32) as u8);
            }
            payload.extend_from_slice(b"\r\n\r\n");
            let _ = s.write_all(&payload);
            let mut sink = [0u8; 512];
            let _ = s.read(&mut sink);
        }
    }

    let ok_after = http_raw(
        port,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        ok_after.contains("200 OK"),
        "expected server healthy after live fuzz burst:\n{ok_after}"
    );

    // 9. Slowloris immunity test: 12 stalled partial sockets (> 4 workers!) MUST NOT block real traffic!
    let mut slow_sockets = Vec::new();
    for _ in 0..12 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ");
            slow_sockets.push(s);
        }
    }
    let t_slow = std::time::Instant::now();
    let fast_home = http_raw(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let elapsed_ms = t_slow.elapsed().as_millis();
    assert!(
        fast_home.contains("200 OK") && elapsed_ms < 500,
        "Slowloris stalled legitimate request ({elapsed_ms}ms)!"
    );
    drop(slow_sockets);

    let _ = srv.kill();
    let _ = srv.wait();

    // 10. WAL Durability + Secure Cookies + HSTS + Persistent Logout Revocation across restart!
    let wal_file = tmp.join("teknews.wal");
    let port_wal = free_port();
    let spawn_wal = |p: u16| {
        let mut child = Command::new(&app_bin)
            .args([
                "serve",
                "--port",
                &p.to_string(),
                "--workers",
                "2",
                "--seed-posts",
                "50",
                "--seed-comments",
                "100",
                "--seed-users",
                "10",
                "--wal-path",
                wal_file.to_str().unwrap(),
                "--secure-cookies",
                "--log-level",
                "error",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn wal teknews");
        for _ in 0..80 {
            if TcpStream::connect(("127.0.0.1", p)).is_ok() {
                return child;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("wal teknews did not start on port {p}");
    };

    let mut srv1 = spawn_wal(port_wal);
    let reg_b = "username=waluser&password=walpassword99";
    let r_reg = http_raw(
        port_wal,
        &format!(
            "POST /register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reg_b}",
            reg_b.len()
        ),
    );
    assert!(
        r_reg.contains("303 See Other")
            && r_reg.contains("Strict-Transport-Security:")
            && r_reg.contains("; Secure"),
        "expected HSTS + Secure cookie:\n{r_reg}"
    );
    let wal_ck = r_reg
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("wal_ck")
        .to_string();
    let wal_home = http_raw(
        port_wal,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nCookie: {wal_ck}\r\nConnection: close\r\n\r\n"
        ),
    );
    let wal_csrf = wal_home
        .split("name=\"csrf-token\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("wal_csrf")
        .to_string();
    let sub_b = format!(
        "_csrf={wal_csrf}&title=WAL+Persisted+Story&url=https%3A%2F%2Ftektite.dev&kind=show&text=hello"
    );
    let r_sub = http_raw(
        port_wal,
        &format!(
            "POST /submit HTTP/1.1\r\nHost: localhost\r\nCookie: {wal_ck}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sub_b}",
            sub_b.len()
        ),
    );
    assert!(
        r_sub.contains("303 See Other"),
        "expected story submit:\n{r_sub}"
    );

    // Logout persists REVOKE record to WAL!
    let lo_b = format!("_csrf={wal_csrf}");
    let _ = http_raw(
        port_wal,
        &format!(
            "POST /logout HTTP/1.1\r\nHost: localhost\r\nCookie: {wal_ck}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lo_b}",
            lo_b.len()
        ),
    );
    let _ = srv1.kill();
    let _ = srv1.wait();

    // Restart from WAL on a fresh port!
    let port_wal2 = free_port();
    let mut srv2 = spawn_wal(port_wal2);
    let m2 = http_raw(
        port_wal2,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        m2.contains("teknews_stories_total 51") && m2.contains("teknews_users_total 11"),
        "expected WAL-replayed story & user after restart:\n{m2}"
    );
    // Revoked pre-restart session cookie MUST STILL BE REJECTED after restart!
    let replay2 = http_raw(
        port_wal2,
        &format!(
            "POST /partials/items/1/vote HTTP/1.1\r\nHost: localhost\r\nCookie: {wal_ck}\r\nX-CSRF-Token: {wal_csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        replay2.contains("401 Unauthorized"),
        "expected WAL-replayed revocation to block pre-restart cookie:\n{replay2}"
    );
    // And waluser can still log in fresh using their WAL-persisted PBKDF2 hash!
    let relogin_b = "username=waluser&password=walpassword99";
    let relogin = http_raw(
        port_wal2,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{relogin_b}",
            relogin_b.len()
        ),
    );
    assert!(
        relogin.contains("303 See Other") && relogin.contains("Set-Cookie: tk_hn_sess="),
        "expected waluser relogin after restart:\n{relogin}"
    );

    let _ = srv2.kill();
    let _ = srv2.wait();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn web_roadmap_chunked_multipart_headers_cookies_ed25519_argon2_proxy_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_v04_roadmap_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let port = free_port();
    let src_path = tmp.join("roadmap_srv.tek");
    let bin_path = tmp.join("roadmap_srv");

    let tek_src = format!(
        r#"
pub fn main() -> i64 {{
    let kp = auth_ed25519_keypair()
    let a2 = auth_hash_password_argon2("s3cr3t-pass")
    let a2_ok = auth_verify_password("s3cr3t-pass", a2)
    let a2_bad = auth_verify_password("wrong-pass", a2)
    let ed_tok = auth_jwt_sign_ed25519("{{\"sub\":\"alice\",\"role\":\"admin\"}}", kp, 3600)
    let ed_claims = auth_jwt_verify_ed25519(ed_tok, kp)
    let hs_reject = auth_jwt_verify(ed_tok, kp)
    let csrf = auth_csrf_token("sid-42", "my-sec")
    let csrf_ok = auth_csrf_verify(csrf, "sid-42", "my-sec")
    let csrf_bad = auth_csrf_verify(csrf, "sid-99", "my-sec")

    let router = web_router_new()
    let _ = web_route(router, "POST", "/chunked", "chunked")
    let _ = web_route(router, "POST", "/upload", "upload")
    let _ = web_route(router, "GET", "/hdrs", "hdrs")
    let _ = web_route(router, "GET", "/crypto", "crypto")
    let _ = web_route(router, "GET", "/ip", "ip")

    let listener = web_listen("127.0.0.1:{port}")
    var served = 0
    while served < 6 {{
        let conn = web_accept_dispatch(listener, router, 3000)
        if conn <= 0 {{
            continue
        }}
        let tag = web_req_tag(conn)
        if tag.eq("chunked") == 1 {{
            let body = web_req_field(conn, "body", "")
            let _ = web_resp_send(conn, 200, "text/plain", "", f"chunked={{body}}")
        }} else if tag.eq("upload") == 1 {{
            let ct = web_req_header(conn, "Content-Type")
            let body = web_req_field(conn, "body", "")
            let title = web_multipart_get(ct, body, "title")
            let file_data = web_multipart_get(ct, body, "avatar")
            let file_name = web_multipart_filename(ct, body, "avatar")
            let raw_b = web_multipart_bytes(conn, "bin")
            let blen = bytes_len(raw_b)
            let b0 = bytes_get_u8(raw_b, 0)
            let b5 = bytes_get_u8(raw_b, 5)
            let _ = web_resp_send(conn, 200, "text/plain", "", f"title={{title}}|file={{file_name}}|data={{file_data}}|bin={{blen}}:{{b0}}:{{b5}}")
        }} else if tag.eq("hdrs") == 1 {{
            let xreq = web_req_header(conn, "X-Client-Trace")
            let ck_in = web_req_cookie(conn, "pref")
            let _ = web_resp_header(conn, "X-Echo-Trace", xreq)
            let _ = web_resp_header(conn, "X-Safe-Test", "ok\r\nX-Injected: evil")
            let _ = web_resp_cookie(conn, "theme", "dark", 3600, "")
            let _ = web_resp_clear_cookie(conn, "old_sess", "")
            let _ = web_resp_send(conn, 200, "text/plain", "", f"pref={{ck_in}}")
        }} else if tag.eq("crypto") == 1 {{
            let sub = web_json_get(ed_claims, "sub")
            let _ = web_resp_send(conn, 200, "text/plain", "", f"a2={{a2_ok}}:{{a2_bad}}|ed={{sub}}|hs_rej={{hs_reject.len()}}|csrf={{csrf_ok}}:{{csrf_bad}}")
        }} else if tag.eq("ip") == 1 {{
            let ip_trusted = web_client_ip(conn, "127.0.0.0/8,10.0.0.0/8")
            let ip_untrusted = web_client_ip(conn, "10.9.9.0/24")
            let _ = web_resp_send(conn, 200, "text/plain", "", f"trusted={{ip_trusted}}|untrusted={{ip_untrusted}}")
        }} else {{
            let _ = web_resp_send(conn, 404, "text/plain", "", "nf")
        }}
        let _ = web_conn_close(conn)
        served = served + 1
    }}
    let _ = web_listener_close(listener)
    return 0
}}
"#
    );
    std::fs::write(&src_path, tek_src).expect("write roadmap_srv.tek");
    build_static(&src_path, &bin_path);

    let mut child = Command::new(&bin_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn roadmap_srv");

    // 1. Live RFC 9112 Transfer-Encoding: chunked request (multi-chunk + extension + trailer)
    let r1 = http_raw(
        port,
        "POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nHello\r\n8\r\n Tektite\r\n0\r\nX-Checksum: abc\r\n\r\n",
    );
    assert!(
        r1.contains("200 OK") && r1.contains("chunked=Hello Tektite"),
        "expected chunked body decode:\n{r1}"
    );

    // 2. Live TE+CL smuggling attempt rejected at parser layer with 400 (does not consume app served count!)
    let r_smug = http_raw(
        port,
        "POST /chunked HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    );
    assert!(
        r_smug.contains("400 Bad Request"),
        "expected TE+CL anti-smuggling 400:\n{r_smug}"
    );

    // 3. Live RFC 7578 multipart/form-data upload + path-traversal filename sanitization + lossless binary `web_multipart_bytes`!
    let mut mp_bytes: Vec<u8> = Vec::new();
    mp_bytes.extend_from_slice(
        concat!(
            "------TkBound\r\n",
            "Content-Disposition: form-data; name=\"title\"\r\n\r\n",
            "Avatar Upload\r\n",
            "------TkBound\r\n",
            "Content-Disposition: form-data; name=\"avatar\"; filename=\"../../../etc/evil\\me.png\"\r\n",
            "Content-Type: image/png\r\n\r\n",
            "PNG_BYTES_OK\r\n",
            "------TkBound\r\n",
            "Content-Disposition: form-data; name=\"bin\"; filename=\"raw.bin\"\r\n",
            "Content-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    mp_bytes.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x00, 0xff, 0xfe]);
    mp_bytes.extend_from_slice(b"\r\n------TkBound--\r\n");
    let mut req2 = format!(
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=----TkBound\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        mp_bytes.len()
    )
    .into_bytes();
    req2.extend_from_slice(&mp_bytes);
    let r2 = {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect upload");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&req2).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    assert!(
        r2.contains("200 OK")
            && r2.contains("title=Avatar Upload|file=me.png|data=PNG_BYTES_OK|bin=7:137:255"),
        "expected sanitized + lossless binary multipart upload:\n{r2}"
    );

    // 4. First-class ergonomic headers & cookies + CRLF injection stripping
    let r3 = http_raw(
        port,
        "GET /hdrs HTTP/1.1\r\nHost: localhost\r\nX-Client-Trace: trace-99\r\nCookie: a=1; pref=compact\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r3.contains("200 OK")
            && r3.contains("X-Echo-Trace: trace-99")
            && r3.contains("Set-Cookie: theme=dark; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600")
            && r3.contains("Set-Cookie: old_sess=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
            && !r3.contains("\r\nX-Injected:")
            && r3.contains("pref=compact"),
        "expected ergonomic headers & cookies:\n{r3}"
    );

    // 5. Argon2id + Ed25519 JWT + cross-alg confusion rejection + 1-line CSRF
    let r4 = http_raw(
        port,
        "GET /crypto HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r4.contains("200 OK") && r4.contains("a2=1:0|ed=alice|hs_rej=0|csrf=1:0"),
        "expected Argon2id/Ed25519/CSRF verification:\n{r4}"
    );

    // 6. Trusted-proxy multi-header X-Forwarded-For + CIDR (`127.0.0.0/8,10.0.0.0/8`) anti-spoofing!
    // Attacker prepends fake top XFF; internal proxies 10.42.0.5 + 127.0.0.1 are skipped by CIDR!
    let r5 = http_raw(
        port,
        "GET /ip HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-For: 198.51.100.7, 203.0.113.42, 10.42.0.5, 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r5.contains("200 OK") && r5.contains("trusted=203.0.113.42|untrusted=127.0.0.1"),
        "expected trusted-proxy multi-header IP extraction & anti-spoofing:\n{r5}"
    );

    // 6b. Missing Host header on HTTP/1.1 rejected at parser layer with 400 (does not consume served count!)
    let r_nohost = http_raw(port, "GET /ip HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert!(
        r_nohost.contains("400 Bad Request"),
        "expected missing Host 400:\n{r_nohost}"
    );

    // 7. Final 404 to finish served == 6 cleanly
    let r6 = http_raw(
        port,
        "GET /done HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r6.contains("404 Not Found"), "{r6}");

    let status = child.wait().expect("wait roadmap_srv");
    assert!(status.success(), "roadmap_srv exited non-zero: {status:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pure_tek_web_framework_http11_router_security_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_v04_pure_tek_web_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let bin = tmp.join("pure-tek-web");
    build_static(
        &repo_root().join("examples/44_pure_tek_web_server.tek"),
        &bin,
    );

    // 1. Run built-in pure-.tek microbenchmark sanity check
    let b_out = Command::new(&bin)
        .args(["--bench", "--iters", "5000"])
        .output()
        .expect("run pure-tek-web --bench");
    assert!(
        b_out.status.success(),
        "bench failed: {}",
        String::from_utf8_lossy(&b_out.stderr)
    );
    let b_stdout = String::from_utf8_lossy(&b_out.stdout);
    assert!(
        b_stdout.contains("pure_tek_http11_parse_and_serialize: 5000 iters")
            && b_stdout.contains("pure_tek_full_parse_route_serialize: 5000 iters"),
        "unexpected bench output:\n{b_stdout}"
    );

    // 2. Live TCP server powered 100% by pure `.tek` (`std::web_http` + `std::web_router`)!
    let port = free_port();
    let mut child = Command::new(&bin)
        .args(["-l", "127.0.0.1", "-p", &port.to_string(), "-n", "7"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pure-tek-web");

    // 2a. Exact O(1) route
    let r1 = http_raw(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        r1.contains("200 OK")
            && r1.contains("\"engine\":\"pure-tek\"")
            && r1.contains("X-Frame-Options: DENY"),
        "healthz failed:\n{r1}"
    );

    // 2b. Parameterized route + URL query decode
    let r2 = http_raw(
        port,
        "GET /users/42?q=hello+world HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        r2.contains("200 OK") && r2.contains("uid=42|q=hello world"),
        "param route failed:\n{r2}"
    );

    // 2c. NUL byte in route param rejected -> 404
    let r3 = http_raw(port, "GET /users/a%00b HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        r3.contains("404 Not Found"),
        "expected NUL param 404:\n{r3}"
    );

    // 2d. RFC 9112 TE.CL smuggling blocked -> 400 (does not increment handled!)
    let r_smug = http_raw(
        port,
        "POST /chunked HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert!(
        r_smug.contains("400 Bad Request"),
        "expected pure-tek TE.CL 400:\n{r_smug}"
    );

    // 2e. Missing Host header on HTTP/1.1 blocked -> 400 (does not increment handled!)
    let r_nohost = http_raw(port, "GET /healthz HTTP/1.1\r\n\r\n");
    assert!(
        r_nohost.contains("400 Bad Request"),
        "expected pure-tek missing Host 400:\n{r_nohost}"
    );

    // 2f. Multi-chunk Transfer-Encoding: chunked with extension + trailer -> 200 OK
    let r4 = http_raw(
        port,
        "POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nPure\r\n4\r\n Tek\r\n0\r\nX-End: 1\r\n\r\n",
    );
    assert!(
        r4.contains("200 OK") && r4.contains("chunked=Pure Tek"),
        "expected pure-tek chunked decode:\n{r4}"
    );

    // 2g. Lossless binary multipart upload + path-traversal filename sanitization in pure `.tek`!
    let mut mp: Vec<u8> = Vec::new();
    mp.extend_from_slice(
        concat!(
            "------PureBound\r\n",
            "Content-Disposition: form-data; name=\"bin\"; filename=\"../../etc/evil\\img.png\"\r\n",
            "Content-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x00, 0xff, 0xfe]);
    mp.extend_from_slice(b"\r\n------PureBound--\r\n");
    let mut req_up = format!(
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=----PureBound\r\nContent-Length: {}\r\n\r\n",
        mp.len()
    )
    .into_bytes();
    req_up.extend_from_slice(&mp);
    let r5 = {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("conn upload");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&req_up).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    };
    assert!(
        r5.contains("200 OK") && r5.contains("file=img.png|bin=7:137:255"),
        "expected pure-tek lossless binary multipart:\n{r5}"
    );

    // 2h. Multi-header X-Forwarded-For + CIDR anti-spoofing in pure `.tek`
    let r6 = http_raw(
        port,
        "GET /ip HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-For: 198.51.100.7, 203.0.113.9, 10.42.0.5, 127.0.0.1\r\n\r\n",
    );
    assert!(
        r6.contains("200 OK") && r6.contains("trusted=203.0.113.9|untrusted=127.0.0.1"),
        "expected pure-tek CIDR XFF:\n{r6}"
    );

    // 2i. Cookie SameSite dedup + CRLF stripping + XSS HTML escape + JSON escape in pure `.tek`
    let r7 = http_raw(
        port,
        "GET /sec HTTP/1.1\r\nHost: localhost\r\nCookie: a=1; pref=dark\r\n\r\n",
    );
    assert!(
        r7.contains("200 OK")
            && r7.contains("SameSite=Strict")
            && !r7.contains("SameSite=Lax")
            && !r7.contains("\r\nX-Evil:")
            && r7.contains("pref=dark|html=&lt;script&gt;x&lt;/script&gt;|json=a\\\"b\\\\c"),
        "expected pure-tek cookie/escape:\n{r7}"
    );

    let st = child.wait().expect("wait pure-tek-web");
    assert!(st.success(), "pure-tek-web exited non-zero: {st:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}

fn assert_binary_format(path: &Path, expected_kind: &str) {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        bytes.len() > 1024,
        "expected linked executable > 1KB for {expected_kind}, got {} bytes",
        bytes.len()
    );
    match expected_kind {
        "elf-x86_64" => {
            assert_eq!(&bytes[0..4], b"\x7fELF", "not ELF: {}", path.display());
            assert_eq!(bytes[4], 2, "not ELF64");
            let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
            assert_eq!(e_machine, 0x003E, "expected x86_64 ELF machine");
        }
        "elf-aarch64" => {
            assert_eq!(&bytes[0..4], b"\x7fELF", "not ELF: {}", path.display());
            assert_eq!(bytes[4], 2, "not ELF64");
            let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
            assert_eq!(e_machine, 0x00B7, "expected AArch64 ELF machine");
        }
        "macho-x86_64" => {
            let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            assert_eq!(magic, 0xFEED_FACF, "not 64-bit Mach-O: {}", path.display());
            let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            assert_eq!(cputype, 0x0100_0007, "expected x86_64 Mach-O cputype");
        }
        "macho-aarch64" => {
            let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            assert_eq!(magic, 0xFEED_FACF, "not 64-bit Mach-O: {}", path.display());
            let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            assert_eq!(cputype, 0x0100_000C, "expected arm64 Mach-O cputype");
        }
        "pe-x86_64" | "pe-aarch64" => {
            assert_eq!(&bytes[0..2], b"MZ", "not PE/MZ: {}", path.display());
            let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
            assert!(pe_off + 6 <= bytes.len(), "truncated PE header");
            assert_eq!(&bytes[pe_off..pe_off + 4], b"PE\0\0", "missing PE sig");
            let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
            let want = if expected_kind == "pe-x86_64" {
                0x8664
            } else {
                0xAA64
            };
            assert_eq!(machine, want, "unexpected PE machine: 0x{machine:04x}");
        }
        other => panic!("unknown expected_kind {other}"),
    }
}

#[test]
fn cross_compile_linux_macos_windows_executables_e2e() {
    if tektite_codegen_clif::find_zig_bin().is_none() {
        // Skip only if `zig` is not installed on the test machine
        return;
    }
    let tmp = std::env::temp_dir().join(format!("tk_cross_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. Zero-runtime pure `.tek` compute program -> ALL 5 OS/arch targets (Linux, Apple Silicon macOS, Windows x86_64 + ARM64)
    let pure_src = tmp.join("pure_cross.tek");
    std::fs::write(
        &pure_src,
        "pub fn main() -> i64 {\n    var acc = 0\n    var i = 1\n    while i <= 100 {\n        acc = acc + i\n        i = i + 1\n    }\n    return acc % 251\n}\n",
    )
    .unwrap();

    let all_five = [
        ("linux-x86_64", "elf-x86_64", ""),
        ("linux-arm64", "elf-aarch64", ""),
        ("macos-arm64", "macho-aarch64", ""),
        ("windows-x86_64", "pe-x86_64", ".exe"),
        ("windows-arm64", "pe-aarch64", ".exe"),
    ];
    for (alias, fmt_kind, ext) in all_five {
        let out = tmp.join(format!("pure_{alias}{ext}"));
        let st = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                "--target",
                alias,
                pure_src.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .status()
            .expect("tektite cross build");
        assert!(st.success(), "cross-build failed for pure {alias}");
        assert_binary_format(&out, fmt_kind);
        if fmt_kind.starts_with("macho-") {
            let bytes = std::fs::read(&out).expect("read macho");
            tektite_codegen_clif::macho_sign::verify_macho_signature(&bytes)
                .unwrap_or_else(|e| panic!("invalid Mach-O signature for {alias}: {e}"));
        }
    }

    // 2. Full pure-`.tek` HTTP/1.1 web server (`44_pure_tek_web_server.tek`) across every target
    //    that has a prebuilt `target/<triple>/release/libtektite_runtime_core.a`
    let web_targets = [
        ("x86_64-unknown-linux-musl", "elf-x86_64", ""),
        ("aarch64-unknown-linux-musl", "elf-aarch64", ""),
        ("aarch64-apple-darwin", "macho-aarch64", ""),
        ("x86_64-pc-windows-gnu", "pe-x86_64", ".exe"),
    ];
    let mut available_web_targets = 0usize;
    let mut linked_web_targets = 0usize;
    for (triple, fmt_kind, ext) in web_targets {
        let rt_a = repo_root()
            .join("target")
            .join(triple)
            .join("release")
            .join("libtektite_runtime_core.a");
        if !rt_a.is_file() {
            continue;
        }
        available_web_targets += 1;
        let out = tmp.join(format!("web_{triple}{ext}"));
        let st = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                "--target",
                triple,
                repo_root()
                    .join("examples/44_pure_tek_web_server.tek")
                    .to_str()
                    .unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .status()
            .expect("tektite web cross build");
        assert!(st.success(), "web cross-build failed for {triple}");
        assert_binary_format(&out, fmt_kind);
        if fmt_kind.starts_with("macho-") {
            let bytes = std::fs::read(&out).expect("read web macho");
            tektite_codegen_clif::macho_sign::verify_macho_signature(&bytes)
                .unwrap_or_else(|e| panic!("invalid Mach-O signature for web {triple}: {e}"));
        }
        linked_web_targets += 1;
    }
    if available_web_targets > 0 {
        assert_eq!(
            linked_web_targets, available_web_targets,
            "expected all available cross-compiled web server targets to succeed"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn native_c11_concurrency_capturing_closures_and_macho_sig_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_conc_clos_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let src_path = tmp.join("conc_closures.tek");
    std::fs::write(
        &src_path,
        r#"fn apply1(f: i64, x: i64) -> i64 {
    return f(x)
}

fn apply2(f: i64, a: i64, b: i64) -> i64 {
    return f(a, b)
}

fn make_adder(base: i64) -> i64 {
    return |x| base + x
}

pub fn main() -> i64 needs { Stdout } {
    // 1. First-class capturing closures (1-arg, 2-arg, returned factory, passed to HOF)
    let factor = 7
    let offset = 5
    let scale_add = |x| x * factor + offset
    let r1 = apply1(scale_add, 6)
    let combine = |a, b| a * factor + b + offset
    let r2 = apply2(combine, 3, 4)
    let add100 = make_adder(100)
    let r3 = add100(23)
    closure_free(scale_add)
    closure_free(combine)
    closure_free(add100)

    // 2. Native C11 atomics, mutexes, bounded MPMC sync channel, and OS threads capturing handles
    let counter = atomic_new(0)
    let mu = mutex_new()
    let ch = sync_chan_new(16)

    let worker_count = 4
    let per_worker = 250
    let t1 = thread_spawn(|| {
        var i = 0
        while i < per_worker {
            atomic_add(counter, 1)
            i = i + 1
        }
        mutex_lock(mu)
        sync_chan_send(ch, 10)
        mutex_unlock(mu)
        return per_worker
    })
    let t2 = thread_spawn(|| {
        var i = 0
        while i < per_worker {
            atomic_add(counter, 1)
            i = i + 1
        }
        mutex_lock(mu)
        sync_chan_send(ch, 20)
        mutex_unlock(mu)
        return per_worker
    })
    let t3 = thread_spawn(|| {
        var i = 0
        while i < per_worker {
            atomic_add(counter, 1)
            i = i + 1
        }
        mutex_lock(mu)
        sync_chan_send(ch, 30)
        mutex_unlock(mu)
        return per_worker
    })
    let t4 = thread_spawn(|| {
        var i = 0
        while i < per_worker {
            atomic_add(counter, 1)
            i = i + 1
        }
        mutex_lock(mu)
        sync_chan_send(ch, 40)
        mutex_unlock(mu)
        return per_worker
    })

    let jsum = thread_join(t1) + thread_join(t2) + thread_join(t3) + thread_join(t4)
    let cas_ok = atomic_cas(counter, worker_count * per_worker, 1337)
    let final_atomic = atomic_load(counter)

    sync_chan_close(ch)
    var ch_sum = 0
    var n = 0
    while n < 4 {
        ch_sum = ch_sum + sync_chan_recv(ch)
        n = n + 1
    }
    let after_close = sync_chan_try_recv(ch, -1)

    sync_chan_free(ch)
    mutex_free(mu)
    atomic_free(counter)

    Stdout.writeln(r1)
    Stdout.writeln(r2)
    Stdout.writeln(r3)
    Stdout.writeln(jsum)
    Stdout.writeln(cas_ok)
    Stdout.writeln(final_atomic)
    Stdout.writeln(ch_sum)
    Stdout.writeln(after_close)
    return 0
}
"#,
    )
    .unwrap();

    let expected = "47\n30\n123\n1000\n1\n1337\n100\n-1\n";

    // A. Compile with native C11 release + ASan/UBSan and run!
    let bin_path = tmp.join("conc_closures_asan");
    let build_out = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            "--sanitize=address,undefined",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build asan");
    assert!(
        build_out.status.success(),
        "C11 ASan/UBSan build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let run_out = Command::new(&bin_path)
        .output()
        .expect("run conc_closures_asan");
    assert!(
        run_out.status.success(),
        "C11 ASan/UBSan run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout),
        expected,
        "C11 output mismatch"
    );

    // B. Run under Cranelift JIT (`tektite run --jit`) and verify exact parity!
    let jit_out = Command::new(tektite_bin())
        .args(["run", "--jit", src_path.to_str().unwrap()])
        .output()
        .expect("tektite run --jit");
    assert!(
        jit_out.status.success(),
        "Cranelift JIT run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&jit_out.stdout),
        String::from_utf8_lossy(&jit_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&jit_out.stdout),
        expected,
        "JIT output mismatch"
    );

    // C. Verify zero-runtime cross-compilation of capturing closures + threads to ALL 5 OS/arch targets
    //    AND valid Mach-O LC_CODE_SIGNATURE on macOS arm64!
    if Command::new("zig")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let all_five = [
            ("linux-x86_64", "elf-x86_64", ""),
            ("linux-arm64", "elf-aarch64", ""),
            ("macos-arm64", "macho-aarch64", ""),
            ("windows-x86_64", "pe-x86_64", ".exe"),
            ("windows-arm64", "pe-aarch64", ".exe"),
        ];
        for (alias, fmt_kind, ext) in all_five {
            let out = tmp.join(format!("conc_{alias}{ext}"));
            let st = Command::new(tektite_bin())
                .args([
                    "build",
                    "--release",
                    "--target",
                    alias,
                    src_path.to_str().unwrap(),
                    "-o",
                    out.to_str().unwrap(),
                ])
                .output()
                .expect("tektite cross conc build");
            assert!(
                st.status.success(),
                "cross-build failed for conc_closures {alias}:\n{}",
                String::from_utf8_lossy(&st.stderr)
            );
            assert_binary_format(&out, fmt_kind);
            if fmt_kind.starts_with("macho-") {
                let bytes = std::fs::read(&out).expect("read conc macho");
                tektite_codegen_clif::macho_sign::verify_macho_signature(&bytes)
                    .unwrap_or_else(|e| panic!("invalid Mach-O signature for conc {alias}: {e}"));
            }
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pure_tek_bubbletea_tui_jit_tests_and_release_binary_e2e() {
    let ex45 = repo_root().join("examples/45_bubbletea_tui.tek");
    // 1. Run headless Elm-architecture & Lipgloss unit tests under Cranelift JIT
    let test_out = Command::new(tektite_bin())
        .args(["test", ex45.to_str().unwrap()])
        .output()
        .expect("tektite test 45_bubbletea_tui");
    assert!(
        test_out.status.success(),
        "45_bubbletea_tui.tek JIT tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    // 2. Compile optimizing C11 native binary and verify `--once` Lipgloss snapshot output
    let tmp = std::env::temp_dir().join(format!("tk_bubbletea_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let bin = tmp.join("tek_dash");

    let build = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            ex45.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build 45_bubbletea_tui");
    assert!(
        build.status.success(),
        "45_bubbletea_tui.tek release build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&bin)
        .arg("--once")
        .output()
        .expect("run tek_dash --once");
    assert!(run.status.success());
    let frame = String::from_utf8_lossy(&run.stdout);
    assert!(
        frame.contains("TEKTITE BUBBLETEA"),
        "missing banner:\n{frame}"
    );
    assert!(
        frame.contains("Modules (8)"),
        "missing module list:\n{frame}"
    );
    assert!(frame.contains("std::tui"), "missing std::tui row:\n{frame}");
    assert!(
        frame.contains("Inspector (0%)"),
        "missing viewport pane:\n{frame}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pq_ssh_kex_unix_socket_and_streaming_mtls_e2e() {
    let tmp = std::env::temp_dir().join(format!("tk_pq_mtls_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");

    // 1. Verify `examples/48_pq_ssh_kex_and_mtls.tek` in Cranelift JIT (`test` & `run`) and C11 AOT (`build --release`)
    let ex48 = repo_root().join("examples/48_pq_ssh_kex_and_mtls.tek");
    let t48 = Command::new(tektite_bin())
        .args(["test", ex48.to_str().unwrap()])
        .output()
        .expect("tektite test 48");
    assert!(
        t48.status.success(),
        "48_pq_ssh_kex_and_mtls.tek test failed:\n{}\n{}",
        String::from_utf8_lossy(&t48.stdout),
        String::from_utf8_lossy(&t48.stderr)
    );

    let pq_bin = tmp.join("pq_ssh_bin");
    let b48 = Command::new(tektite_bin())
        .args([
            "build",
            "--release",
            ex48.to_str().unwrap(),
            "-o",
            pq_bin.to_str().unwrap(),
        ])
        .output()
        .expect("tektite build 48");
    assert!(
        b48.status.success(),
        "48_pq_ssh_kex_and_mtls.tek release build failed:\n{}",
        String::from_utf8_lossy(&b48.stderr)
    );
    let r48 = Command::new(&pq_bin).output().expect("run pq_ssh_bin");
    assert!(r48.status.success());
    assert!(
        String::from_utf8_lossy(&r48.stdout).contains("mlkem768x25519-sha256"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&r48.stdout)
    );

    // 2. Live Unix domain socket (`SSH_AUTH_SOCK` / CRI) roundtrip from compiled `.tek` (JIT + C11 AOT)
    #[cfg(unix)]
    {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let sock_path = tmp.join("agent.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let srv_t = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf)
                        && n > 0
                    {
                        let mut reply = Vec::with_capacity(13 + n);
                        reply.extend_from_slice(b"UNIX-ECHO-OK:");
                        reply.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(&reply);
                    }
                }
            }
        });

        let unix_tek = tmp.join("unix_client.tek");
        std::fs::write(
            &unix_tek,
            format!(
                r#"import std::net
pub fn main() -> i64 {{
    let fd = unix_connect_ms("{}", 2000)
    if fd < 0 {{ return 1 }}
    let req = buf_from_str("ssh-agent-ping")
    let _ = sock_write_buf(fd, req, 0, buf_len(req))
    let resp = buf_new(128)
    while sock_read_buf(fd, resp, 128) > 0 {{
        let _ = 0
    }}
    let _ = sock_close(fd)
    let out = buf_to_str(resp, 0, buf_len(resp))
    let _ = buf_free(req)
    let _ = buf_free(resp)
    let _ = str_print(out)
    return 0
}}
"#,
                sock_path.display()
            ),
        )
        .expect("write unix_client.tek");

        let jit_u = Command::new(tektite_bin())
            .args(["run", unix_tek.to_str().unwrap()])
            .output()
            .expect("jit unix_client");
        assert!(
            jit_u.status.success(),
            "JIT unix_client failed: {}",
            String::from_utf8_lossy(&jit_u.stderr)
        );
        assert!(
            String::from_utf8_lossy(&jit_u.stdout).contains("UNIX-ECHO-OK:ssh-agent-ping"),
            "unexpected JIT unix stdout: {}",
            String::from_utf8_lossy(&jit_u.stdout)
        );

        let unix_bin = tmp.join("unix_client_aot");
        assert!(
            Command::new(tektite_bin())
                .args([
                    "build",
                    "--release",
                    unix_tek.to_str().unwrap(),
                    "-o",
                    unix_bin.to_str().unwrap(),
                ])
                .status()
                .expect("build unix_client")
                .success()
        );
        let aot_u = Command::new(&unix_bin).output().expect("run unix_client");
        assert!(aot_u.status.success());
        assert!(
            String::from_utf8_lossy(&aot_u.stdout).contains("UNIX-ECHO-OK:ssh-agent-ping"),
            "unexpected AOT unix stdout: {}",
            String::from_utf8_lossy(&aot_u.stdout)
        );
        let _ = srv_t.join();
    }

    // 3. Live custom-CA mTLS + Post-Quantum `X25519MLKEM768` TLS 1.3 roundtrip from compiled `.tek`
    //    against OpenSSL 3.5 `s_server -groups X25519MLKEM768 -Verify 1` (JIT + C11 AOT)!
    let kem_list = Command::new("openssl")
        .args(["list", "-kem-algorithms"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    if kem_list.contains("X25519MLKEM768") {
        let run_ossl = |args: &[&str]| {
            let o = Command::new("openssl")
                .current_dir(&tmp)
                .args(args)
                .output()
                .expect("openssl");
            assert!(
                o.status.success(),
                "openssl {args:?} failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        };
        std::fs::write(
            tmp.join("srv.ext"),
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        std::fs::write(tmp.join("cli.ext"), "extendedKeyUsage=clientAuth\n").unwrap();
        run_ossl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "1",
            "-subj",
            "/CN=TektiteK8sCA",
        ]);
        run_ossl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "srv.key",
            "-out",
            "srv.csr",
            "-subj",
            "/CN=localhost",
        ]);
        run_ossl(&[
            "x509",
            "-req",
            "-in",
            "srv.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "srv.crt",
            "-days",
            "1",
            "-extfile",
            "srv.ext",
        ]);
        run_ossl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "cli.key",
            "-out",
            "cli.csr",
            "-subj",
            "/CN=tek-operator",
        ]);
        run_ossl(&[
            "x509",
            "-req",
            "-in",
            "cli.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "cli.crt",
            "-days",
            "1",
            "-extfile",
            "cli.ext",
        ]);

        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut ossl_srv = Command::new("openssl")
            .current_dir(&tmp)
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-cert",
                "srv.crt",
                "-key",
                "srv.key",
                "-CAfile",
                "ca.crt",
                "-Verify",
                "1",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
                "-www",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn openssl s_server");
        std::thread::sleep(Duration::from_millis(200));

        let mtls_tek = tmp.join("mtls_client.tek");
        std::fs::write(
            &mtls_tek,
            format!(
                r#"import std::net
pub fn main() -> i64 {{
    let ca = fs_read_str("{}/ca.crt")
    let cc = fs_read_str("{}/cli.crt")
    let ck = fs_read_str("{}/cli.key")
    let h = tls_dial_mtls("127.0.0.1", {port}, ca, cc, ck, 2000)
    if h <= 0 {{
        let _ = eprint_str(tls_error())
        return 1
    }}
    let kx = tls_kx(h)
    let req = buf_from_str("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
    let _ = tls_send_buf(h, req, 0, buf_len(req))
    let resp = buf_new(512)
    let n = tls_recv_buf(h, resp, 512)
    let _ = tls_hangup(h)
    let body = buf_to_str(resp, 0, n)
    let _ = buf_free(req)
    let _ = buf_free(resp)
    let _ = str_print(f"KX={{kx}}|{{body}}")
    return 0
}}
"#,
                tmp.display(),
                tmp.display(),
                tmp.display()
            ),
        )
        .expect("write mtls_client.tek");

        // JIT run
        let jit_m = Command::new(tektite_bin())
            .args(["run", mtls_tek.to_str().unwrap()])
            .output()
            .expect("jit mtls_client");
        assert!(
            jit_m.status.success(),
            "JIT mTLS failed: {}",
            String::from_utf8_lossy(&jit_m.stderr)
        );
        let jit_ms = String::from_utf8_lossy(&jit_m.stdout);
        assert!(
            jit_ms.contains("KX=X25519MLKEM768") && jit_ms.contains("HTTP/1.0 200 ok"),
            "unexpected JIT mTLS output: {jit_ms}"
        );

        // C11 AOT release binary run
        let mtls_bin = tmp.join("mtls_client_aot");
        let b_m = Command::new(tektite_bin())
            .args([
                "build",
                "--release",
                mtls_tek.to_str().unwrap(),
                "-o",
                mtls_bin.to_str().unwrap(),
            ])
            .output()
            .expect("build mtls_client");
        assert!(
            b_m.status.success(),
            "AOT mTLS build failed: {}",
            String::from_utf8_lossy(&b_m.stderr)
        );
        let aot_m = Command::new(&mtls_bin).output().expect("run mtls_client");
        assert!(
            aot_m.status.success(),
            "AOT mTLS exec failed: {}",
            String::from_utf8_lossy(&aot_m.stderr)
        );
        let aot_ms = String::from_utf8_lossy(&aot_m.stdout);
        assert!(
            aot_ms.contains("KX=X25519MLKEM768") && aot_ms.contains("HTTP/1.0 200 ok"),
            "unexpected AOT mTLS output: {aot_ms}"
        );

        let _ = ossl_srv.kill();
        let _ = ossl_srv.wait();
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
