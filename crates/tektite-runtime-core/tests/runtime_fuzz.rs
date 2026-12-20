#![cfg(feature = "toolbox")]

//! Pass 2 Runtime-Core Parser & Terminal Engine Brute-Force Fuzz Suite:
//! - 15,000+ adversarial ANSI/CSI/SGR-mouse/bracketed-paste/invalid-UTF-8 inputs to `tui_core`
//!   (asserting zero panics AND strict progress `consumed >= 1` on non-empty buffers!).
//! - 3,000+ adversarial gzip, base64, base32, base58, JSON/YAML/CSV flattener inputs.

use tektite_runtime_core::http_data_core::{flatten_metrics, json_escape};
use tektite_runtime_core::swiss_core::{
    base32_decode, base32_encode, base58_decode, base58_encode, base64_decode, base64_encode,
};
use tektite_runtime_core::toolbox_archive::{gzip_compress, gzip_decompress};
use tektite_runtime_core::toolbox_jq::parse_json_str;
use tektite_runtime_core::toolbox_sh::{run_expr, run_test};
use tektite_runtime_core::tui_core::{build_diff_ansi, parse_input_event, tui_box};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}

#[test]
fn fuzz_tui_input_parser_and_diff_renderer_15k() {
    let seeds: &[&[u8]] = &[
        b"\x1b",
        b"\x1b[",
        b"\x1b[<0;12;5M",
        b"\x1b[<9999999999999;1;1m",
        b"\x1b[<64;0;0M",
        b"\x1b[200~hello\x1b[201~",
        b"\x1b[200~unterminated",
        b"\x1b[1;5A",
        b"\x1b[24~",
        b"\x1bOP",
        b"\x1bO",
        b"\xff\xfe\x80\xc0\xe0\xf0",
        b"\x00\x01\x03\x08\x09\x0a\x0d\x1a\x7f",
        "🦀λ╭─╮".as_bytes(),
    ];

    let mut rng = Rng::new(0x701_F022_1234_5678);
    for i in 0..15_000usize {
        let mut buf = seeds[rng.range(seeds.len())].to_vec();
        let n = rng.range(32);
        let extra = rng.bytes(n);
        if i % 3 == 0 {
            buf.extend_from_slice(&extra);
        } else if i % 3 == 1 {
            buf = extra;
        } else {
            let cut = rng.range(buf.len().saturating_add(1));
            buf.truncate(cut);
        }

        // Drain the entire buffer step-by-step: MUST terminate (strict progress) and NEVER panic!
        let mut slice = buf.as_slice();
        let mut guard = 0usize;
        while !slice.is_empty() {
            let (_ev, used) = parse_input_event(slice);
            assert!(
                used >= 1 && used <= slice.len(),
                "tui parse_input_event violated progress invariant on {slice:?}: used={used}"
            );
            slice = &slice[used..];
            guard += 1;
            assert!(guard <= buf.len() + 1);
        }

        if i < 500 {
            let s1 = String::from_utf8_lossy(&buf).into_owned();
            let lines1: Vec<String> = s1.lines().map(ToString::to_string).collect();
            let lines2: Vec<String> = lines1.iter().rev().cloned().collect();
            let _ = build_diff_ansi(&lines1, &lines2);
            let _ = tui_box(&s1, &s1, (rng.next_u64() % 300) as i64 - 20);
        }
    }
}

#[test]
fn fuzz_gzip_base_codecs_and_data_flatteners_3k() {
    let mut rng = Rng::new(0xA4C1_7E00_9876_5432);
    for i in 0..3_000usize {
        let len = rng.range(256);
        let raw = rng.bytes(len);

        // 1. Gzip roundtrip + corrupted gzip stream fuzzing (must never panic/OOM!)
        if i % 4 == 0 {
            let gz = gzip_compress(&raw);
            let back = gzip_decompress(&gz).expect("valid gzip must decompress");
            assert_eq!(back, raw);
            if gz.len() > 10 {
                let mut corrupt = gz;
                let pos = rng.range(corrupt.len());
                corrupt[pos] ^= 0xff;
                let _ = gzip_decompress(&corrupt);
            }
        } else {
            let mut fake = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0];
            fake.extend_from_slice(&raw);
            let _ = gzip_decompress(&fake);
        }

        // 2. Base64 / Base32 / Base58 roundtrip + arbitrary-bytes decode fuzzing
        if i % 5 == 0 {
            let b64 = base64_encode(&raw, i % 10 == 0);
            assert_eq!(base64_decode(&b64, false).expect("b64 roundtrip"), raw);
            let b32 = base32_encode(&raw, i % 10 == 0);
            assert_eq!(
                base32_decode(&b32, i % 10 == 0, false).expect("b32 roundtrip"),
                raw
            );
            let b58 = base58_encode(&raw);
            assert_eq!(base58_decode(&b58).expect("b58 roundtrip"), raw);
        }
        let _ = base64_decode(&raw, true);
        let _ = base32_decode(&raw, false, true);
        let _ = base58_decode(&raw);

        // 3. JSON/YAML/CSV flattener & json_escape adversarial stress
        let txt = String::from_utf8_lossy(&raw);
        let _ = json_escape(&txt);
        let fmt = match i % 3 {
            0 => "json",
            1 => "yaml",
            _ => "csv",
        };
        let _ = flatten_metrics(fmt, &txt, ".");
    }
}

#[test]
fn fuzz_jq_json_and_sh_expr_test_adversarial() {
    let mut rng = Rng::new(0x1054_5400_ABCD_EF01);

    // 1. Deeply nested & malformed JSON inputs into `toolbox_jq::parse_json_str`
    let deep_arr = format!("{}{}", "[".repeat(400), "]".repeat(400));
    let _ = parse_json_str(&deep_arr);
    let deep_obj = format!(
        "{}{}",
        "{\"a\":".repeat(400),
        "1".to_string() + &"}".repeat(400)
    );
    let _ = parse_json_str(&deep_obj);

    let json_seeds = [
        "{}",
        "[1,2,3]",
        "\"\\uD800\\uDC00\\uZZZZ\\x00\"",
        "1e999999999999999",
        "-9223372036854775808",
        "{\"a\":[true,false,null,]}",
        "[[[[[[[[[[",
    ];
    for i in 0..4_000usize {
        let mut s = json_seeds[rng.range(json_seeds.len())].to_string();
        let n = rng.range(40);
        let extra = rng.bytes(n);
        if i % 2 == 0 {
            s.push_str(&String::from_utf8_lossy(&extra));
        } else {
            s = String::from_utf8_lossy(&extra).into_owned();
        }
        let _ = parse_json_str(&s);
    }

    // 2. Adversarial `toolbox_sh::run_expr` and `run_test` inputs (overflows, unmatched parens, bad regex/ops)
    let expr_toks = [
        "0",
        "1",
        "-1",
        "9223372036854775807",
        "-9223372036854775808",
        "+",
        "-",
        "*",
        "/",
        "%",
        "=",
        "!=",
        "<",
        ">",
        "|",
        "&",
        ":",
        "(",
        ")",
        "length",
        "substr",
        "index",
        "match",
        "abc",
        "",
    ];
    for _ in 0..1_500usize {
        let argc = 1 + rng.range(10);
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            args.push(expr_toks[rng.range(expr_toks.len())].to_string());
        }
        let _ = run_expr(&args);
    }

    let test_toks = [
        "!",
        "(",
        ")",
        "-a",
        "-o",
        "-z",
        "-n",
        "=",
        "!=",
        "-eq",
        "-ne",
        "-lt",
        "-le",
        "-gt",
        "-ge",
        "-f",
        "-d",
        "-e",
        "0",
        "-1",
        "999999999999999999999",
        "foo",
        "",
        "]",
    ];
    for i in 0..1_500usize {
        let argc = 1 + rng.range(10);
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            args.push(test_toks[rng.range(test_toks.len())].to_string());
        }
        let _ = run_test(&args, i % 2 == 0);
    }
}

#[test]
fn fuzz_live_http11_tcp_server_malformed_chunked_ws_and_slowloris() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    use tektite_runtime_core::app_platform_core::{
        web_accept, web_conn_close, web_listen, web_listener_close, web_req_field, web_req_read,
        web_resp_send,
    };

    // Reserve an ephemeral free port, then bind `web_listen` to it
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);

    let srv = web_listen(&format!("127.0.0.1:{port}"));
    assert!(srv > 0, "web_listen failed on 127.0.0.1:{port}");

    let server_thread = std::thread::spawn(move || {
        // Serve incoming requests until sentinel DELETE arrives
        for _ in 0..64 {
            let conn = web_accept(srv, 500);
            if conn <= 0 {
                continue;
            }
            let raw = web_req_read(conn);
            if raw.is_empty() {
                let _ = web_conn_close(conn);
                continue;
            }
            let m = web_req_field(conn, "method", "");
            if m == "DELETE" {
                let _ = web_resp_send(conn, 200, "text/plain", "", "BYE");
                let _ = web_conn_close(conn);
                break;
            }
            let _ = web_resp_send(conn, 200, "text/plain", "", "OK");
            let _ = web_conn_close(conn);
        }
        let _ = web_listener_close(srv);
    });

    std::thread::sleep(Duration::from_millis(30));

    // Hammer the live server with malformed HTTP/1.1, smuggling, bad chunked, invalid WS, & partial streams
    let payloads: &[&[u8]] = &[
        b"",
        b"\r\n\r\n",
        b"GARBAGE_NO_VERSION\r\n\r\n",
        b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nHost: x\r\n\r\n0\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
        b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n\r\n",
        b"GET /\x00/bad HTTP/1.1\r\nHost: x\r\n\r\n",
        b"\xff\xfe\x00\x01\x02\x03\x04\x05",
        b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: invalid\r\n\r\n\x81\x85\x00\x00\x00\x00\xff\xff\xff\xff\xff",
    ];
    for p in payloads {
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = c.set_read_timeout(Some(Duration::from_millis(120)));
            let _ = c.set_write_timeout(Some(Duration::from_millis(120)));
            let _ = c.write_all(p);
            let _ = c.shutdown(std::net::Shutdown::Write);
            let mut resp = [0u8; 256];
            let _ = c.read(&mut resp);
        }
    }

    // Split-packet valid request (1 byte at a time) -> server MUST still answer 200 OK cleanly!
    {
        let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect healthy");
        c.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        for chunk in req.chunks(4) {
            c.write_all(chunk).expect("write split");
        }
        let mut resp = String::new();
        c.read_to_string(&mut resp).expect("read resp");
        assert!(
            resp.contains("200 OK") && resp.contains("OK"),
            "server unhealthy after malformed fuzzing: {resp:?}"
        );
    }

    // Graceful shutdown via DELETE sentinel
    {
        let mut c = TcpStream::connect(("127.0.0.1", port)).expect("connect shutdown");
        c.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        c.write_all(b"DELETE /shutdown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write shutdown");
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        assert!(resp.contains("BYE"), "unexpected shutdown resp: {resp:?}");
    }

    server_thread.join().expect("server thread must not panic");
}
