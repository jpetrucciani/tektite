//! High-concurrency HTTP/1.1 keep-alive reverse proxy + lock-free atomic rate-limiter
//! with built-in `std::trace` Perfetto flight recorder endpoint (`/proxy/trace`).
//!
//! Uses zero-allocation raw byte-buffer HTTP/1.1 framing (`memchr::memmem`) for single-`read` /
//! single-`write_all` forwarding with persistent per-worker upstream keep-alive connections.

use crate::trace::FlightRecorder;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct ProxyHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl ProxyHandle {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

struct AtomicRateLimiter {
    max_per_sec: u64,
    window_sec: AtomicU64,
    count: AtomicU64,
}

impl AtomicRateLimiter {
    fn new(max_per_sec: u64) -> Self {
        Self {
            max_per_sec,
            window_sec: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    #[inline]
    fn allow(&self) -> bool {
        if self.max_per_sec == 0 {
            return true;
        }
        let c = self.count.fetch_add(1, Ordering::Relaxed);
        // Only refresh wall-clock window every 64 requests or when approaching the limit
        // (eliminates per-request `clock_gettime` syscall overhead under load).
        if (c & 63) == 0 || c >= self.max_per_sec {
            let now_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let prev_s = self.window_sec.load(Ordering::Relaxed);
            if now_s != prev_s
                && self
                    .window_sec
                    .compare_exchange(prev_s, now_s, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                self.count.store(1, Ordering::Relaxed);
                return true;
            }
            return c < self.max_per_sec;
        }
        true
    }
}

/// Start a blocking reverse proxy listening on `bind_addr`, forwarding to `upstream_addr`.
pub fn serve_proxy_blocking(
    bind_addr: &str,
    upstream_addr: &str,
    rate_limit_rps: u64,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let local = listener.local_addr()?;
    eprintln!("tektite-proxy listening on http://{local} -> http://{upstream_addr}");
    let shutdown = Arc::new(AtomicBool::new(false));
    proxy_accept_loop(
        listener,
        upstream_addr.to_string(),
        Arc::new(AtomicRateLimiter::new(rate_limit_rps)),
        Arc::new(FlightRecorder::new(512)),
        shutdown,
    )
}

/// Spawn reverse proxy in background (used in tests & benchmarks).
pub fn spawn_proxy(
    bind_addr: &str,
    upstream_addr: &str,
    rate_limit_rps: u64,
) -> std::io::Result<ProxyHandle> {
    let listener = TcpListener::bind(bind_addr)?;
    let addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = Arc::clone(&shutdown);
    let up = upstream_addr.to_string();
    crate::stdlib_abi::mark_multithreaded();
    std::thread::spawn(move || {
        let _ = proxy_accept_loop(
            listener,
            up,
            Arc::new(AtomicRateLimiter::new(rate_limit_rps)),
            Arc::new(FlightRecorder::new(512)),
            sh,
        );
    });
    Ok(ProxyHandle { addr, shutdown })
}

fn proxy_accept_loop(
    listener: TcpListener,
    upstream: String,
    limiter: Arc<AtomicRateLimiter>,
    recorder: Arc<FlightRecorder>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<()> {
    for stream in listener.incoming() {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(client) = stream else { continue };
        let _ = client.set_nodelay(true);
        let up = upstream.clone();
        let lim = Arc::clone(&limiter);
        let rec = Arc::clone(&recorder);
        std::thread::spawn(move || {
            let _ = handle_proxy_conn(client, &up, &lim, &rec);
        });
    }
    Ok(())
}

/// Read one complete HTTP/1.1 message (headers + Content-Length body) into `buf`, returning
/// `(header_end_exclusive, total_msg_len)`. Leaves any pipelined trailing bytes untouched.
fn read_http_message(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<(usize, usize)>> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = memchr::memmem::find(buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers exceed 64 KiB cap",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let content_len = parse_content_length_strict(&buf[..header_end])?;
    if content_len > MAX_BODY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP body exceeds 16 MiB cap",
        ));
    }
    let total_len = header_end.checked_add(content_len).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "HTTP length overflow")
    })?;
    while buf.len() < total_len {
        let need = (total_len - buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..need])?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(Some((header_end, total_len)))
}

#[inline]
fn parse_content_length_strict(headers: &[u8]) -> std::io::Result<usize> {
    let mut found: Option<usize> = None;
    for line in headers.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 18 && line[..18].eq_ignore_ascii_case(b"transfer-encoding:") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Transfer-Encoding rejected to prevent TE/CL desync",
            ));
        }
        if line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") {
            let digits = line[15..].trim_ascii();
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "malformed Content-Length",
                ));
            }
            let mut val = 0usize;
            for &b in digits {
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(usize::from(b - b'0')))
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "Content-Length overflow",
                        )
                    })?;
            }
            if found.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "duplicate Content-Length rejected",
                ));
            }
            found = Some(val);
        }
    }
    Ok(found.unwrap_or(0))
}

#[inline]
fn has_connection_close(headers: &[u8]) -> bool {
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 11 && line[..11].eq_ignore_ascii_case(b"connection:") {
            let v = line[11..].trim_ascii();
            return v.eq_ignore_ascii_case(b"close");
        }
    }
    false
}

fn handle_proxy_conn(
    mut client: TcpStream,
    upstream_addr: &str,
    limiter: &AtomicRateLimiter,
    recorder: &FlightRecorder,
) -> std::io::Result<()> {
    let mut upstream_conn: Option<TcpStream> = None;
    let mut req_buf = Vec::with_capacity(4096);
    let mut resp_buf = Vec::with_capacity(4096);
    let mut local_reqs: u64 = 0;

    while let Some((req_hdr_end, req_total)) = read_http_message(&mut client, &mut req_buf)? {
        let req_bytes = &req_buf[..req_total];
        let req_hdrs = &req_bytes[..req_hdr_end];
        let close_conn = has_connection_close(req_hdrs);

        // Fast check for local `/proxy/` management endpoints
        if req_hdrs.starts_with(b"GET /proxy/") {
            let target_end = req_hdrs[4..]
                .iter()
                .position(|&b| b == b' ')
                .map_or(req_hdrs.len(), |p| p + 4);
            let target = &req_hdrs[4..target_end];
            if target == b"/proxy/healthz" {
                write_json_resp(&mut client, 200, "OK", r#"{"proxy":"ok"}"#, close_conn)?;
                req_buf.drain(..req_total);
                if close_conn {
                    break;
                }
                continue;
            }
            if target == b"/proxy/trace" {
                let trace_json = recorder.export_perfetto_json().to_string();
                write_json_resp(&mut client, 200, "OK", &trace_json, close_conn)?;
                req_buf.drain(..req_total);
                if close_conn {
                    break;
                }
                continue;
            }
        }

        // Token-bucket rate limit check
        if !limiter.allow() {
            write_json_resp(
                &mut client,
                429,
                "Too Many Requests",
                r#"{"error":"rate_limited"}"#,
                close_conn,
            )?;
            req_buf.drain(..req_total);
            if close_conn {
                break;
            }
            continue;
        }

        // Sample Perfetto flight-recorder spans (always records first request per worker + every 8th)
        // to keep `/proxy/trace` populated with zero cross-core atomic contention on hot paths.
        let trace_this = (local_reqs & 7) == 0;
        local_reqs += 1;
        if trace_this {
            let _ = recorder.begin_span("proxy.forward", "http");
        }

        // Reuse persistent upstream keep-alive TCP connection per client worker!
        if upstream_conn.is_none()
            && let Ok(s) = TcpStream::connect(upstream_addr)
        {
            let _ = s.set_nodelay(true);
            upstream_conn = Some(s);
        }
        let Some(up) = upstream_conn.as_mut() else {
            if trace_this {
                recorder.end_span("proxy.forward", "http");
            }
            write_json_resp(
                &mut client,
                502,
                "Bad Gateway",
                r#"{"error":"upstream_unreachable"}"#,
                close_conn,
            )?;
            req_buf.drain(..req_total);
            if close_conn {
                break;
            }
            continue;
        };

        // Zero-copy raw forward to upstream in ONE write_all syscall
        if up.write_all(req_bytes).is_err() {
            if trace_this {
                recorder.end_span("proxy.forward", "http");
            }
            write_json_resp(
                &mut client,
                502,
                "Bad Gateway",
                r#"{"error":"upstream_write_failed"}"#,
                close_conn,
            )?;
            break;
        }
        req_buf.drain(..req_total);

        // Read upstream HTTP/1.1 response & forward in ONE write_all syscall
        let Some((_resp_hdr_end, resp_total)) = read_http_message(up, &mut resp_buf)? else {
            if trace_this {
                recorder.end_span("proxy.forward", "http");
            }
            break;
        };
        client.write_all(&resp_buf[..resp_total])?;
        resp_buf.drain(..resp_total);
        if trace_this {
            recorder.end_span("proxy.forward", "http");
        }

        if close_conn {
            break;
        }
    }
    Ok(())
}

fn write_json_resp(
    client: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
    close_conn: bool,
) -> std::io::Result<()> {
    let ch = if close_conn { "close" } else { "keep-alive" };
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {ch}\r\n\r\n{body}",
        body.len()
    );
    client.write_all(msg.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_server::spawn_server;

    fn http_get(addr: SocketAddr, path: &str) -> String {
        let mut s = TcpStream::connect(addr).expect("connect");
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("read");
        resp
    }

    #[test]
    fn reverse_proxy_forwards_and_records_perfetto_trace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("up.sqlite");
        let upstream = spawn_server("127.0.0.1:0", &db).expect("upstream");
        let proxy = spawn_proxy("127.0.0.1:0", &upstream.addr.to_string(), 10_000).expect("proxy");

        let r1 = http_get(proxy.addr, "/proxy/healthz");
        assert!(r1.contains(r#"{"proxy":"ok"}"#));

        let r2 = http_get(proxy.addr, "/healthz");
        assert!(r2.contains(r#"{"status":"ok"}"#));

        let r3 = http_get(proxy.addr, "/proxy/trace");
        assert!(r3.contains("traceEvents") && r3.contains("proxy.forward"));

        proxy.stop();
        upstream.stop();
    }
}
