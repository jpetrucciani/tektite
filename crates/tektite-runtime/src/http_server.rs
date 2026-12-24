//! Fast multi-threaded HTTP/1.1 keep-alive web server backed by native SQLite (`std::http` + `std::sqlite`).
//!
//! Endpoints:
//! - `GET /healthz`       -> 200 `{"status":"ok"}`
//! - `GET /readyz`        -> 200 `{"ready":true,"db":"sqlite"}` (executes live SQLite `SELECT 1`)
//! - `GET /api/v1/items`  -> 200 JSON list of items (`?limit=N`, default 100)
//! - `POST /api/v1/items` -> 201 JSON created item
//! - `GET /api/v1/items/{id}`    -> 200 JSON item or 404
//! - `DELETE /api/v1/items/{id}` -> 200 `{"deleted":true}` or 404
//! - `GET /api/v1/stats`  -> 200 JSON aggregate stats from SQLite

use crate::sqlite::{SqliteDb, SqliteError};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] SqliteError),
}

pub struct ServerHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl ServerHandle {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

/// Start the SQLite-backed HTTP/1.1 API server on `bind_addr` (blocking until shutdown).
pub fn serve_blocking(bind_addr: &str, db_path: &Path) -> Result<(), ServerError> {
    let db = SqliteDb::open(db_path)?;
    db.init_items_schema()?;
    let shared_db = Arc::new(Mutex::new(db));
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    eprintln!(
        "tektite-http listening on http://{local_addr} (db={})",
        db_path.display()
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    accept_loop(listener, shared_db, shutdown)
}

/// Spawn the SQLite-backed HTTP/1.1 server on a background thread (great for tests & benchmarks).
pub fn spawn_server(bind_addr: &str, db_path: &Path) -> Result<ServerHandle, ServerError> {
    let db = SqliteDb::open(db_path)?;
    db.init_items_schema()?;
    let shared_db = Arc::new(Mutex::new(db));
    let listener = TcpListener::bind(bind_addr)?;
    let addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh_clone = Arc::clone(&shutdown);
    crate::stdlib_abi::mark_multithreaded();
    std::thread::spawn(move || {
        let _ = accept_loop(listener, shared_db, sh_clone);
    });
    Ok(ServerHandle { addr, shutdown })
}

fn accept_loop(
    listener: TcpListener,
    db: Arc<Mutex<SqliteDb>>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), ServerError> {
    for stream in listener.incoming() {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = stream else { continue };
        let _ = stream.set_nodelay(true);
        let db_ref = Arc::clone(&db);
        std::thread::spawn(move || {
            let _ = handle_connection(stream, &db_ref);
        });
    }
    Ok(())
}

const HEALTHZ_KEEPALIVE_RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: keep-alive\r\n\r\n{\"status\":\"ok\"}";

fn handle_connection(mut stream: TcpStream, db: &Arc<Mutex<SqliteDb>>) -> std::io::Result<()> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let mut read_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut resp_buf = Vec::with_capacity(512);

    loop {
        let header_end = loop {
            if let Some(pos) = memchr::memmem::find(&read_buf, b"\r\n\r\n") {
                break pos + 4;
            }
            if read_buf.len() >= MAX_HEADER_BYTES {
                let _ = stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                return Ok(());
            }
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Ok(());
            }
            read_buf.extend_from_slice(&tmp[..n]);
        };

        // Strict RFC 9112 framing: reject bare LF, duplicate Content-Length, Transfer-Encoding,
        // malformed Content-Length, and oversize bodies to eliminate CL.CL / TE.CL smuggling.
        let hdr_bytes = &read_buf[..header_end - 4];
        let mut content_length: Option<usize> = None;
        let mut has_te = false;
        let mut bad_req = false;
        let mut close_conn = false;
        for (li, line) in hdr_bytes.split(|&b| b == b'\n').enumerate() {
            if li > 0 && !line.ends_with(b"\r") && li < hdr_bytes.split(|&b| b == b'\n').count() - 1
            {
                bad_req = true;
                break;
            }
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if li == 0 {
                continue;
            }
            if line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") {
                let val_bytes = line[15..].trim_ascii();
                if val_bytes.is_empty() || !val_bytes.iter().all(u8::is_ascii_digit) {
                    bad_req = true;
                    break;
                }
                let mut val = 0usize;
                for &b in val_bytes {
                    let Some(next) = val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(usize::from(b - b'0')))
                    else {
                        bad_req = true;
                        break;
                    };
                    val = next;
                }
                if content_length.is_some() {
                    bad_req = true;
                    break;
                }
                content_length = Some(val);
            } else if line.len() > 18 && line[..18].eq_ignore_ascii_case(b"transfer-encoding:") {
                has_te = true;
            } else if line.len() > 11
                && line[..11].eq_ignore_ascii_case(b"connection:")
                && line[11..].trim_ascii().eq_ignore_ascii_case(b"close")
            {
                close_conn = true;
            }
        }
        if bad_req || has_te {
            let _ = stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            return Ok(());
        }
        let content_length = content_length.unwrap_or(0);
        if content_length > MAX_BODY_BYTES {
            let _ = stream.write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            return Ok(());
        }

        let Some(total_len) = header_end.checked_add(content_length) else {
            return Ok(());
        };
        while read_buf.len() < total_len {
            let need = (total_len - read_buf.len()).min(tmp.len());
            let n = stream.read(&mut tmp[..need])?;
            if n == 0 {
                return Ok(());
            }
            read_buf.extend_from_slice(&tmp[..n]);
        }

        let first_line_end = memchr::memchr(b'\r', &read_buf[..header_end]).unwrap_or(header_end);
        let first_line = &read_buf[..first_line_end];

        // Zero-allocation fast path for `/healthz` keep-alive probes
        if !close_conn && first_line.starts_with(b"GET /healthz ") {
            stream.write_all(HEALTHZ_KEEPALIVE_RESP)?;
            if read_buf.len() == total_len {
                read_buf.clear();
            } else {
                read_buf.drain(..total_len);
            }
            continue;
        }

        let Ok(req_line_str) = std::str::from_utf8(first_line) else {
            break;
        };
        let mut parts = req_line_str.split_whitespace();
        let Some(method) = parts.next() else { break };
        let Some(target) = parts.next() else { break };
        let body = &read_buf[header_end..total_len];

        let (status, reason, resp_body) = route_request(method, target, body, db);
        let conn_hdr = if close_conn { "close" } else { "keep-alive" };
        resp_buf.clear();
        let _ = write!(
            resp_buf,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            resp_body.len()
        );
        resp_buf.extend_from_slice(resp_body.as_bytes());
        stream.write_all(&resp_buf)?;

        if read_buf.len() == total_len {
            read_buf.clear();
        } else {
            read_buf.drain(..total_len);
        }

        if close_conn {
            break;
        }
    }
    Ok(())
}

fn route_request(
    method: &str,
    target: &str,
    body: &[u8],
    db: &Arc<Mutex<SqliteDb>>,
) -> (u16, &'static str, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/healthz") => (200, "OK", r#"{"status":"ok"}"#.to_string()),
        ("GET", "/readyz") => {
            let ready = db.lock().ok().and_then(|g| g.ping().ok()).unwrap_or(false);
            if ready {
                (200, "OK", r#"{"ready":true,"db":"sqlite"}"#.to_string())
            } else {
                (
                    503,
                    "Service Unavailable",
                    r#"{"ready":false,"db":"unavailable"}"#.to_string(),
                )
            }
        }
        ("GET", "/api/v1/stats") => match db
            .lock()
            .map_err(|_| "lock")
            .and_then(|g| g.stats().map_err(|_| "sqlite"))
        {
            Ok(stats) => (
                200,
                "OK",
                serde_json::to_string(&stats).unwrap_or_else(|_| "{}".to_string()),
            ),
            Err(e) => (
                500,
                "Internal Server Error",
                json!({ "error": e }).to_string(),
            ),
        },
        ("GET", "/api/v1/items") => {
            let limit = parse_query_usize(query, "limit").unwrap_or(100);
            match db
                .lock()
                .map_err(|_| "lock")
                .and_then(|g| g.list_items(limit).map_err(|_| "sqlite"))
            {
                Ok(items) => (
                    200,
                    "OK",
                    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string()),
                ),
                Err(e) => (
                    500,
                    "Internal Server Error",
                    json!({ "error": e }).to_string(),
                ),
            }
        }
        ("POST", "/api/v1/items") => {
            #[derive(serde::Deserialize)]
            struct NewItemRef<'a> {
                name: &'a str,
                qty: i64,
                price: f64,
            }
            let Ok(new_item) = serde_json::from_slice::<NewItemRef<'_>>(body) else {
                return (
                    400,
                    "Bad Request",
                    r#"{"error":"invalid JSON body; expected {name, qty, price}"}"#.to_string(),
                );
            };
            match db.lock().map_err(|_| "lock").and_then(|g| {
                g.insert_item_id(new_item.name, new_item.qty, new_item.price)
                    .map_err(|_| "sqlite")
            }) {
                Ok(id) => (
                    201,
                    "Created",
                    format!(
                        "{{\"id\":{id},\"name\":{},\"qty\":{},\"price\":{}}}",
                        serde_json::to_string(new_item.name).unwrap_or_else(|_| "\"\"".to_string()),
                        new_item.qty,
                        new_item.price
                    ),
                ),
                Err(e) => (
                    500,
                    "Internal Server Error",
                    json!({ "error": e }).to_string(),
                ),
            }
        }
        ("GET", p) if p.starts_with("/api/v1/items/") => {
            let Some(id) = p.trim_start_matches("/api/v1/items/").parse::<i64>().ok() else {
                return (400, "Bad Request", r#"{"error":"invalid id"}"#.to_string());
            };
            match db
                .lock()
                .map_err(|_| "lock")
                .and_then(|g| g.get_item(id).map_err(|_| "sqlite"))
            {
                Ok(Some(row)) => (
                    200,
                    "OK",
                    serde_json::to_string(&row).unwrap_or_else(|_| "{}".to_string()),
                ),
                Ok(None) => (404, "Not Found", r#"{"error":"not found"}"#.to_string()),
                Err(e) => (
                    500,
                    "Internal Server Error",
                    json!({ "error": e }).to_string(),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/api/v1/items/") => {
            let Some(id) = p.trim_start_matches("/api/v1/items/").parse::<i64>().ok() else {
                return (400, "Bad Request", r#"{"error":"invalid id"}"#.to_string());
            };
            match db
                .lock()
                .map_err(|_| "lock")
                .and_then(|g| g.delete_item(id).map_err(|_| "sqlite"))
            {
                Ok(true) => (200, "OK", r#"{"deleted":true}"#.to_string()),
                Ok(false) => (404, "Not Found", r#"{"error":"not found"}"#.to_string()),
                Err(e) => (
                    500,
                    "Internal Server Error",
                    json!({ "error": e }).to_string(),
                ),
            }
        }
        _ => (
            404,
            "Not Found",
            r#"{"error":"route not found"}"#.to_string(),
        ),
    }
}

fn parse_query_usize(query: &str, key: &str) -> Option<usize> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return v.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_call(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.write_all(req.as_bytes()).expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read");
        out
    }

    #[test]
    fn http_server_healthz_readyz_and_sqlite_crud_endpoints() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("web.sqlite");
        let srv = spawn_server("127.0.0.1:0", &db_path).expect("spawn");

        let h = http_call(
            srv.addr,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(h.starts_with("HTTP/1.1 200 OK") && h.contains(r#"{"status":"ok"}"#));

        let r = http_call(
            srv.addr,
            "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(r.starts_with("HTTP/1.1 200 OK") && r.contains(r#""ready":true"#));

        let payload = r#"{"name":"tektite","qty":3,"price":12.5}"#;
        let post = http_call(
            srv.addr,
            &format!(
                "POST /api/v1/items HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            ),
        );
        assert!(post.starts_with("HTTP/1.1 201 Created") && post.contains(r#""id":1"#));

        let get1 = http_call(
            srv.addr,
            "GET /api/v1/items/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(get1.starts_with("HTTP/1.1 200 OK") && get1.contains("tektite"));

        let stats = http_call(
            srv.addr,
            "GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(stats.starts_with("HTTP/1.1 200 OK") && stats.contains(r#""item_count":1"#));

        let del = http_call(
            srv.addr,
            "DELETE /api/v1/items/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(del.starts_with("HTTP/1.1 200 OK") && del.contains(r#""deleted":true"#));

        srv.stop();
    }
}
