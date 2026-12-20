//! Native `std::http` client for calling remote REST / JSON APIs.
//!
//! - Uses a lightweight zero-reactor HTTP/1.1 `TcpStream` transport for `http://` URLs
//!   (sub-millisecond startup, zero async runtime initialized).
//! - Automatically upgrades to pure-Rust TLS (`reqwest::blocking` + `rustls`) for `https://` URLs.
//! - Includes configurable timeouts, retries with backoff on 5xx/transport errors, bearer auth,
//!   and dot-path JSON field extraction (e.g. `owner.login`, `stargazers_count`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HttpClientError {
    #[error("invalid URL `{0}`")]
    InvalidUrl(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS/HTTPS error: {0}")]
    Tls(String),
    #[error("HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct ApiRequestConfig {
    pub method: String,
    pub url: String,
    pub body: Option<String>,
    pub bearer_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub retries: u32,
}

impl Default for ApiRequestConfig {
    fn default() -> Self {
        Self {
            method: "GET".to_string(),
            url: String::new(),
            body: None,
            bearer_token: None,
            headers: BTreeMap::new(),
            timeout_ms: 5000,
            retries: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiCallReport {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub attempts: u32,
    pub elapsed_ms: f64,
    pub extracted: Option<Value>,
    pub data: Value,
}

/// Execute an HTTP or HTTPS JSON request with retries and optional dot-path extraction.
pub fn execute_api_request(
    cfg: &ApiRequestConfig,
    extract_field: Option<&str>,
) -> Result<ApiCallReport, HttpClientError> {
    let t0 = Instant::now();
    let max_attempts = cfg.retries.saturating_add(1);
    let mut last_err: Option<HttpClientError> = None;

    for attempt in 1..=max_attempts {
        let res = if cfg.url.starts_with("https://") {
            send_https(cfg)
        } else if cfg.url.starts_with("http://") {
            send_http_plain(cfg)
        } else {
            return Err(HttpClientError::InvalidUrl(cfg.url.clone()));
        };

        match res {
            Ok((status, raw_body)) => {
                if status >= 500 && attempt < max_attempts {
                    std::thread::sleep(Duration::from_millis(25 * u64::from(attempt)));
                    last_err = Some(HttpClientError::HttpStatus {
                        status,
                        body: raw_body,
                    });
                    continue;
                }
                let data: Value = serde_json::from_str(&raw_body)
                    .unwrap_or_else(|_| Value::String(raw_body.clone()));
                let extracted = extract_field.and_then(|path| extract_json_path(&data, path));
                return Ok(ApiCallReport {
                    method: cfg.method.clone(),
                    url: cfg.url.clone(),
                    status,
                    attempts: attempt,
                    elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                    extracted,
                    data,
                });
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < max_attempts {
                    std::thread::sleep(Duration::from_millis(25 * u64::from(attempt)));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| HttpClientError::InvalidUrl(cfg.url.clone())))
}

/// Extract a dot-separated field path from a JSON value (e.g. `"owner.login"` or `"items.0.name"`).
#[must_use]
pub fn extract_json_path(val: &Value, path: &str) -> Option<Value> {
    let mut cur = val;
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        if let Ok(idx) = seg.parse::<usize>()
            && let Some(elem) = cur.as_array().and_then(|a| a.get(idx))
        {
            cur = elem;
            continue;
        }
        cur = cur.get(seg)?;
    }
    Some(cur.clone())
}

fn send_http_plain(cfg: &ApiRequestConfig) -> Result<(u16, String), HttpClientError> {
    let rest = cfg
        .url
        .strip_prefix("http://")
        .ok_or_else(|| HttpClientError::InvalidUrl(cfg.url.clone()))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let connect_addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };

    let bad_target = |s: &str| {
        s.bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b' ' | b'\t' | 0) || b < 0x20 || b == 0x7f)
    };
    let bad_hdr_val = |s: &str| s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
    let method_up = cfg.method.to_ascii_uppercase();
    if method_up.is_empty()
        || !method_up
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || bad_target(path)
        || bad_target(host_port)
    {
        return Err(HttpClientError::InvalidUrl(
            "invalid characters in HTTP request target/method/host".to_string(),
        ));
    }
    if let Some(tok) = &cfg.bearer_token
        && bad_hdr_val(tok)
    {
        return Err(HttpClientError::InvalidUrl(
            "invalid characters in bearer token".to_string(),
        ));
    }
    for (k, v) in &cfg.headers {
        if k.is_empty() || bad_target(k) || k.contains(':') || bad_hdr_val(v) {
            return Err(HttpClientError::InvalidUrl(
                "invalid characters in HTTP request header".to_string(),
            ));
        }
    }

    let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
    let mut addrs = std::net::ToSocketAddrs::to_socket_addrs(&connect_addr)?;
    let sock_addr = addrs
        .next()
        .ok_or_else(|| HttpClientError::InvalidUrl(format!("failed to resolve {connect_addr}")))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let body_bytes = cfg.body.as_deref().unwrap_or("").as_bytes();
    let mut req = format!(
        "{method_up} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: tektite-http/0.1\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(tok) = &cfg.bearer_token
        && !tok.is_empty()
    {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in &cfg.headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    let mut wire = req.into_bytes();
    wire.extend_from_slice(body_bytes);
    stream.write_all(&wire)?;

    const MAX_HEADER_LINE: u64 = 16 * 1024;
    const MAX_HEADERS: usize = 128;
    const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

    let mut reader = BufReader::new(stream);
    let mut status_buf = Vec::new();
    let _ = reader
        .by_ref()
        .take(MAX_HEADER_LINE)
        .read_until(b'\n', &mut status_buf)?;
    let status_line = String::from_utf8_lossy(&status_buf);
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HttpClientError::InvalidUrl(format!("bad HTTP status: {status_line}")))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut hdr_count = 0usize;
    loop {
        let mut hbuf = Vec::new();
        let n = reader
            .by_ref()
            .take(MAX_HEADER_LINE)
            .read_until(b'\n', &mut hbuf)?;
        if n == 0 || hbuf == b"\r\n" || hbuf == b"\n" {
            break;
        }
        hdr_count += 1;
        if hdr_count > MAX_HEADERS {
            return Err(HttpClientError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many HTTP response headers",
            )));
        }
        let h = String::from_utf8_lossy(&hbuf);
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        read_chunked_body(&mut reader, MAX_BODY_BYTES)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(HttpClientError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP response Content-Length exceeds 32 MiB cap",
            )));
        }
        let mut buf = Vec::with_capacity(len.min(65536));
        reader.take(len as u64).read_to_end(&mut buf)?;
        String::from_utf8_lossy(&buf).into_owned()
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_BODY_BYTES as u64) + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_BODY_BYTES {
            return Err(HttpClientError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP response body exceeds 32 MiB cap",
            )));
        }
        String::from_utf8_lossy(&buf).into_owned()
    };

    Ok((status, body))
}

fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let mut sz_buf = Vec::new();
        if reader.by_ref().take(1024).read_until(b'\n', &mut sz_buf)? == 0 {
            break;
        }
        let sz_line = String::from_utf8_lossy(&sz_buf);
        let hex = sz_line.split(';').next().unwrap_or("").trim();
        let Ok(mut rem) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if rem == 0 {
            break;
        }
        if out.len().saturating_add(rem) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunked HTTP response exceeds size cap",
            ));
        }
        while rem > 0 {
            let take = rem.min(tmp.len());
            reader.read_exact(&mut tmp[..take])?;
            out.extend_from_slice(&tmp[..take]);
            rem -= take;
        }
        let mut crlf = Vec::new();
        let _ = reader.by_ref().take(64).read_until(b'\n', &mut crlf);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn send_https(cfg: &ApiRequestConfig) -> Result<(u16, String), HttpClientError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(cfg.timeout_ms.max(100)))
        .user_agent("tektite-http/0.1")
        .build()
        .map_err(|e| HttpClientError::Tls(e.to_string()))?;

    let method = reqwest::Method::from_bytes(cfg.method.to_ascii_uppercase().as_bytes())
        .map_err(|e| HttpClientError::InvalidUrl(e.to_string()))?;
    let mut builder = client
        .request(method, &cfg.url)
        .header("Accept", "application/json");
    if let Some(tok) = &cfg.bearer_token
        && !tok.is_empty()
    {
        builder = builder.bearer_auth(tok);
    }
    for (k, v) in &cfg.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    if let Some(body) = &cfg.body
        && !body.is_empty()
    {
        builder = builder
            .header("Content-Type", "application/json")
            .body(body.clone());
    }
    let resp = builder
        .send()
        .map_err(|e| HttpClientError::Tls(e.to_string()))?;
    let status = resp.status().as_u16();
    let text = resp
        .text()
        .map_err(|e| HttpClientError::Tls(e.to_string()))?;
    Ok((status, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_server::spawn_server;

    #[test]
    fn http_client_calls_live_json_api_and_extracts_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("api.sqlite");
        let srv = spawn_server("127.0.0.1:0", &db).expect("spawn");

        // POST an item
        let post_cfg = ApiRequestConfig {
            method: "POST".to_string(),
            url: format!("http://{}/api/v1/items", srv.addr),
            body: Some(r#"{"name":"tektite-cli","qty":7,"price":19.5}"#.to_string()),
            ..ApiRequestConfig::default()
        };
        let post_rep = execute_api_request(&post_cfg, Some("name")).expect("post");
        assert_eq!(post_rep.status, 201);
        assert_eq!(
            post_rep.extracted,
            Some(Value::String("tektite-cli".into()))
        );

        // GET stats and extract item_count
        let get_cfg = ApiRequestConfig {
            method: "GET".to_string(),
            url: format!("http://{}/api/v1/stats", srv.addr),
            ..ApiRequestConfig::default()
        };
        let get_rep = execute_api_request(&get_cfg, Some("item_count")).expect("get");
        assert_eq!(get_rep.status, 200);
        assert_eq!(get_rep.extracted, Some(Value::from(1)));

        srv.stop();
    }
}
