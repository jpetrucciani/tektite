//! Production application-platform runtime primitives for standalone static Tektite binaries:
//! - Ergonomic HTTP router (`:param`, `*wildcard`, CORS, query/header helpers)
//! - Plain TCP AND native `rustls` HTTPS/TLS HTTP/1.1 server
//! - Realtime Server-Sent Events (SSE) and RFC 6455 WebSocket server
//! - L7 HTTP reverse proxy forwarder
//! - Structured leveled logger (`pretty` on TTY, `json` in containers/pipes)
//! - Layered config + `.env` loader (TOML/YAML/JSON + env prefix override)
//! - Token-bucket rate limiter, exponential backoff with jitter, 5-field cron matcher, & file watcher

use crate::coreutils_core::io_isatty;
#[cfg(feature = "tls")]
use crate::swiss_core::base64_decode;
use crate::swiss_core::base64_encode;
use crate::toolbox_hash_net::sha1_bytes_hex;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
use std::os::fd::FromRawFd;
#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
fn next_id() -> i64 {
    NEXT_HANDLE.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// 1. Web Router, Path Params, Query String, Headers, CORS, & L7 Proxy Forwarder
// ============================================================================

#[derive(Clone)]
enum FastRouteAction {
    Dynamic,
    StaticWire {
        ka: Vec<u8>,
        close: Vec<u8>,
        gz_ka: Vec<u8>,
        gz_close: Vec<u8>,
    },
    AssetIfNoCookie {
        cookie_name: String,
        asset_id: i64,
    },
}

#[derive(Clone)]
enum PatternSeg {
    Lit(Vec<u8>),
    Param,
    Wildcard,
}

fn parse_pattern_segs(pattern: &str) -> Vec<PatternSeg> {
    let trimmed = pattern.trim_matches('/');
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('/')
        .map(|s| {
            if s.starts_with(':') {
                PatternSeg::Param
            } else if s.starts_with('*') {
                PatternSeg::Wildcard
            } else {
                PatternSeg::Lit(s.as_bytes().to_vec())
            }
        })
        .collect()
}

fn method_id_to_str(method_id: i64) -> &'static str {
    match method_id {
        1 => "GET",
        2 => "POST",
        3 => "PUT",
        4 => "DELETE",
        5 => "PATCH",
        6 => "HEAD",
        7 => "OPTIONS",
        _ => "ANY",
    }
}

fn method_str_to_id(method: &str) -> i64 {
    if method.eq_ignore_ascii_case("GET") {
        1
    } else if method.eq_ignore_ascii_case("POST") {
        2
    } else if method.eq_ignore_ascii_case("PUT") {
        3
    } else if method.eq_ignore_ascii_case("DELETE") {
        4
    } else if method.eq_ignore_ascii_case("PATCH") {
        5
    } else if method.eq_ignore_ascii_case("HEAD") {
        6
    } else if method.eq_ignore_ascii_case("OPTIONS") {
        7
    } else {
        0
    }
}

/// Zero-allocation segment matcher writing `(start_off, len)` pairs into `out_spans`.
/// Returns `Some(n_ints_written)` on match (`2 * num_params`), `None` on mismatch.
fn match_segs_zero_alloc(segs: &[PatternSeg], path: &[u8], out_spans: &mut [i64]) -> Option<usize> {
    let mut pos = 0usize;
    let n = path.len();
    while pos < n && path[pos] == b'/' {
        pos += 1;
    }
    let mut written = 0usize;
    let mut si = 0usize;
    while si < segs.len() {
        match &segs[si] {
            PatternSeg::Wildcard => {
                // Capture remaining path (excluding trailing slash only if empty).
                let start = pos;
                let mut end = n;
                if end > start && path[end - 1] == b'/' && end - start > 1 {
                    end -= 1;
                }
                if written + 2 <= out_spans.len() {
                    out_spans[written] = start as i64;
                    out_spans[written + 1] = (end - start) as i64;
                    written += 2;
                }
                return Some(written);
            }
            PatternSeg::Param => {
                if pos >= n {
                    return None;
                }
                let start = pos;
                while pos < n && path[pos] != b'/' {
                    pos += 1;
                }
                if pos == start {
                    return None;
                }
                if written + 2 <= out_spans.len() {
                    out_spans[written] = start as i64;
                    out_spans[written + 1] = (pos - start) as i64;
                    written += 2;
                }
            }
            PatternSeg::Lit(lit) => {
                if pos >= n {
                    return None;
                }
                let start = pos;
                while pos < n && path[pos] != b'/' {
                    pos += 1;
                }
                if &path[start..pos] != lit.as_slice() {
                    return None;
                }
            }
        }
        while pos < n && path[pos] == b'/' {
            pos += 1;
        }
        si += 1;
    }
    if pos != n {
        return None;
    }
    Some(written)
}

#[derive(Clone)]
struct RouteEntry {
    method: String,
    method_id: i64,
    pattern: String,
    segs: Vec<PatternSeg>,
    tag: String,
    route_id: i64,
    has_params: bool,
    fast: FastRouteAction,
}

/// O(1) indexed HTTP router: exact paths hit `exact` in O(1), parameterized routes
/// bucket by their first literal path segment in `param_prefix` (scales cleanly to 5,000+ routes!).
#[derive(Clone)]
struct RouterTable {
    routes: Vec<RouteEntry>,
    exact: HashMap<String, Vec<usize>>,
    param_prefix: HashMap<String, Vec<usize>>,
    param_wild: Vec<usize>,
}

impl RouterTable {
    fn new() -> Self {
        Self {
            routes: Vec::new(),
            exact: HashMap::new(),
            param_prefix: HashMap::new(),
            param_wild: Vec::new(),
        }
    }

    fn insert(&mut self, entry: RouteEntry) {
        let idx = self.routes.len();
        if !entry.has_params {
            self.exact
                .entry(entry.pattern.clone())
                .or_default()
                .push(idx);
        } else {
            let first_seg = entry
                .pattern
                .split('/')
                .find(|s| !s.is_empty())
                .unwrap_or("");
            if first_seg.is_empty() || first_seg.starts_with(':') || first_seg.starts_with('*') {
                self.param_wild.push(idx);
            } else {
                self.param_prefix
                    .entry(first_seg.to_string())
                    .or_default()
                    .push(idx);
            }
        }
        self.routes.push(entry);
    }

    #[inline]
    fn method_matches(route_method: &str, req_method: &str) -> bool {
        route_method == "*"
            || route_method == "ANY"
            || route_method.eq_ignore_ascii_case(req_method)
    }

    #[inline]
    fn method_id_matches(route_mid: i64, req_mid: i64) -> bool {
        route_mid == 0 || req_mid == 0 || route_mid == req_mid
    }

    fn match_id_spans_zero_alloc(
        &self,
        method_id: i64,
        raw_path: &[u8],
        out_spans: &mut [i64],
    ) -> (i64, usize) {
        let qpos = raw_path
            .iter()
            .position(|&b| b == b'?')
            .unwrap_or(raw_path.len());
        let clean_bytes = &raw_path[..qpos];
        // Fast path for small route tables with no exact-only routes: zero UTF-8 scan & zero SipHash.
        if self.exact.is_empty() && self.routes.len() <= 8 {
            for r in &self.routes {
                if Self::method_id_matches(r.method_id, method_id)
                    && let Some(w) = match_segs_zero_alloc(&r.segs, clean_bytes, out_spans)
                {
                    return (r.route_id, w);
                }
            }
            return (-1, 0);
        }
        if !self.exact.is_empty()
            && let Ok(clean_str) = std::str::from_utf8(clean_bytes)
            && let Some(indices) = self.exact.get(clean_str)
        {
            for &idx in indices {
                let r = &self.routes[idx];
                if Self::method_id_matches(r.method_id, method_id) {
                    return (r.route_id, 0);
                }
            }
        }
        if !self.param_prefix.is_empty() {
            // Extract first literal segment without allocating
            let mut s = 0usize;
            while s < clean_bytes.len() && clean_bytes[s] == b'/' {
                s += 1;
            }
            let mut e = s;
            while e < clean_bytes.len() && clean_bytes[e] != b'/' {
                e += 1;
            }
            if let Ok(first_seg) = std::str::from_utf8(&clean_bytes[s..e])
                && let Some(indices) = self.param_prefix.get(first_seg)
            {
                for &idx in indices {
                    let r = &self.routes[idx];
                    if Self::method_id_matches(r.method_id, method_id)
                        && let Some(w) = match_segs_zero_alloc(&r.segs, clean_bytes, out_spans)
                    {
                        return (r.route_id, w);
                    }
                }
            }
        }
        for &idx in &self.param_wild {
            let r = &self.routes[idx];
            if Self::method_id_matches(r.method_id, method_id)
                && let Some(w) = match_segs_zero_alloc(&r.segs, clean_bytes, out_spans)
            {
                return (r.route_id, w);
            }
        }
        (-1, 0)
    }

    fn match_exact(&self, method: &str, clean_path: &str) -> Option<&RouteEntry> {
        let indices = self.exact.get(clean_path)?;
        for &idx in indices {
            let r = &self.routes[idx];
            if Self::method_matches(&r.method, method) {
                return Some(r);
            }
        }
        None
    }

    fn match_params<'a>(
        &'a self,
        method: &str,
        clean_path: &str,
        full_path: &str,
    ) -> Option<(&'a RouteEntry, HashMap<String, String>)> {
        let first_seg = clean_path.split('/').find(|s| !s.is_empty()).unwrap_or("");
        if let Some(indices) = self.param_prefix.get(first_seg) {
            for &idx in indices {
                let r = &self.routes[idx];
                if Self::method_matches(&r.method, method)
                    && let Some(params) = match_pattern(&r.pattern, full_path)
                {
                    return Some((r, params));
                }
            }
        }
        for &idx in &self.param_wild {
            let r = &self.routes[idx];
            if Self::method_matches(&r.method, method)
                && let Some(params) = match_pattern(&r.pattern, full_path)
            {
                return Some((r, params));
            }
        }
        None
    }
}

static ROUTERS: OnceLock<RwLock<HashMap<i64, Arc<RouterTable>>>> = OnceLock::new();
static ROUTER_GEN: AtomicU64 = AtomicU64::new(1);
fn routers() -> &'static RwLock<HashMap<i64, Arc<RouterTable>>> {
    ROUTERS.get_or_init(|| RwLock::new(HashMap::new()))
}

thread_local! {
    static LAST_PARAMS: RefCell<HashMap<String, String>> = RefCell::new(HashMap::new());
    static TL_ROUTER_CACHE: RefCell<(u64, i64, Option<Arc<RouterTable>>)> = const { RefCell::new((0, 0, None)) };
}

pub fn web_router_new() -> i64 {
    let id = next_id();
    if let Ok(mut m) = routers().write() {
        m.insert(id, Arc::new(RouterTable::new()));
        ROUTER_GEN.fetch_add(1, Ordering::Release);
    }
    id
}

pub fn web_route(router_id: i64, method: &str, pattern: &str, tag: &str) -> i64 {
    if let Ok(mut m) = routers().write()
        && let Some(rt) = m.get_mut(&router_id)
    {
        let has_params = pattern.contains(':') || pattern.contains('*');
        Arc::make_mut(rt).insert(RouteEntry {
            method: method.to_ascii_uppercase(),
            method_id: method_str_to_id(method),
            pattern: pattern.to_string(),
            segs: if has_params {
                parse_pattern_segs(pattern)
            } else {
                Vec::new()
            },
            tag: tag.to_string(),
            route_id: -1,
            has_params,
            fast: FastRouteAction::Dynamic,
        });
        ROUTER_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

/// Register a route tagged with a direct integer route ID (`id >= 0`) for zero-string-alloc dispatch.
pub fn web_route_id(router_id: i64, method: &str, pattern: &str, id: i64) -> i64 {
    if let Ok(mut m) = routers().write()
        && let Some(rt) = m.get_mut(&router_id)
    {
        let has_params = pattern.contains(':') || pattern.contains('*');
        Arc::make_mut(rt).insert(RouteEntry {
            method: method.to_ascii_uppercase(),
            method_id: method_str_to_id(method),
            pattern: pattern.to_string(),
            segs: if has_params {
                parse_pattern_segs(pattern)
            } else {
                Vec::new()
            },
            tag: String::new(),
            route_id: id,
            has_params,
            fast: FastRouteAction::Dynamic,
        });
        ROUTER_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

/// Register a route with an integer `method_id` (`0=ANY, 1=GET, 2=POST, 3=PUT, 4=DELETE, 5=PATCH, 6=HEAD, 7=OPTIONS`)
/// and integer `route_id` for zero-allocation `web_router_match_buf` dispatch.
pub fn web_router_add_id(router_id: i64, method_id: i64, pattern: &str, route_id: i64) -> i64 {
    if let Ok(mut m) = routers().write()
        && let Some(rt) = m.get_mut(&router_id)
    {
        let has_params = pattern.contains(':') || pattern.contains('*');
        let mstr = method_id_to_str(method_id);
        Arc::make_mut(rt).insert(RouteEntry {
            method: mstr.to_string(),
            method_id: if (0..=7).contains(&method_id) {
                method_id
            } else {
                0
            },
            pattern: pattern.to_string(),
            segs: if has_params {
                parse_pattern_segs(pattern)
            } else {
                Vec::new()
            },
            tag: String::new(),
            route_id,
            has_params,
            fast: FastRouteAction::Dynamic,
        });
        ROUTER_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

/// Zero-allocation route matching over raw UTF-8 path bytes, writing `(start_off, param_len)` pairs
/// into `out_spans` and returning `(route_id, ints_written)`.
/// Uses a lock-free TLS `Arc<RouterTable>` cache keyed by `ROUTER_GEN` (zero RwLock / atomic RMW on steady-state reads!).
#[must_use]
pub fn web_router_match_spans(
    router_id: i64,
    method_id: i64,
    path: &[u8],
    out_spans: &mut [i64],
) -> (i64, usize) {
    let router_gen = ROUTER_GEN.load(Ordering::Acquire);
    TL_ROUTER_CACHE.with(|cell| {
        {
            let cache = cell.borrow();
            if cache.0 == router_gen
                && cache.1 == router_id
                && let Some(ref rt) = cache.2
            {
                return rt.match_id_spans_zero_alloc(method_id, path, out_spans);
            }
        }
        let fetched = routers()
            .read()
            .ok()
            .and_then(|m| m.get(&router_id).cloned());
        if let Some(rt) = fetched {
            let res = rt.match_id_spans_zero_alloc(method_id, path, out_spans);
            *cell.borrow_mut() = (router_gen, router_id, Some(rt));
            res
        } else {
            (-1, 0)
        }
    })
}

fn http_reason(status: i64) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn sanitize_header_value(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        std::borrow::Cow::Borrowed(raw)
    } else {
        std::borrow::Cow::Owned(
            raw.chars()
                .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
                .collect(),
        )
    }
}

/// Strictly validate and normalize caller-supplied HTTP extra headers line-by-line so
/// CRLF injection, bare-CR splitting, NUL bytes, and malformed header names are impossible.
fn sanitize_extra_headers(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len() + 4);
    for line in raw.split(['\r', '\n']) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            continue;
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            continue;
        };
        let name_t = name.trim();
        if name_t.is_empty()
            || !name_t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            continue;
        }
        out.push_str(name_t);
        out.push_str(": ");
        out.push_str(val.trim_start());
        out.push_str("\r\n");
    }
    out
}

fn gzip_encode_static(data: &[u8]) -> Vec<u8> {
    let raw = crate::media_formats::deflate_raw(data);
    let crc = crate::media_formats::crc32_ieee(data);
    let mut out = Vec::with_capacity(18 + raw.len());
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 255]);
    out.extend_from_slice(&raw);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn is_compressible_mime(ct: &str) -> bool {
    let lower = ct.to_ascii_lowercase();
    lower.starts_with("text/")
        || lower.contains("javascript")
        || lower.contains("json")
        || lower.contains("svg+xml")
        || lower.contains("xml")
        || lower.contains("wasm")
}

/// Register a zero-allocation pre-baked static HTTP route served directly inside
/// `web_accept_dispatch` without crossing back into `.tek` code. Text/JS/CSS/SVG/JSON
/// bodies >= 512 B are automatically pre-compressed with Gzip at registration time.
pub fn web_route_static(
    router_id: i64,
    method: &str,
    pattern: &str,
    status: i64,
    content_type: &str,
    extra_headers: &str,
    body: &str,
) -> i64 {
    let status = if (100..=599).contains(&status) {
        status
    } else {
        500
    };
    let reason = http_reason(status);
    let ct_raw = if content_type.is_empty() {
        "text/plain; charset=utf-8"
    } else {
        content_type
    };
    let ct = sanitize_header_value(ct_raw);
    let safe_extra = sanitize_extra_headers(extra_headers);
    let compressible = body.len() >= 512 && is_compressible_mime(&ct);
    let vary_hdr = if compressible {
        "Vary: Accept-Encoding\r\n"
    } else {
        ""
    };
    let ka = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n{vary_hdr}Connection: keep-alive\r\n{safe_extra}\r\n{body}",
        body.len()
    )
    .into_bytes();
    let close = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n{vary_hdr}Connection: close\r\n{safe_extra}\r\n{body}",
        body.len()
    )
    .into_bytes();
    let (gz_ka, gz_close) = if compressible {
        let gz = gzip_encode_static(body.as_bytes());
        if gz.len() + 24 < body.len() {
            let mut gk = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\nConnection: keep-alive\r\n{safe_extra}\r\n",
                gz.len()
            )
            .into_bytes();
            gk.extend_from_slice(&gz);
            let mut gc = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\nConnection: close\r\n{safe_extra}\r\n",
                gz.len()
            )
            .into_bytes();
            gc.extend_from_slice(&gz);
            (gk, gc)
        } else {
            (Vec::new(), Vec::new())
        }
    } else {
        (Vec::new(), Vec::new())
    };
    if let Ok(mut m) = routers().write()
        && let Some(rt) = m.get_mut(&router_id)
    {
        Arc::make_mut(rt).insert(RouteEntry {
            method: method.to_ascii_uppercase(),
            method_id: method_str_to_id(method),
            pattern: pattern.to_string(),
            segs: Vec::new(),
            tag: String::new(),
            route_id: -1,
            has_params: false,
            fast: FastRouteAction::StaticWire {
                ka,
                close,
                gz_ka,
                gz_close,
            },
        });
        ROUTER_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

/// Register a pre-compressed `embed_asset` route served directly inside `web_accept_dispatch`
/// when `cookie_name` is empty or absent in `Cookie:` (if present, falls through to `.tek` with `tag`).
pub fn web_route_asset_unauth(
    router_id: i64,
    method: &str,
    pattern: &str,
    tag: &str,
    cookie_name: &str,
    asset_id: i64,
) -> i64 {
    if let Ok(mut m) = routers().write()
        && let Some(rt) = m.get_mut(&router_id)
    {
        Arc::make_mut(rt).insert(RouteEntry {
            method: method.to_ascii_uppercase(),
            method_id: method_str_to_id(method),
            pattern: pattern.to_string(),
            segs: Vec::new(),
            tag: tag.to_string(),
            route_id: -1,
            has_params: false,
            fast: FastRouteAction::AssetIfNoCookie {
                cookie_name: cookie_name.to_string(),
                asset_id,
            },
        });
        ROUTER_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

fn match_pattern(pattern: &str, path: &str) -> Option<HashMap<String, String>> {
    let clean_path = path.split('?').next().unwrap_or(path);
    let p_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let u_segs: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    let mut params = HashMap::new();
    let mut i = 0usize;
    while i < p_segs.len() {
        let ps = p_segs[i];
        if let Some(wild) = ps.strip_prefix('*') {
            let rest = u_segs[i..].join("/");
            let decoded = url_decode(&rest);
            if decoded.contains('\0') {
                return None;
            }
            params.insert(wild.to_string(), decoded);
            return Some(params);
        }
        if i >= u_segs.len() {
            return None;
        }
        if let Some(pname) = ps.strip_prefix(':') {
            let decoded = url_decode(u_segs[i]);
            if decoded.contains('\0') {
                return None;
            }
            params.insert(pname.to_string(), decoded);
        } else if ps != u_segs[i] {
            return None;
        }
        i += 1;
    }
    if i == u_segs.len() {
        Some(params)
    } else {
        None
    }
}

pub fn web_match_into(router_id: i64, method: &str, path: &str, out: &mut String) {
    out.clear();
    let clean_path = path.split('?').next().unwrap_or(path);
    let mut found = false;
    let mut matched_params: Option<HashMap<String, String>> = None;
    if let Ok(m) = routers().read()
        && let Some(rt) = m.get(&router_id)
    {
        if let Some(r) = rt.match_exact(method, clean_path) {
            out.push_str(&r.tag);
            found = true;
        } else if let Some((r, params)) = rt.match_params(method, clean_path, path) {
            out.push_str(&r.tag);
            matched_params = Some(params);
            found = true;
        }
    }
    LAST_PARAMS.with(|lp| {
        let mut b = lp.borrow_mut();
        if found {
            if let Some(p) = matched_params {
                *b = p;
            } else if !b.is_empty() {
                b.clear();
            }
        } else if !b.is_empty() {
            b.clear();
        }
    });
}

pub fn web_match(router_id: i64, method: &str, path: &str) -> String {
    let mut out = String::new();
    web_match_into(router_id, method, path, &mut out);
    out
}

/// Match a route and return its integer `route_id` directly (`-1` on miss), populating thread-local params.
#[must_use]
pub fn web_match_id(router_id: i64, method: &str, path: &str) -> i64 {
    let clean_path = path.split('?').next().unwrap_or(path);
    let mut matched_id: i64 = -1;
    let mut matched_params: Option<HashMap<String, String>> = None;
    if let Ok(m) = routers().read()
        && let Some(rt) = m.get(&router_id)
    {
        if let Some(r) = rt.match_exact(method, clean_path) {
            matched_id = r.route_id;
        } else if let Some((r, params)) = rt.match_params(method, clean_path, path) {
            matched_id = r.route_id;
            matched_params = Some(params);
        }
    }
    LAST_PARAMS.with(|lp| {
        let mut b = lp.borrow_mut();
        if matched_id >= 0 {
            if let Some(p) = matched_params {
                *b = p;
            } else if !b.is_empty() {
                b.clear();
            }
        } else if !b.is_empty() {
            b.clear();
        }
    });
    matched_id
}

/// Return all captured route parameters from the last match as a single JSON object string.
#[must_use]
pub fn web_params_json() -> String {
    LAST_PARAMS.with(|lp| {
        let b = lp.borrow();
        if b.is_empty() {
            return "{}".to_string();
        }
        let mut out = String::from("{");
        for (i, (k, v)) in b.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            crate::http_data_core::json_escape_append(k, &mut out);
            out.push_str("\":\"");
            crate::http_data_core::json_escape_append(v, &mut out);
            out.push('"');
        }
        out.push('}');
        out
    })
}

pub fn web_param_into(key: &str, out: &mut String) {
    out.clear();
    LAST_PARAMS.with(|lp| {
        if let Some(v) = lp.borrow().get(key) {
            out.push_str(v);
        }
    });
}

#[must_use]
pub fn web_param(key: &str) -> String {
    let mut out = String::new();
    web_param_into(key, &mut out);
    out
}

fn url_decode_into(s: &str, out: &mut String) {
    if !s.as_bytes().iter().any(|&b| b == b'+' || b == b'%') {
        out.push_str(s);
        return;
    }
    let b = s.as_bytes();
    let mut tmp = [0u8; 512];
    let mut len = 0usize;
    let mut heap: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let byte = if b[i] == b'+' {
            i += 1;
            b' '
        } else if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            i += 3;
            v
        } else {
            let v = b[i];
            i += 1;
            v
        };
        if heap.is_empty() && len < tmp.len() {
            tmp[len] = byte;
            len += 1;
        } else {
            if heap.is_empty() {
                heap.extend_from_slice(&tmp[..len]);
            }
            heap.push(byte);
        }
    }
    let slice = if heap.is_empty() { &tmp[..len] } else { &heap };
    match std::str::from_utf8(slice) {
        Ok(st) => out.push_str(st),
        Err(_) => out.push_str(&String::from_utf8_lossy(slice)),
    }
}

fn url_decode(s: &str) -> String {
    let mut out = String::new();
    url_decode_into(s, &mut out);
    out
}

pub fn web_query_into(url: &str, key: &str, out: &mut String) {
    out.clear();
    let qs = match url.split_once('?') {
        Some((_, q)) => q,
        None => {
            if url.contains('=') {
                url
            } else {
                return;
            }
        }
    };
    let qs = qs.split('#').next().unwrap_or(qs);
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key || (k.contains('%') && url_decode(k) == key) {
                url_decode_into(v, out);
                return;
            }
        } else if pair == key || (pair.contains('%') && url_decode(pair) == key) {
            out.push_str("true");
            return;
        }
    }
}

#[must_use]
pub fn web_query(url: &str, key: &str) -> String {
    let mut out = String::new();
    web_query_into(url, key, &mut out);
    out
}

#[must_use]
pub fn web_header_slice<'a>(raw_headers: &'a str, key: &str) -> &'a str {
    for line in raw_headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return v.trim();
        }
    }
    ""
}

pub fn web_header(raw_headers: &str, key: &str) -> String {
    web_header_slice(raw_headers, key).to_string()
}

pub fn web_cors_headers(origin: &str) -> String {
    let clean: String = origin
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    let o = if clean.is_empty() { "*" } else { &clean };
    format!(
        "Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Request-Id, X-CSRF-Token\r\n"
    )
}

fn is_ssrf_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local() // Blocks 169.254.169.254 cloud metadata!
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0 // 0.0.0.0/8 ("this network", routes to loopback on Linux)
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // Benchmarking 198.18.0.0/15
                || o[0] >= 240 // Reserved 240.0.0.0/4
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ssrf_blocked_ip(std::net::IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            // IPv4-compatible IPv6 `::/96` (other than `::` and `::1`, already blocked below)
            let is_v4_compat = segs[0..6].iter().all(|&s| s == 0);
            // NAT64 well-known prefix `64:ff9b::/96` & local `64:ff9b:1::/48`
            let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b;
            // 6to4 `2002::/16` (can tunnel private IPv4)
            let is_6to4 = segs[0] == 0x2002;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_v4_compat
                || is_nat64
                || is_6to4
                || (segs[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
        }
    }
}

fn proxy_forward_inner(
    upstream: &str,
    method: &str,
    path: &str,
    body: &str,
    block_private_ips: bool,
) -> String {
    let has_bad = |s: &str| {
        s.bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b' ' | b'\t' | 0) || b < 0x20 || b == 0x7f)
    };
    if method.is_empty()
        || method.len() > 16
        || !method.bytes().all(is_http_token_byte)
        || has_bad(upstream)
        || has_bad(path)
    {
        return "400\ninvalid proxy request".to_string();
    }
    let is_https = upstream.starts_with("https://");
    #[cfg(not(feature = "tls"))]
    if is_https {
        return "501\nhttps upstream requires TLS client (refusing plaintext downgrade)"
            .to_string();
    }
    let host_port = upstream
        .strip_prefix("https://")
        .or_else(|| upstream.strip_prefix("http://"))
        .unwrap_or(upstream)
        .trim_end_matches('/');
    let host_only = host_port.split('/').next().unwrap_or(host_port);
    let host_name = host_only.split(':').next().unwrap_or(host_only);
    let default_port = if is_https { 443 } else { 80 };
    let addr_str = if host_only.contains(':') {
        host_only.to_string()
    } else {
        format!("{host_only}:{default_port}")
    };
    let Ok(addrs) = addr_str.to_socket_addrs() else {
        return "502\nupstream dns error".to_string();
    };
    let resolved: Vec<SocketAddr> = addrs.collect();
    if resolved.is_empty() {
        return "502\nupstream dns empty".to_string();
    }
    if block_private_ips && resolved.iter().any(|sa| is_ssrf_blocked_ip(sa.ip())) {
        return "403\nblocked ssrf destination".to_string();
    }
    let sock_addr = resolved[0];
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    const MAX_PROXY_RESP: usize = 8 * 1024 * 1024;
    if is_https {
        let Ok(stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3)) else {
            return "502\nupstream connect refused".to_string();
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "{method} {req_path} HTTP/1.1\r\nHost: {host_only}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut raw: Vec<u8> = Vec::new();
        #[cfg(feature = "tls")]
        {
            static TLS_PROXY_CFG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
            let Some(cfg) = TLS_PROXY_CFG
                .get_or_init(|| {
                    let mut roots = rustls::RootCertStore::empty();
                    let _ = roots.add_parsable_certificates(
                        webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned(),
                    );
                    let provider = crate::tls_client::pq_crypto_provider();
                    let builder = rustls::ClientConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .ok()?;
                    Some(Arc::new(
                        builder.with_root_certificates(roots).with_no_client_auth(),
                    ))
                })
                .as_ref()
            else {
                return "502\ntls config error".to_string();
            };
            let Ok(server_name) = rustls_pki_types::ServerName::try_from(host_name.to_string())
            else {
                return "400\ninvalid tls server name".to_string();
            };
            let Ok(conn) = rustls::ClientConnection::new(Arc::clone(cfg), server_name) else {
                return "502\ntls handshake init error".to_string();
            };
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            if tls_stream.write_all(req.as_bytes()).is_err() || tls_stream.flush().is_err() {
                return "502\nupstream tls write error".to_string();
            }
            let _ = tls_stream.take(MAX_PROXY_RESP as u64).read_to_end(&mut raw);
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| (p, p + 4))
                .or_else(|| {
                    raw.windows(2)
                        .position(|w| w == b"\n\n")
                        .map(|p| (p, p + 2))
                });
            let (head_b, body_b) = match split {
                Some((h, b)) => (&raw[..h], &raw[b..]),
                None => (&raw[..], &[][..]),
            };
            let head = String::from_utf8_lossy(head_b);
            let status: u16 = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse().ok())
                .unwrap_or(502);
            let resp_body = String::from_utf8_lossy(body_b);
            return format!("{status}\n{resp_body}");
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (host_name, req, &mut raw);
            return "501\nhttps upstream requires TLS client (refusing plaintext downgrade)"
                .to_string();
        }
    }

    let _ = host_name;
    let req = format!(
        "{method} {req_path} HTTP/1.1\r\nHost: {host_only}\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let is_head = method.eq_ignore_ascii_case("HEAD");

    // Thread-local HTTP/1.1 keep-alive connection pool (max 8 idle sockets, 30s idle TTL).
    // Eliminates per-request TCP 3-way handshake and TIME_WAIT port churn on proxy upstreams.
    thread_local! {
        static TL_PROXY_POOL: RefCell<Vec<(SocketAddr, TcpStream, Instant)>> =
            const { RefCell::new(Vec::new()) };
    }
    let pop_pooled = |sa: SocketAddr| -> Option<TcpStream> {
        TL_PROXY_POOL.with(|cell| {
            let mut pool = cell.borrow_mut();
            let now = Instant::now();
            pool.retain(|(_, _, ts)| now.duration_since(*ts) < Duration::from_secs(30));
            pool.iter()
                .rposition(|(a, _, _)| *a == sa)
                .map(|pos| pool.swap_remove(pos).1)
        })
    };
    let put_pooled = |sa: SocketAddr, s: TcpStream| {
        TL_PROXY_POOL.with(|cell| {
            let mut pool = cell.borrow_mut();
            if pool.len() >= 8 {
                pool.remove(0);
            }
            pool.push((sa, s, Instant::now()));
        });
    };

    for attempt in 0..2 {
        let (mut stream, from_pool) = match pop_pooled(sock_addr) {
            Some(s) => (s, true),
            None => {
                let Ok(s) = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3)) else {
                    return "502\nupstream connect refused".to_string();
                };
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                (s, false)
            }
        };
        if stream.write_all(req.as_bytes()).is_err() {
            if from_pool && attempt == 0 {
                continue;
            }
            return "502\nupstream write error".to_string();
        }
        match read_http1_proxy_response(&mut stream, is_head, MAX_PROXY_RESP) {
            Ok((status, body_bytes, keep_alive)) => {
                if keep_alive {
                    put_pooled(sock_addr, stream);
                }
                let resp_body = String::from_utf8_lossy(&body_bytes);
                return format!("{status}\n{resp_body}");
            }
            Err(_) if from_pool && attempt == 0 => continue,
            Err(_) => return "502\nupstream read error".to_string(),
        }
    }
    "502\nupstream read error".to_string()
}

/// Read a single RFC 9112 HTTP/1.1 response cleanly without over-reading past message boundaries,
/// returning `(status_code, body_bytes, can_reuse_keep_alive)`.
fn read_http1_proxy_response(
    stream: &mut TcpStream,
    is_head: bool,
    max_bytes: usize,
) -> std::io::Result<(u16, Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end;
    let sep_len;
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = p;
            sep_len = 4;
            break;
        }
        if let Some(p) = buf.windows(2).position(|w| w == b"\n\n") {
            head_end = p;
            sep_len = 2;
            break;
        }
        if buf.len() >= 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "upstream headers too large",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof before response headers",
                ));
            }
            head_end = buf.len();
            sep_len = 0;
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let is_http10 = status_line.starts_with("HTTP/1.0");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(502);
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = is_http10;
    let mut conn_keep_alive = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                if let Ok(n) = vt.parse::<usize>() {
                    content_len = Some(n.min(max_bytes));
                }
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if kt.eq_ignore_ascii_case("connection") {
                let low = vt.to_ascii_lowercase();
                if low.contains("close") {
                    conn_close = true;
                } else if low.contains("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
    }
    let body_start = head_end + sep_len;
    let mut body = buf[body_start..].to_vec();
    if is_head || status == 204 || status == 304 || (100..200).contains(&status) {
        let can_ka = !conn_close && (!is_http10 || conn_keep_alive) && body.is_empty();
        return Ok((status, Vec::new(), can_ka));
    }
    if is_chunked {
        // Read until terminating `0\r\n\r\n` chunk frame
        let mut cursor = 0usize;
        let mut decoded = Vec::new();
        let mut clean_eof = false;
        loop {
            while !body[cursor..].windows(2).any(|w| w == b"\r\n") {
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
                if body.len() > max_bytes {
                    return Ok((status, decoded, false));
                }
            }
            let Some(rel) = body[cursor..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz_line = String::from_utf8_lossy(&body[cursor..cursor + rel]);
            let sz_hex = sz_line.split(';').next().unwrap_or("").trim();
            let Ok(sz) = usize::from_str_radix(sz_hex, 16) else {
                break;
            };
            cursor += rel + 2;
            if sz == 0 {
                // Consume trailing `\r\n` (or optional trailers ending with `\r\n\r\n`)
                while body.len() < cursor + 2 {
                    let n = stream.read(&mut tmp)?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                if body.len() == cursor + 2 && &body[cursor..cursor + 2] == b"\r\n" {
                    clean_eof = true;
                }
                break;
            }
            let need = cursor + sz + 2;
            while body.len() < need {
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
                if body.len() > max_bytes {
                    break;
                }
            }
            if body.len() < cursor + sz {
                break;
            }
            let take_end = (cursor + sz).min(body.len());
            decoded.extend_from_slice(&body[cursor..take_end]);
            cursor = (cursor + sz + 2).min(body.len());
        }
        let can_ka = clean_eof && !conn_close && (!is_http10 || conn_keep_alive);
        return Ok((status, decoded, can_ka));
    }
    if let Some(cl) = content_len {
        if body.len() < cl {
            body.reserve(cl - body.len());
            while body.len() < cl {
                let want = (cl - body.len()).min(tmp.len());
                let n = stream.read(&mut tmp[..want])?;
                if n == 0 {
                    return Ok((status, body, false));
                }
                body.extend_from_slice(&tmp[..n]);
            }
        }
        let exact = body.len() == cl;
        if body.len() > cl {
            body.truncate(cl);
        }
        let can_ka = exact && !conn_close && (!is_http10 || conn_keep_alive);
        return Ok((status, body, can_ka));
    }
    // Unframed HTTP/1.0-style close-delimited body: read until EOF, never reuse socket
    let rem_cap = max_bytes.saturating_sub(body.len()) as u64;
    let _ = stream.take(rem_cap).read_to_end(&mut body);
    Ok((status, body, false))
}

/// Forward an HTTP/1.1 request to an upstream `http://host:port` server.
/// Rejects CRLF/NUL header injection and caps upstream response reads at 8 MiB.
pub fn web_proxy_forward(upstream: &str, method: &str, path: &str, body: &str) -> String {
    proxy_forward_inner(upstream, method, path, body, false)
}

/// SSRF-hardened HTTP/1.1 forwarder that blocks loopback, RFC1918 private networks,
/// link-local / cloud metadata (`169.254.169.254`), and IPv6 ULA/link-local destinations.
pub fn web_proxy_forward_safe(upstream: &str, method: &str, path: &str, body: &str) -> String {
    proxy_forward_inner(upstream, method, path, body, true)
}

// ============================================================================
// 2. Live HTTP / HTTPS (`rustls`) / SSE / RFC 6455 WebSocket Server Engine
// ============================================================================

#[cfg(feature = "tls")]
fn decode_pem_blocks(pem: &str, label_contains: &str) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") && t.contains(label_contains) {
            in_block = true;
            b64.clear();
        } else if t.starts_with("-----END ") && in_block {
            in_block = false;
            if let Ok(der) = base64_decode(b64.as_bytes(), true) {
                blocks.push(der);
            }
        } else if in_block {
            b64.push_str(t);
        }
    }
    blocks
}

enum ListenerKind {
    Plain(TcpListener),
    #[cfg(feature = "tls")]
    Tls(TcpListener, Arc<rustls::ServerConfig>),
    #[cfg(target_os = "linux")]
    Balanced {
        inbox: Arc<WorkerInbox>,
    },
}

enum ConnStream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl ConnStream {
    #[cfg(unix)]
    #[inline]
    fn raw_fd(&self) -> i32 {
        match self {
            Self::Plain(s) => s.as_raw_fd(),
            #[cfg(feature = "tls")]
            Self::Tls(t) => t.sock.as_raw_fd(),
        }
    }

    #[inline]
    fn set_nonblocking(&self, nb: bool) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_nonblocking(nb),
            #[cfg(feature = "tls")]
            Self::Tls(t) => t.sock.set_nonblocking(nb),
        }
    }

    #[inline]
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            #[cfg(feature = "tls")]
            Self::Tls(t) => t.sock.set_read_timeout(dur),
        }
    }

    #[inline]
    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            #[cfg(feature = "tls")]
            Self::Tls(t) => t.sock.set_write_timeout(dur),
        }
    }

    /// RFC 9112 §9.6 graceful error tear-down: flush the error response, send TCP `FIN`
    /// (`SHUT_WR`), and drain up to 8 KiB of already-queued unread request bytes so BSD/macOS
    /// kernels do not emit a `TCP RST` that truncates early 413/400 responses in the client.
    fn graceful_error_teardown(&mut self) {
        let _ = self.flush();
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
                let _ = s.set_nonblocking(true);
                let mut scratch = [0u8; 2048];
                for _ in 0..4 {
                    match s.read(&mut scratch) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            }
            #[cfg(feature = "tls")]
            Self::Tls(t) => {
                let _ = t.sock.shutdown(std::net::Shutdown::Write);
            }
        }
    }
}

impl Read for ConnStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ConnStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.flush(),
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write_vectored(bufs),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write_vectored(bufs),
        }
    }
}

fn write_all_pair(stream: &mut ConnStream, a: &[u8], b: &[u8]) -> io::Result<()> {
    if b.is_empty() {
        return stream.write_all(a);
    }
    let mut off = 0usize;
    let total = a.len() + b.len();
    while off < total {
        let written = if off < a.len() {
            let slices = [IoSlice::new(&a[off..]), IoSlice::new(b)];
            stream.write_vectored(&slices)?
        } else {
            stream.write(&b[off - a.len()..])?
        };
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        off += written;
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
#[repr(C)]
#[derive(Clone, Copy)]
struct KEvent {
    ident: usize,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: i64,
    udata: *mut core::ffi::c_void,
    ext: [u64; 4],
}

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct KEvent {
    ident: usize,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: isize,
    udata: *mut core::ffi::c_void,
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
#[repr(C)]
struct KqTimeSpec {
    tv_sec: isize,
    tv_nsec: isize,
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const EVFILT_READ: i16 = -1;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const EV_ADD: u16 = 0x0001;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const EV_DELETE: u16 = 0x0002;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const EV_EOF: u16 = 0x8000;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const EV_ERROR: u16 = 0x4000;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const KQ_MSG_DONTWAIT: i32 = 0x80;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
#[repr(C)]
struct BsdSockAddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
    fn bind(fd: i32, addr: *const BsdSockAddrIn, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn kqueue() -> i32;
    fn kevent(
        kq: i32,
        changelist: *const KEvent,
        nchanges: i32,
        eventlist: *mut KEvent,
        nevents: i32,
        timeout: *const KqTimeSpec,
    ) -> i32;
    fn recv(fd: i32, buf: *mut core::ffi::c_void, len: usize, flags: i32) -> isize;
    fn close(fd: i32) -> i32;
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct WsaPollFd {
    fd: usize,
    events: i16,
    revents: i16,
}

#[cfg(target_os = "windows")]
const WSA_POLLRDNORM: i16 = 0x0100;
#[cfg(target_os = "windows")]
const WSA_POLLHUP: i16 = 0x0002;
#[cfg(target_os = "windows")]
const WSA_POLLERR: i16 = 0x0001;

#[cfg(target_os = "windows")]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fdarray: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
const POLLIN: i16 = 0x0001;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
const POLLHUP: i16 = 0x0010;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(target_os = "linux")]
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[cfg(target_os = "linux")]
const EPOLLIN: u32 = 0x001;
#[cfg(target_os = "linux")]
const EPOLLOUT: u32 = 0x004;
#[cfg(target_os = "linux")]
const EPOLLERR: u32 = 0x008;
#[cfg(target_os = "linux")]
const EPOLLHUP: u32 = 0x010;
#[cfg(target_os = "linux")]
const EPOLLRDHUP: u32 = 0x2000;
#[cfg(target_os = "linux")]
const EPOLL_CTL_ADD: i32 = 1;
#[cfg(target_os = "linux")]
const EPOLL_CTL_DEL: i32 = 2;
#[cfg(target_os = "linux")]
const EPOLL_CTL_MOD: i32 = 3;
#[cfg(target_os = "linux")]
const EPOLL_CLOEXEC: i32 = 0x80000;
#[cfg(target_os = "linux")]
const EFD_NONBLOCK: i32 = 0x800;
#[cfg(target_os = "linux")]
const EFD_CLOEXEC: i32 = 0x80000;
#[cfg(target_os = "linux")]
const MSG_DONTWAIT: i32 = 0x40;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn eventfd(initval: u32, flags: i32) -> i32;
    fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
    fn recv(fd: i32, buf: *mut std::ffi::c_void, len: usize, flags: i32) -> isize;
}

/// Per-worker handoff inbox awakened via Linux `eventfd(2)` so accepted TCP connections are
/// distributed evenly (exact least-loaded) across all N worker threads, eliminating `SO_REUSEPORT`
/// hash skew while keeping Keep-Alive requests 100% thread-local and lock-free.
#[cfg(target_os = "linux")]
struct WorkerInbox {
    evfd: i32,
    active_conns: AtomicUsize,
    queue: Mutex<VecDeque<TcpStream>>,
}

#[cfg(target_os = "linux")]
impl WorkerInbox {
    fn new() -> Self {
        // SAFETY: Standard Linux `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)`.
        let evfd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        Self {
            evfd,
            active_conns: AtomicUsize::new(0),
            queue: Mutex::new(VecDeque::with_capacity(16)),
        }
    }

    fn wake(&self) {
        if self.evfd >= 0 {
            let one: u64 = 1;
            // SAFETY: Valid non-blocking `eventfd` and 8-byte u64 counter increment.
            let _ = unsafe { write(self.evfd, (&raw const one).cast::<std::ffi::c_void>(), 8) };
        }
    }

    fn drain_signal(&self) {
        if self.evfd >= 0 {
            let mut val: u64 = 0;
            // SAFETY: Valid non-blocking `eventfd` and 8-byte u64 destination.
            let _ = unsafe { read(self.evfd, (&raw mut val).cast::<std::ffi::c_void>(), 8) };
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for WorkerInbox {
    fn drop(&mut self) {
        if self.evfd >= 0 {
            // SAFETY: Exclusively owned `eventfd` descriptor.
            unsafe {
                close(self.evfd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct WorkerGroup {
    inboxes: Vec<Arc<WorkerInbox>>,
    stop: AtomicBool,
    acceptors: Mutex<HashMap<String, Option<std::thread::JoinHandle<()>>>>,
}

#[cfg(target_os = "linux")]
impl WorkerGroup {
    fn new(n: usize) -> Arc<Self> {
        let mut inboxes = Vec::with_capacity(n);
        for _ in 0..n {
            inboxes.push(Arc::new(WorkerInbox::new()));
        }
        Arc::new(Self {
            inboxes,
            stop: AtomicBool::new(false),
            acceptors: Mutex::new(HashMap::new()),
        })
    }

    fn ensure_acceptor(self: &Arc<Self>, addr: &str) -> bool {
        let Ok(mut accs) = self.acceptors.lock() else {
            return false;
        };
        if accs.contains_key(addr) {
            return true;
        }
        let Ok(listener) = bind_tcp_fast(addr) else {
            return false;
        };
        let _ = listener.set_nonblocking(true);
        let grp = Arc::clone(self);
        let handle = std::thread::spawn(move || {
            let lfd = listener.as_raw_fd();
            // SAFETY: Dedicated acceptor epoll fd on `lfd`.
            let epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
            if epfd < 0 {
                return;
            }
            let mut ev = EpollEvent {
                events: EPOLLIN,
                data: lfd as u64,
            };
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &mut ev);
            }
            let n = grp.inboxes.len();
            let mut rr_cursor = 0usize;
            let mut events = [EpollEvent { events: 0, data: 0 }; 4];
            while !grp.stop.load(Ordering::Relaxed) {
                // SAFETY: Stack array of 4 `EpollEvent`s, 50ms timeout for clean shutdown.
                let rc = unsafe { epoll_wait(epfd, events.as_mut_ptr(), 4, 50) };
                if rc <= 0 {
                    continue;
                }
                while let Ok((s, _)) = listener.accept() {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    // Pick the worker with the fewest active connections (round-robin tie-break)
                    let mut best = rr_cursor;
                    let mut best_load = grp.inboxes[best].active_conns.load(Ordering::Relaxed);
                    for offset in 1..n {
                        let idx = (rr_cursor + offset) % n;
                        let load = grp.inboxes[idx].active_conns.load(Ordering::Relaxed);
                        if load < best_load {
                            best = idx;
                            best_load = load;
                        }
                    }
                    // Hard connection cap per worker prevents FD exhaustion under accept floods
                    if best_load >= 4096 {
                        drop(s);
                        continue;
                    }
                    rr_cursor = (best + 1) % n;
                    let target = &grp.inboxes[best];
                    target.active_conns.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut q) = target.queue.lock() {
                        q.push_back(s);
                    }
                    target.wake();
                }
            }
            // SAFETY: Close acceptor epoll fd on shutdown.
            unsafe {
                close(epfd);
            }
        });
        accs.insert(addr.to_string(), Some(handle));
        true
    }

    fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut accs) = self.acceptors.lock() {
            for h_opt in accs.values_mut() {
                if let Some(h) = h_opt.take() {
                    let _ = h.join();
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    static TL_WORKER_GROUP: RefCell<Option<(Arc<WorkerGroup>, usize)>> = const { RefCell::new(None) };
}

/// Bind a TCP listener with `SO_REUSEADDR | SO_REUSEPORT` and a 4096 backlog on Linux so
/// multi-core worker threads share the same `host:port` with zero lock contention.
fn bind_tcp_fast(addr: &str) -> io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(mut addrs) = addr.to_socket_addrs()
            && let Some(SocketAddr::V4(v4)) = addrs.next()
        {
            const AF_INET: i32 = 2;
            const SOCK_STREAM: i32 = 1;
            const SOCK_CLOEXEC: i32 = 0x80000;
            const SOL_SOCKET: i32 = 1;
            const SO_REUSEADDR: i32 = 2;
            const SO_REUSEPORT: i32 = 15;
            // SAFETY: Standard POSIX socket setup with valid stack `SockAddrIn` & `i32` optval.
            let fd = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) };
            if fd >= 0 {
                let one: i32 = 1;
                unsafe {
                    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4);
                    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4);
                }
                let sa = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                    sin_zero: [0; 8],
                };
                let ok_bind = unsafe {
                    bind(fd, &sa, std::mem::size_of::<SockAddrIn>() as u32) == 0
                        && listen(fd, 4096) == 0
                };
                if ok_bind {
                    // SAFETY: `fd` is an open, bound, listening TCP socket owned exclusively here.
                    return Ok(unsafe { TcpListener::from_raw_fd(fd) });
                }
                unsafe {
                    close(fd);
                }
                return Err(io::Error::last_os_error());
            }
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        if let Ok(mut addrs) = addr.to_socket_addrs()
            && let Some(SocketAddr::V4(v4)) = addrs.next()
        {
            const AF_INET: i32 = 2;
            const SOCK_STREAM: i32 = 1;
            const SOL_SOCKET: i32 = 0xffff;
            const SO_REUSEADDR: i32 = 0x0004;
            const SO_REUSEPORT: i32 = 0x0200;
            // SAFETY: Standard BSD/macOS POSIX socket setup with valid stack `BsdSockAddrIn`.
            let fd = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
            if fd >= 0 {
                let one: i32 = 1;
                unsafe {
                    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4);
                    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4);
                }
                let sa = BsdSockAddrIn {
                    sin_len: std::mem::size_of::<BsdSockAddrIn>() as u8,
                    sin_family: AF_INET as u8,
                    sin_port: v4.port().to_be(),
                    sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                    sin_zero: [0; 8],
                };
                let ok_bind = unsafe {
                    bind(fd, &sa, std::mem::size_of::<BsdSockAddrIn>() as u32) == 0
                        && listen(fd, 4096) == 0
                };
                if ok_bind {
                    // SAFETY: `fd` is an open, bound, listening TCP socket owned exclusively here.
                    return Ok(unsafe { TcpListener::from_raw_fd(fd) });
                }
                unsafe {
                    close(fd);
                }
                return Err(io::Error::last_os_error());
            }
        }
    }
    TcpListener::bind(addr)
}

fn peer_ip_string(s: &TcpStream) -> String {
    s.peer_addr()
        .map_or_else(|_| "unknown".to_string(), |a| a.ip().to_string())
}

struct ActiveConn {
    listener_id: i64,
    stream: ConnStream,
    remote_ip: String,
    method: String,
    path: String,
    headers: String,
    body: String,
    tag: String,
    resp_headers: String,
    body_bytes: Vec<u8>,
    keep_alive: bool,
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    in_epoll: bool,
    reqs_served: u32,
    read_buf: Vec<u8>,
    req_started: Option<Instant>,
    #[cfg(target_os = "linux")]
    balancer_inbox: Option<Arc<WorkerInbox>>,
}

#[cfg(target_os = "linux")]
impl Drop for ActiveConn {
    fn drop(&mut self) {
        if let Some(ref inbox) = self.balancer_inbox {
            inbox.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct IdleConn {
    conn: ActiveConn,
    idle_since: Instant,
}

static LISTENERS: OnceLock<RwLock<HashMap<i64, ListenerKind>>> = OnceLock::new();
fn listeners() -> &'static RwLock<HashMap<i64, ListenerKind>> {
    LISTENERS.get_or_init(|| RwLock::new(HashMap::new()))
}

// 100% thread-local connection table + Linux epoll(7) / macOS kqueue(2) / Windows WSAPoll
// + strict FIFO ready queue (zero Keep-Alive starvation!)
struct TlWebState {
    fast_conn: Option<(i64, ActiveConn)>,
    extra_conns: HashMap<i64, ActiveConn>,
    ready_queues: HashMap<i64, VecDeque<ActiveConn>>,
    #[cfg(target_os = "linux")]
    epfds: HashMap<i64, i32>,
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    kqfds: HashMap<i64, i32>,
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    idle_maps: HashMap<i64, HashMap<i32, IdleConn>>,
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    idle_conns: HashMap<i64, Vec<IdleConn>>,
    hdr_buf: Vec<u8>,
    last_sweep: Instant,
    #[cfg(target_os = "windows")]
    wsa_poll_fds: Vec<WsaPollFd>,
    #[cfg(all(
        unix,
        not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))
    ))]
    poll_fds: Vec<PollFd>,
}

impl TlWebState {
    fn new() -> Self {
        Self {
            fast_conn: None,
            extra_conns: HashMap::new(),
            ready_queues: HashMap::new(),
            #[cfg(target_os = "linux")]
            epfds: HashMap::new(),
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            kqfds: HashMap::new(),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            idle_maps: HashMap::new(),
            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            idle_conns: HashMap::new(),
            hdr_buf: Vec::with_capacity(512),
            last_sweep: Instant::now(),
            #[cfg(target_os = "windows")]
            wsa_poll_fds: Vec::with_capacity(32),
            #[cfg(all(
                unix,
                not(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd"
                ))
            ))]
            poll_fds: Vec::with_capacity(32),
        }
    }

    fn insert_conn(&mut self, cid: i64, conn: ActiveConn) {
        if self.fast_conn.is_none() {
            self.fast_conn = Some((cid, conn));
        } else {
            self.extra_conns.insert(cid, conn);
        }
    }

    fn get_conn(&self, cid: i64) -> Option<&ActiveConn> {
        if let Some((id, ref c)) = self.fast_conn
            && id == cid
        {
            return Some(c);
        }
        self.extra_conns.get(&cid)
    }

    fn get_conn_mut(&mut self, cid: i64) -> Option<&mut ActiveConn> {
        if let Some((id, ref mut c)) = self.fast_conn
            && id == cid
        {
            return Some(c);
        }
        self.extra_conns.get_mut(&cid)
    }

    fn remove_conn(&mut self, cid: i64) -> Option<ActiveConn> {
        if let Some((id, _)) = self.fast_conn
            && id == cid
        {
            return self.fast_conn.take().map(|(_, c)| c);
        }
        self.extra_conns.remove(&cid)
    }

    #[cfg(target_os = "linux")]
    fn ensure_epfd(&mut self, listener_id: i64, listener_fd: i32) -> i32 {
        if let Some(&epfd) = self.epfds.get(&listener_id) {
            return epfd;
        }
        // SAFETY: Standard Linux `epoll_create1(EPOLL_CLOEXEC)` + `epoll_ctl(ADD)`.
        let epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        if epfd >= 0 {
            let mut ev = EpollEvent {
                events: EPOLLIN,
                data: listener_fd as u64,
            };
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_ADD, listener_fd, &mut ev);
            }
            self.epfds.insert(listener_id, epfd);
        }
        epfd
    }

    /// Park a partially-received (Slowloris / slow-client) socket back into `epoll(7)` so
    /// the worker thread NEVER blocks waiting for slow bytes. Evicts cleanly if the per-worker
    /// connection cap (`4096`) is exceeded.
    #[cfg(target_os = "linux")]
    fn park_partial_or_drop(&mut self, mut c: ActiveConn) {
        let lid = c.listener_id;
        let fd = c.stream.raw_fd();
        let want_events = match &c.stream {
            ConnStream::Plain(_) => EPOLLIN,
            #[cfg(feature = "tls")]
            ConnStream::Tls(t) => {
                if t.conn.wants_write() {
                    EPOLLIN | EPOLLOUT
                } else {
                    EPOLLIN
                }
            }
        };
        if fd >= 0
            && let Some(&epfd) = self.epfds.get(&lid)
        {
            let map = self.idle_maps.entry(lid).or_default();
            if map.len() < 4096 {
                let mut ev = EpollEvent {
                    events: want_events,
                    data: fd as u64,
                };
                if !c.in_epoll {
                    // SAFETY: Valid `epfd` and open socket `fd`.
                    let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
                    if rc == 0 {
                        c.in_epoll = true;
                    }
                } else {
                    // SAFETY: Always sync interest mask (including clearing EPOLLOUT once TLS
                    // handshake writes finish to avoid 100% CPU busy-spin).
                    unsafe {
                        epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev);
                    }
                }
                if c.in_epoll {
                    map.insert(
                        fd,
                        IdleConn {
                            conn: c,
                            idle_since: Instant::now(),
                        },
                    );
                    return;
                }
            }
        }
        if c.in_epoll
            && let Some(&epfd) = self.epfds.get(&lid)
        {
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_DEL, c.stream.raw_fd(), std::ptr::null_mut());
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn sweep_stale_conns(&mut self, listener_id: i64, epfd: i32, force: bool) {
        let now = Instant::now();
        if !force && now.duration_since(self.last_sweep) < Duration::from_millis(500) {
            return;
        }
        self.last_sweep = now;
        if let Some(map) = self.idle_maps.get_mut(&listener_id) {
            map.retain(|&fd, ic| {
                // Slowloris defense: partial/in-progress requests get max 2s; idle Keep-Alive gets 10s
                let keep = if let Some(started) = ic.conn.req_started {
                    now.duration_since(started) < Duration::from_secs(2)
                } else {
                    now.duration_since(ic.idle_since) < Duration::from_secs(10)
                };
                if !keep && ic.conn.in_epoll {
                    unsafe {
                        epoll_ctl(epfd, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
                    }
                }
                keep
            });
        }
    }

    fn recycle_or_drop(&mut self, mut c: ActiveConn) {
        let lid = c.listener_id;
        if c.keep_alive && c.reqs_served < 100_000 && matches!(c.stream, ConnStream::Plain(_)) {
            c.method.clear();
            c.path.clear();
            c.headers.clear();
            c.body.clear();
            c.tag.clear();
            c.resp_headers.clear();
            c.body_bytes.clear();
            if c.body_bytes.capacity() > 64 * 1024 {
                c.body_bytes = Vec::new();
            }
            c.req_started = None;
            // Release huge upload buffers so idle Keep-Alive sockets cannot retain 4 MiB each
            if c.read_buf.is_empty() && c.read_buf.capacity() > 64 * 1024 {
                c.read_buf = Vec::with_capacity(4096);
            }
            if !c.read_buf.is_empty() {
                self.ready_queues.entry(lid).or_default().push_back(c);
                return;
            }
            #[cfg(target_os = "linux")]
            {
                let fd = match c.stream {
                    ConnStream::Plain(ref s) => s.as_raw_fd(),
                    #[cfg(feature = "tls")]
                    ConnStream::Tls(_) => -1,
                };
                if fd >= 0
                    && let Some(&epfd) = self.epfds.get(&lid)
                {
                    let map = self.idle_maps.entry(lid).or_default();
                    if map.len() < 4096 {
                        if !c.in_epoll {
                            let mut ev = EpollEvent {
                                events: EPOLLIN,
                                data: fd as u64,
                            };
                            // SAFETY: Valid `epfd` and open socket `fd`.
                            let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
                            if rc == 0 {
                                c.in_epoll = true;
                            }
                        }
                        if c.in_epoll {
                            map.insert(
                                fd,
                                IdleConn {
                                    conn: c,
                                    idle_since: Instant::now(),
                                },
                            );
                            return;
                        }
                    }
                }
            }
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            {
                let fd = c.stream.raw_fd();
                if fd >= 0
                    && let Some(&kqfd) = self.kqfds.get(&lid)
                {
                    let map = self.idle_maps.entry(lid).or_default();
                    if map.len() < 4096 {
                        if !c.in_epoll {
                            let ev = KEvent {
                                ident: fd as usize,
                                filter: EVFILT_READ,
                                flags: EV_ADD,
                                fflags: 0,
                                data: 0,
                                udata: std::ptr::null_mut(),
                            };
                            let rc = unsafe {
                                kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null())
                            };
                            if rc >= 0 {
                                c.in_epoll = true;
                            }
                        }
                        if c.in_epoll {
                            map.insert(
                                fd,
                                IdleConn {
                                    conn: c,
                                    idle_since: Instant::now(),
                                },
                            );
                            return;
                        }
                    }
                }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            {
                let pool = self.idle_conns.entry(lid).or_default();
                if pool.len() < 256 {
                    pool.push(IdleConn {
                        conn: c,
                        idle_since: Instant::now(),
                    });
                    return;
                }
            }
        }
        #[cfg(target_os = "linux")]
        if c.in_epoll
            && let Some(&epfd) = self.epfds.get(&lid)
        {
            // SAFETY: Deregister fd from epoll before dropping socket.
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_DEL, c.stream.raw_fd(), std::ptr::null_mut());
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        if c.in_epoll
            && let Some(&kqfd) = self.kqfds.get(&lid)
        {
            let ev = KEvent {
                ident: c.stream.raw_fd() as usize,
                filter: EVFILT_READ,
                flags: EV_DELETE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
        }
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    fn ensure_kqfd(&mut self, listener_id: i64, listener_fd: i32) -> i32 {
        if let Some(&kqfd) = self.kqfds.get(&listener_id) {
            return kqfd;
        }
        let kqfd = unsafe { kqueue() };
        if kqfd >= 0 {
            let ev = KEvent {
                ident: listener_fd as usize,
                filter: EVFILT_READ,
                flags: EV_ADD,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
            self.kqfds.insert(listener_id, kqfd);
        }
        kqfd
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    fn park_partial_or_drop_kq(&mut self, mut c: ActiveConn) {
        let lid = c.listener_id;
        let fd = c.stream.raw_fd();
        if fd >= 0
            && let Some(&kqfd) = self.kqfds.get(&lid)
        {
            let map = self.idle_maps.entry(lid).or_default();
            if map.len() < 4096 {
                if !c.in_epoll {
                    let ev = KEvent {
                        ident: fd as usize,
                        filter: EVFILT_READ,
                        flags: EV_ADD,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    };
                    let rc =
                        unsafe { kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
                    if rc >= 0 {
                        c.in_epoll = true;
                    }
                }
                if c.in_epoll {
                    map.insert(
                        fd,
                        IdleConn {
                            conn: c,
                            idle_since: Instant::now(),
                        },
                    );
                    return;
                }
            }
        }
        if c.in_epoll
            && let Some(&kqfd) = self.kqfds.get(&lid)
        {
            let ev = KEvent {
                ident: c.stream.raw_fd() as usize,
                filter: EVFILT_READ,
                flags: EV_DELETE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
        }
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    fn sweep_stale_conns_kq(&mut self, listener_id: i64, kqfd: i32, force: bool) {
        let now = Instant::now();
        if !force && now.duration_since(self.last_sweep) < Duration::from_millis(500) {
            return;
        }
        self.last_sweep = now;
        if let Some(map) = self.idle_maps.get_mut(&listener_id) {
            map.retain(|&fd, ic| {
                let keep = if let Some(started) = ic.conn.req_started {
                    now.duration_since(started) < Duration::from_secs(2)
                } else {
                    now.duration_since(ic.idle_since) < Duration::from_secs(10)
                };
                if !keep && ic.conn.in_epoll {
                    let ev = KEvent {
                        ident: fd as usize,
                        filter: EVFILT_READ,
                        flags: EV_DELETE,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    };
                    unsafe {
                        kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
                    }
                }
                keep
            });
        }
    }
}

impl Drop for TlWebState {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            for (_, epfd) in self.epfds.drain() {
                if epfd >= 0 {
                    // SAFETY: `epfd` was created by `epoll_create1` and owned exclusively by `TlWebState`.
                    drop(unsafe { std::fs::File::from_raw_fd(epfd) });
                }
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            for (_, kqfd) in self.kqfds.drain() {
                if kqfd >= 0 {
                    // SAFETY: `kqfd` was created by `kqueue()` and owned exclusively by `TlWebState`.
                    drop(unsafe { std::fs::File::from_raw_fd(kqfd) });
                }
            }
        }
    }
}

thread_local! {
    static TL_WEB: RefCell<TlWebState> = RefCell::new(TlWebState::new());
}

// Lock-free multi-core worker budget & request counter
static WEB_BUDGET_MAX: AtomicI64 = AtomicI64::new(0);
static WEB_SERVED_TOTAL: AtomicI64 = AtomicI64::new(0);

pub fn web_budget_init(max_reqs: i64) -> i64 {
    WEB_BUDGET_MAX.store(max_reqs.max(0), Ordering::Relaxed);
    WEB_SERVED_TOTAL.store(0, Ordering::Relaxed);
    0
}

/// Atomically record one served request; returns `1` if the worker should keep serving,
/// or `0` once `max_reqs` has been reached (when `max_reqs > 0`).
pub fn web_budget_take() -> i64 {
    let n = WEB_SERVED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
    let max = WEB_BUDGET_MAX.load(Ordering::Relaxed);
    if max > 0 && n >= max { 0 } else { 1 }
}

pub fn web_served_count() -> i64 {
    WEB_SERVED_TOTAL.load(Ordering::Relaxed)
}

/// Spawn `num_workers` OS threads running compiled Tektite `fn(worker_id: i64, ctx: i64) -> i64`
/// in parallel across CPU cores, joining all workers before returning.
///
/// # Safety
/// `fn_ptr` must be a valid compiled Tektite `extern "C" fn(i64, i64) -> i64` address.
pub unsafe fn web_spawn_workers(num_workers: i64, ctx: i64, fn_ptr: usize) -> i64 {
    if fn_ptr == 0 || !crate::is_registered_callback(fn_ptr, crate::CB_SIG_I64_I64_I64) {
        return -1;
    }
    let n = num_workers.clamp(1, 256) as usize;
    // SAFETY: Caller passes valid compiled Tektite function pointer (`MirInst::FnAddr`).
    let f: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(fn_ptr) };
    if n == 1 {
        return f(0, ctx);
    }
    #[cfg(target_os = "linux")]
    let group = WorkerGroup::new(n);

    let mut handles = Vec::with_capacity(n);
    for wid in 0..n {
        let w = wid as i64;
        #[cfg(target_os = "linux")]
        let g = Arc::clone(&group);
        let spawned = std::thread::Builder::new()
            .name(format!("tk-web-{wid}"))
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                #[cfg(target_os = "linux")]
                TL_WORKER_GROUP.with(|cell| *cell.borrow_mut() = Some((g, wid)));
                let rc = f(w, ctx);
                #[cfg(target_os = "linux")]
                TL_WORKER_GROUP.with(|cell| *cell.borrow_mut() = None);
                rc
            });
        if let Ok(h) = spawned {
            handles.push(h);
        }
    }
    let mut last_rc = 0i64;
    for h in handles {
        if let Ok(rc) = h.join() {
            last_rc = rc;
        }
    }
    #[cfg(target_os = "linux")]
    group.shutdown();
    last_rc
}

// ============================================================================
// 2b. Pre-Compressed Compile-Time Static Assets (`embed_asset` / `web_resp_asset`)
//     Pre-baked complete HTTP/1.1 wire buffers -> ONE write() syscall, ZERO allocs!
// ============================================================================

struct StaticAsset {
    mime: String,
    etag: String,
    raw: Vec<u8>,
    gzip: Vec<u8>,
    brotli: Vec<u8>,
    // Pre-baked full HTTP/1.1 responses (header + body concatenated) for 1-syscall serving:
    wire_br_ka: Vec<u8>,
    wire_br_close: Vec<u8>,
    wire_gz_ka: Vec<u8>,
    wire_gz_close: Vec<u8>,
    wire_raw_ka: Vec<u8>,
    wire_raw_close: Vec<u8>,
    wire_304_ka: Vec<u8>,
    wire_304_close: Vec<u8>,
}

fn bake_wire(mime: &str, etag: &str, enc: &str, conn: &str, body: &[u8]) -> Vec<u8> {
    let hdr = if enc.is_empty() {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nVary: Accept-Encoding\r\nETag: {etag}\r\nCache-Control: public, max-age=3600\r\nConnection: {conn}\r\n\r\n",
            body.len()
        )
    } else {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nContent-Encoding: {enc}\r\nVary: Accept-Encoding\r\nETag: {etag}\r\nCache-Control: public, max-age=3600\r\nConnection: {conn}\r\n\r\n",
            body.len()
        )
    };
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

static ASSETS: OnceLock<RwLock<Vec<Arc<StaticAsset>>>> = OnceLock::new();
fn assets() -> &'static RwLock<Vec<Arc<StaticAsset>>> {
    ASSETS.get_or_init(|| RwLock::new(Vec::new()))
}

pub fn web_asset_register(mime: &str, etag: &str, raw: &[u8], gzip: &[u8], brotli: &[u8]) -> i64 {
    let mime_clean = sanitize_header_value(mime);
    let etag_clean = sanitize_header_value(etag);
    let mime = mime_clean.as_ref();
    let etag = etag_clean.as_ref();
    let wire_br_ka = if !brotli.is_empty() && brotli.len() < raw.len() {
        bake_wire(mime, etag, "br", "keep-alive", brotli)
    } else {
        Vec::new()
    };
    let wire_br_close = if !brotli.is_empty() && brotli.len() < raw.len() {
        bake_wire(mime, etag, "br", "close", brotli)
    } else {
        Vec::new()
    };
    let wire_gz_ka = if !gzip.is_empty() && gzip.len() < raw.len() {
        bake_wire(mime, etag, "gzip", "keep-alive", gzip)
    } else {
        Vec::new()
    };
    let wire_gz_close = if !gzip.is_empty() && gzip.len() < raw.len() {
        bake_wire(mime, etag, "gzip", "close", gzip)
    } else {
        Vec::new()
    };
    let wire_raw_ka = bake_wire(mime, etag, "", "keep-alive", raw);
    let wire_raw_close = bake_wire(mime, etag, "", "close", raw);
    let wire_304_ka = format!(
        "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nVary: Accept-Encoding\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes();
    let wire_304_close = format!(
        "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nVary: Accept-Encoding\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();

    let entry = Arc::new(StaticAsset {
        mime: mime.to_string(),
        etag: etag.to_string(),
        raw: raw.to_vec(),
        gzip: gzip.to_vec(),
        brotli: brotli.to_vec(),
        wire_br_ka,
        wire_br_close,
        wire_gz_ka,
        wire_gz_close,
        wire_raw_ka,
        wire_raw_close,
        wire_304_ka,
        wire_304_close,
    });
    if let Ok(mut list) = assets().write() {
        list.push(entry);
        return list.len() as i64;
    }
    0
}

fn get_asset(asset_id: i64) -> Option<Arc<StaticAsset>> {
    if asset_id <= 0 {
        return None;
    }
    let list = assets().read().ok()?;
    list.get((asset_id - 1) as usize).cloned()
}

pub fn web_asset_etag(asset_id: i64) -> String {
    get_asset(asset_id)
        .map(|a| a.etag.clone())
        .unwrap_or_default()
}

pub fn web_asset_mime(asset_id: i64) -> String {
    get_asset(asset_id)
        .map(|a| a.mime.clone())
        .unwrap_or_default()
}

pub fn web_asset_size(asset_id: i64, encoding: &str) -> i64 {
    let Some(a) = get_asset(asset_id) else {
        return 0;
    };
    match encoding {
        "br" | "brotli" => a.brotli.len() as i64,
        "gzip" | "gz" => a.gzip.len() as i64,
        _ => a.raw.len() as i64,
    }
}

fn header_accepts_encoding(accept_enc: &str, target: &str) -> bool {
    for part in accept_enc.split(',') {
        let mut pieces = part.split(';');
        let tok = pieces.next().unwrap_or("").trim();
        if tok.eq_ignore_ascii_case(target) {
            // Respect explicit `;q=0` / `;q=0.0` opt-out
            let rejected = pieces.any(|p| {
                let p = p.trim();
                p.eq_ignore_ascii_case("q=0")
                    || p.eq_ignore_ascii_case("q=0.0")
                    || p.eq_ignore_ascii_case("q=0.00")
                    || p.eq_ignore_ascii_case("q=0.000")
            });
            if !rejected {
                return true;
            }
        }
    }
    false
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let inm = if_none_match.trim();
    if inm.is_empty() || etag.is_empty() {
        return false;
    }
    if inm == "*" {
        return true;
    }
    let norm = etag.strip_prefix("W/").unwrap_or(etag);
    inm.split(',').any(|cand| {
        let c = cand.trim();
        let c_norm = c.strip_prefix("W/").unwrap_or(c);
        c == etag || c_norm == norm
    })
}

/// Write pre-baked asset wire response straight from `ActiveConn.headers` (zero string copies!).
fn write_asset_for_conn(c: &mut ActiveConn, extra_headers: &str, asset: &StaticAsset) -> i64 {
    let inm = web_header_slice(&c.headers, "If-None-Match");
    let not_modified = etag_matches(inm, &asset.etag);
    let ae = if not_modified {
        ""
    } else {
        web_header_slice(&c.headers, "Accept-Encoding")
    };
    let ka = c.keep_alive;
    c.reqs_served = c.reqs_served.saturating_add(1);

    if extra_headers.is_empty() && c.resp_headers.is_empty() {
        let wire: &[u8] = if not_modified {
            if ka {
                &asset.wire_304_ka
            } else {
                &asset.wire_304_close
            }
        } else if header_accepts_encoding(ae, "br") && !asset.wire_br_ka.is_empty() {
            if ka {
                &asset.wire_br_ka
            } else {
                &asset.wire_br_close
            }
        } else if header_accepts_encoding(ae, "gzip") && !asset.wire_gz_ka.is_empty() {
            if ka {
                &asset.wire_gz_ka
            } else {
                &asset.wire_gz_close
            }
        } else if ka {
            &asset.wire_raw_ka
        } else {
            &asset.wire_raw_close
        };
        let ok = c.stream.write_all(wire).is_ok()
            && match c.stream {
                ConnStream::Plain(_) => true,
                #[cfg(feature = "tls")]
                ConnStream::Tls(_) => c.stream.flush().is_ok(),
            };
        return if ok {
            if not_modified { 304 } else { 200 }
        } else {
            c.keep_alive = false;
            0
        };
    }

    let (enc, body): (&str, &[u8]) = if not_modified {
        ("", &[])
    } else if header_accepts_encoding(ae, "br")
        && !asset.brotli.is_empty()
        && asset.brotli.len() < asset.raw.len()
    {
        ("br", &asset.brotli)
    } else if header_accepts_encoding(ae, "gzip")
        && !asset.gzip.is_empty()
        && asset.gzip.len() < asset.raw.len()
    {
        ("gzip", &asset.gzip)
    } else {
        ("", &asset.raw)
    };
    let conn_hdr = if ka { "keep-alive" } else { "close" };
    let queued_hdrs = &c.resp_headers;
    let safe_extra = sanitize_extra_headers(extra_headers);
    let hdr = if not_modified {
        format!(
            "HTTP/1.1 304 Not Modified\r\nETag: {}\r\nVary: Accept-Encoding\r\nConnection: {conn_hdr}\r\n{queued_hdrs}{safe_extra}\r\n",
            asset.etag
        )
    } else if !enc.is_empty() {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nContent-Encoding: {enc}\r\nVary: Accept-Encoding\r\nETag: {}\r\nCache-Control: public, max-age=3600\r\nConnection: {conn_hdr}\r\n{queued_hdrs}{safe_extra}\r\n",
            asset.mime,
            body.len(),
            asset.etag
        )
    } else {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nVary: Accept-Encoding\r\nETag: {}\r\nCache-Control: public, max-age=3600\r\nConnection: {conn_hdr}\r\n{queued_hdrs}{safe_extra}\r\n",
            asset.mime,
            body.len(),
            asset.etag
        )
    };
    c.resp_headers.clear();
    let ok = write_all_pair(&mut c.stream, hdr.as_bytes(), body).is_ok()
        && match c.stream {
            ConnStream::Plain(_) => true,
            #[cfg(feature = "tls")]
            ConnStream::Tls(_) => c.stream.flush().is_ok(),
        };
    if ok {
        if not_modified { 304 } else { 200 }
    } else {
        c.keep_alive = false;
        0
    }
}

pub fn web_resp_asset_extra(
    conn_id: i64,
    req_headers: &str,
    extra_headers: &str,
    asset_id: i64,
) -> i64 {
    let Some(asset) = get_asset(asset_id) else {
        return 0;
    };
    if !req_headers.is_empty() {
        let inm = web_header_slice(req_headers, "If-None-Match");
        let not_modified = etag_matches(inm, &asset.etag);
        let ae = if not_modified {
            ""
        } else {
            web_header_slice(req_headers, "Accept-Encoding")
        };
        return TL_WEB.with(|cell| {
            let mut st = cell.borrow_mut();
            let Some(c) = st.get_conn_mut(conn_id) else {
                return 0;
            };
            let ka = c.keep_alive;
            c.reqs_served = c.reqs_served.saturating_add(1);
            if extra_headers.is_empty() && c.resp_headers.is_empty() {
                let wire: &[u8] = if not_modified {
                    if ka {
                        &asset.wire_304_ka
                    } else {
                        &asset.wire_304_close
                    }
                } else if header_accepts_encoding(ae, "br") && !asset.wire_br_ka.is_empty() {
                    if ka {
                        &asset.wire_br_ka
                    } else {
                        &asset.wire_br_close
                    }
                } else if header_accepts_encoding(ae, "gzip") && !asset.wire_gz_ka.is_empty() {
                    if ka {
                        &asset.wire_gz_ka
                    } else {
                        &asset.wire_gz_close
                    }
                } else if ka {
                    &asset.wire_raw_ka
                } else {
                    &asset.wire_raw_close
                };
                let ok = c.stream.write_all(wire).is_ok()
                    && match c.stream {
                        ConnStream::Plain(_) => true,
                        #[cfg(feature = "tls")]
                        ConnStream::Tls(_) => c.stream.flush().is_ok(),
                    };
                return if ok {
                    if not_modified { 304 } else { 200 }
                } else {
                    c.keep_alive = false;
                    0
                };
            }
            write_asset_for_conn(c, extra_headers, &asset)
        });
    }
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        write_asset_for_conn(c, extra_headers, &asset)
    })
}

pub fn web_resp_asset(conn_id: i64, req_headers: &str, asset_id: i64) -> i64 {
    web_resp_asset_extra(conn_id, req_headers, "", asset_id)
}

pub fn web_resp_asset_conn(conn_id: i64, asset_id: i64) -> i64 {
    let Some(asset) = get_asset(asset_id) else {
        return 0;
    };
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        write_asset_for_conn(c, "", &asset)
    })
}

pub fn web_listen(addr: &str) -> i64 {
    #[cfg(target_os = "linux")]
    {
        let balanced = TL_WORKER_GROUP.with(|cell| {
            let b = cell.borrow();
            b.as_ref().map(|(g, wid)| (Arc::clone(g), *wid))
        });
        if let Some((group, wid)) = balanced {
            if !group.ensure_acceptor(addr) {
                return -1;
            }
            let id = next_id();
            if let Ok(mut m) = listeners().write() {
                m.insert(
                    id,
                    ListenerKind::Balanced {
                        inbox: Arc::clone(&group.inboxes[wid]),
                    },
                );
            }
            return id;
        }
    }
    let Ok(l) = bind_tcp_fast(addr) else {
        return -1;
    };
    let id = next_id();
    if let Ok(mut m) = listeners().write() {
        m.insert(id, ListenerKind::Plain(l));
    }
    id
}

pub fn web_listen_tls(addr: &str, cert_pem_path: &str, key_pem_path: &str) -> i64 {
    #[cfg(feature = "tls")]
    {
        let Ok(cert_pem) = fs::read_to_string(cert_pem_path) else {
            return -1;
        };
        let Ok(key_pem) = fs::read_to_string(key_pem_path) else {
            return -2;
        };
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            decode_pem_blocks(&cert_pem, "CERTIFICATE")
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect();
        if certs.is_empty() {
            return -3;
        }
        let key_der = if let Some(k) = decode_pem_blocks(&key_pem, "PRIVATE KEY")
            .into_iter()
            .next()
        {
            if key_pem.contains("RSA PRIVATE KEY") {
                rustls::pki_types::PrivateKeyDer::Pkcs1(k.into())
            } else if key_pem.contains("EC PRIVATE KEY") {
                rustls::pki_types::PrivateKeyDer::Sec1(k.into())
            } else {
                rustls::pki_types::PrivateKeyDer::Pkcs8(k.into())
            }
        } else {
            return -4;
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let Ok(builder) = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        else {
            return -5;
        };
        let Ok(cfg) = builder
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
        else {
            return -5;
        };
        let Ok(l) = bind_tcp_fast(addr) else {
            return -6;
        };
        let id = next_id();
        if let Ok(mut m) = listeners().write() {
            m.insert(id, ListenerKind::Tls(l, Arc::new(cfg)));
        }
        id
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = (addr, cert_pem_path, key_pem_path);
        -99
    }
}

/// Pop or wait for the next ready `ActiveConn` using Linux `epoll(7)` + strict FIFO `VecDeque`
/// (eliminates Keep-Alive starvation and cuts syscalls 4-8x!).
fn next_ready_conn(listener_id: i64, timeout_ms: i64) -> Result<Option<ActiveConn>, ()> {
    let deadline = if timeout_ms > 0 {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };

    loop {
        // 1. Strict FIFO drain of already-ready connections (zero syscall!)
        let queued = TL_WEB.with(|cell| {
            let mut st = cell.borrow_mut();
            st.ready_queues
                .get_mut(&listener_id)
                .and_then(VecDeque::pop_front)
        });
        if let Some(c) = queued {
            return Ok(Some(c));
        }

        // 2. Linux O(1) epoll(7) batch wait
        #[cfg(target_os = "linux")]
        {
            let (listener_fd, balanced_inbox): (i32, Option<Arc<WorkerInbox>>) = {
                let Ok(m) = listeners().read() else {
                    return Err(());
                };
                let Some(lk) = m.get(&listener_id) else {
                    return Err(());
                };
                match lk {
                    ListenerKind::Plain(l) => (l.as_raw_fd(), None),
                    #[cfg(feature = "tls")]
                    ListenerKind::Tls(l, _) => (l.as_raw_fd(), None),
                    ListenerKind::Balanced { inbox } => (inbox.evfd, Some(Arc::clone(inbox))),
                }
            };

            let wait_ms: i32 = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        0
                    } else {
                        rem.as_millis().min(i32::MAX as u128) as i32
                    }
                }
                None => -1,
            };

            let epfd = TL_WEB.with(|cell| cell.borrow_mut().ensure_epfd(listener_id, listener_fd));
            if epfd < 0 {
                return Err(());
            }

            let mut events = [EpollEvent { events: 0, data: 0 }; 64];
            // SAFETY: `events` is a valid stack array of 64 `EpollEvent` structs.
            let n = unsafe { epoll_wait(epfd, events.as_mut_ptr(), 64, wait_ms) };
            if n == 0 {
                // Evict stale Keep-Alive sockets (> 10s idle) & Slowloris partial sockets (> 2s)
                TL_WEB.with(|cell| {
                    cell.borrow_mut().sweep_stale_conns(listener_id, epfd, true);
                });
                return Ok(None);
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(());
            }

            let mut listener_ready = false;
            TL_WEB.with(|cell| {
                let mut st = cell.borrow_mut();
                st.sweep_stale_conns(listener_id, epfd, false);
                let mut tmp = [0u8; 4096];
                for ev in &events[..n as usize] {
                    let fd = ev.data as i32;
                    if fd == listener_fd {
                        listener_ready = true;
                        continue;
                    }
                    let popped = st
                        .idle_maps
                        .get_mut(&listener_id)
                        .and_then(|map| map.remove(&fd));
                    if let Some(mut ic) = popped {
                        if (ev.events & (EPOLLERR | EPOLLHUP)) != 0 && (ev.events & EPOLLIN) == 0 {
                            if ic.conn.in_epoll {
                                unsafe {
                                    epoll_ctl(epfd, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
                                }
                            }
                            continue;
                        }
                        match ic.conn.stream {
                            ConnStream::Plain(ref s) => {
                                // SAFETY: Non-blocking `recv(MSG_DONTWAIT)` into valid stack buffer `tmp`.
                                let r = unsafe {
                                    recv(
                                        s.as_raw_fd(),
                                        tmp.as_mut_ptr().cast::<std::ffi::c_void>(),
                                        tmp.len(),
                                        MSG_DONTWAIT,
                                    )
                                };
                                if r > 0 {
                                    let rd = r as usize;
                                    ic.conn.read_buf.extend_from_slice(&tmp[..rd]);
                                    st.ready_queues
                                        .entry(listener_id)
                                        .or_default()
                                        .push_back(ic.conn);
                                } else if r < 0
                                    && matches!(
                                        io::Error::last_os_error().kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                    )
                                {
                                    st.idle_maps.entry(listener_id).or_default().insert(fd, ic);
                                } else if ic.conn.in_epoll {
                                    unsafe {
                                        epoll_ctl(epfd, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
                                    }
                                }
                            }
                            #[cfg(feature = "tls")]
                            ConnStream::Tls(_) => {
                                // Let rustls drive encrypted bytes in non-blocking `parse_req_in_place`
                                st.ready_queues
                                    .entry(listener_id)
                                    .or_default()
                                    .push_back(ic.conn);
                            }
                        }
                    }
                }
            });

            if listener_ready {
                let mut new_conns: Vec<ActiveConn> = Vec::new();
                if let Some(ref inbox) = balanced_inbox {
                    inbox.drain_signal();
                    let mut drained = VecDeque::new();
                    if let Ok(mut q) = inbox.queue.lock() {
                        std::mem::swap(&mut drained, &mut *q);
                    }
                    for s in drained {
                        let remote_ip = peer_ip_string(&s);
                        new_conns.push(ActiveConn {
                            listener_id,
                            stream: ConnStream::Plain(s),
                            remote_ip,
                            method: String::with_capacity(8),
                            path: String::with_capacity(64),
                            headers: String::with_capacity(512),
                            body: String::new(),
                            tag: String::with_capacity(32),
                            resp_headers: String::new(),
                            body_bytes: Vec::new(),
                            keep_alive: false,
                            in_epoll: false,
                            reqs_served: 0,
                            read_buf: Vec::with_capacity(4096),
                            req_started: None,
                            balancer_inbox: Some(Arc::clone(inbox)),
                        });
                    }
                } else if let Ok(m) = listeners().read()
                    && let Some(lk) = m.get(&listener_id)
                {
                    // Accept up to 16 new connections per epoll tick so bursts never starve Keep-Alive
                    for _ in 0..16 {
                        match lk {
                            ListenerKind::Plain(l) => {
                                let _ = l.set_nonblocking(true);
                                match l.accept() {
                                    Ok((s, _)) => {
                                        let _ = s.set_nonblocking(false);
                                        let _ = s.set_nodelay(true);
                                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                                        let remote_ip = peer_ip_string(&s);
                                        new_conns.push(ActiveConn {
                                            listener_id,
                                            stream: ConnStream::Plain(s),
                                            remote_ip,
                                            method: String::with_capacity(8),
                                            path: String::with_capacity(64),
                                            headers: String::with_capacity(512),
                                            body: String::new(),
                                            tag: String::with_capacity(32),
                                            resp_headers: String::new(),
                                            body_bytes: Vec::new(),
                                            keep_alive: false,
                                            in_epoll: false,
                                            reqs_served: 0,
                                            read_buf: Vec::with_capacity(4096),
                                            req_started: None,
                                            balancer_inbox: None,
                                        });
                                    }
                                    Err(_) => break,
                                }
                            }
                            #[cfg(feature = "tls")]
                            ListenerKind::Tls(l, cfg) => {
                                let _ = l.set_nonblocking(true);
                                match l.accept() {
                                    Ok((s, _)) => {
                                        let _ = s.set_nonblocking(false);
                                        let _ = s.set_nodelay(true);
                                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                                        let remote_ip = peer_ip_string(&s);
                                        if let Ok(sc) =
                                            rustls::ServerConnection::new(Arc::clone(cfg))
                                        {
                                            new_conns.push(ActiveConn {
                                                listener_id,
                                                stream: ConnStream::Tls(Box::new(
                                                    rustls::StreamOwned::new(sc, s),
                                                )),
                                                remote_ip,
                                                method: String::with_capacity(8),
                                                path: String::with_capacity(64),
                                                headers: String::with_capacity(512),
                                                body: String::new(),
                                                tag: String::with_capacity(32),
                                                resp_headers: String::new(),
                                                body_bytes: Vec::new(),
                                                keep_alive: false,
                                                in_epoll: false,
                                                reqs_served: 0,
                                                read_buf: Vec::with_capacity(4096),
                                                req_started: None,
                                                balancer_inbox: None,
                                            });
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            ListenerKind::Balanced { .. } => break,
                        }
                    }
                }
                if !new_conns.is_empty() {
                    TL_WEB.with(|cell| {
                        let mut st = cell.borrow_mut();
                        let q = st.ready_queues.entry(listener_id).or_default();
                        for c in new_conns {
                            q.push_back(c);
                        }
                    });
                }
            }

            // Pop first ready conn (or continue if only EOF closures happened)
            let next = TL_WEB.with(|cell| {
                cell.borrow_mut()
                    .ready_queues
                    .get_mut(&listener_id)
                    .and_then(VecDeque::pop_front)
            });
            if let Some(c) = next {
                return Ok(Some(c));
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Ok(None);
            }
            continue;
        }

        // 2b. macOS / BSD O(1) kqueue(2) event loop (Plain + TLS + Keep-Alive + Slowloris sweep)
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            let listener_fd: i32 = {
                let Ok(m) = listeners().read() else {
                    return Err(());
                };
                let Some(lk) = m.get(&listener_id) else {
                    return Err(());
                };
                match lk {
                    ListenerKind::Plain(l) => l.as_raw_fd(),
                    #[cfg(feature = "tls")]
                    ListenerKind::Tls(l, _) => l.as_raw_fd(),
                }
            };
            let kqfd = TL_WEB.with(|cell| cell.borrow_mut().ensure_kqfd(listener_id, listener_fd));
            if kqfd < 0 {
                return Err(());
            }
            let ts_val: Option<KqTimeSpec> = deadline.map(|dl| {
                let rem = dl.saturating_duration_since(Instant::now());
                KqTimeSpec {
                    tv_sec: rem.as_secs() as isize,
                    tv_nsec: rem.subsec_nanos() as isize,
                }
            });
            let ts_ptr = ts_val
                .as_ref()
                .map_or(std::ptr::null(), |t| t as *const KqTimeSpec);
            let mut events = [KEvent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            }; 64];
            let n = unsafe { kevent(kqfd, std::ptr::null(), 0, events.as_mut_ptr(), 64, ts_ptr) };
            if n == 0 {
                TL_WEB.with(|cell| {
                    cell.borrow_mut()
                        .sweep_stale_conns_kq(listener_id, kqfd, true);
                });
                return Ok(None);
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(());
            }

            let mut listener_ready = false;
            TL_WEB.with(|cell| {
                let mut st = cell.borrow_mut();
                st.sweep_stale_conns_kq(listener_id, kqfd, false);
                let mut tmp = [0u8; 4096];
                for ev in &events[..n as usize] {
                    let fd = ev.ident as i32;
                    if fd == listener_fd {
                        listener_ready = true;
                        continue;
                    }
                    let popped = st
                        .idle_maps
                        .get_mut(&listener_id)
                        .and_then(|map| map.remove(&fd));
                    if let Some(mut ic) = popped {
                        if (ev.flags & EV_ERROR) != 0 || ((ev.flags & EV_EOF) != 0 && ev.data <= 0)
                        {
                            if ic.conn.in_epoll {
                                let del = KEvent {
                                    ident: fd as usize,
                                    filter: EVFILT_READ,
                                    flags: EV_DELETE,
                                    fflags: 0,
                                    data: 0,
                                    udata: std::ptr::null_mut(),
                                };
                                unsafe {
                                    kevent(
                                        kqfd,
                                        &del,
                                        1,
                                        std::ptr::null_mut(),
                                        0,
                                        std::ptr::null(),
                                    );
                                }
                            }
                            continue;
                        }
                        match ic.conn.stream {
                            ConnStream::Plain(ref s) => {
                                let r = unsafe {
                                    recv(
                                        s.as_raw_fd(),
                                        tmp.as_mut_ptr().cast::<core::ffi::c_void>(),
                                        tmp.len(),
                                        KQ_MSG_DONTWAIT,
                                    )
                                };
                                if r > 0 {
                                    let rd = r as usize;
                                    ic.conn.read_buf.extend_from_slice(&tmp[..rd]);
                                    st.ready_queues
                                        .entry(listener_id)
                                        .or_default()
                                        .push_back(ic.conn);
                                } else if r < 0
                                    && matches!(
                                        io::Error::last_os_error().kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                    )
                                {
                                    st.idle_maps.entry(listener_id).or_default().insert(fd, ic);
                                } else if ic.conn.in_epoll {
                                    let del = KEvent {
                                        ident: fd as usize,
                                        filter: EVFILT_READ,
                                        flags: EV_DELETE,
                                        fflags: 0,
                                        data: 0,
                                        udata: std::ptr::null_mut(),
                                    };
                                    unsafe {
                                        kevent(
                                            kqfd,
                                            &del,
                                            1,
                                            std::ptr::null_mut(),
                                            0,
                                            std::ptr::null(),
                                        );
                                    }
                                }
                            }
                            #[cfg(feature = "tls")]
                            ConnStream::Tls(_) => {
                                st.ready_queues
                                    .entry(listener_id)
                                    .or_default()
                                    .push_back(ic.conn);
                            }
                        }
                    }
                }
            });

            if listener_ready {
                let mut new_conns: Vec<ActiveConn> = Vec::new();
                if let Ok(m) = listeners().read()
                    && let Some(lk) = m.get(&listener_id)
                {
                    for _ in 0..16 {
                        match lk {
                            ListenerKind::Plain(l) => {
                                let _ = l.set_nonblocking(true);
                                match l.accept() {
                                    Ok((s, _)) => {
                                        let _ = s.set_nonblocking(false);
                                        let _ = s.set_nodelay(true);
                                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                                        let remote_ip = peer_ip_string(&s);
                                        new_conns.push(ActiveConn {
                                            listener_id,
                                            stream: ConnStream::Plain(s),
                                            remote_ip,
                                            method: String::with_capacity(8),
                                            path: String::with_capacity(64),
                                            headers: String::with_capacity(512),
                                            body: String::new(),
                                            tag: String::with_capacity(32),
                                            resp_headers: String::new(),
                                            body_bytes: Vec::new(),
                                            keep_alive: false,
                                            in_epoll: false,
                                            reqs_served: 0,
                                            read_buf: Vec::with_capacity(4096),
                                            req_started: None,
                                        });
                                    }
                                    Err(_) => break,
                                }
                            }
                            #[cfg(feature = "tls")]
                            ListenerKind::Tls(l, cfg) => {
                                let _ = l.set_nonblocking(true);
                                match l.accept() {
                                    Ok((s, _)) => {
                                        let _ = s.set_nonblocking(false);
                                        let _ = s.set_nodelay(true);
                                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                                        let remote_ip = peer_ip_string(&s);
                                        if let Ok(sc) =
                                            rustls::ServerConnection::new(Arc::clone(cfg))
                                        {
                                            new_conns.push(ActiveConn {
                                                listener_id,
                                                stream: ConnStream::Tls(Box::new(
                                                    rustls::StreamOwned::new(sc, s),
                                                )),
                                                remote_ip,
                                                method: String::with_capacity(8),
                                                path: String::with_capacity(64),
                                                headers: String::with_capacity(512),
                                                body: String::new(),
                                                tag: String::with_capacity(32),
                                                resp_headers: String::new(),
                                                body_bytes: Vec::new(),
                                                keep_alive: false,
                                                in_epoll: false,
                                                reqs_served: 0,
                                                read_buf: Vec::with_capacity(4096),
                                                req_started: None,
                                            });
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
                if !new_conns.is_empty() {
                    TL_WEB.with(|cell| {
                        let mut st = cell.borrow_mut();
                        let q = st.ready_queues.entry(listener_id).or_default();
                        for c in new_conns {
                            q.push_back(c);
                        }
                    });
                }
            }
            let next = TL_WEB.with(|cell| {
                cell.borrow_mut()
                    .ready_queues
                    .get_mut(&listener_id)
                    .and_then(VecDeque::pop_front)
            });
            if let Some(c) = next {
                return Ok(Some(c));
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Ok(None);
            }
            continue;
        }

        // 2c. Other Unix fallback: FIFO poll(2)
        #[cfg(all(
            unix,
            not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))
        ))]
        {
            let listener_fd: i32 = {
                let Ok(m) = listeners().read() else {
                    return Err(());
                };
                let Some(lk) = m.get(&listener_id) else {
                    return Err(());
                };
                match lk {
                    ListenerKind::Plain(l) => l.as_raw_fd(),
                    #[cfg(feature = "tls")]
                    ListenerKind::Tls(l, _) => l.as_raw_fd(),
                }
            };
            let wait_ms: i32 = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        0
                    } else {
                        rem.as_millis().min(i32::MAX as u128) as i32
                    }
                }
                None => -1,
            };
            let listener_ready = TL_WEB.with(|cell| {
                let mut st = cell.borrow_mut();
                let mut fds = std::mem::take(&mut st.poll_fds);
                fds.clear();
                fds.push(PollFd {
                    fd: listener_fd,
                    events: POLLIN,
                    revents: 0,
                });
                if let Some(pool) = st.idle_conns.get(&listener_id) {
                    for ic in pool {
                        if let ConnStream::Plain(ref s) = ic.conn.stream {
                            fds.push(PollFd {
                                fd: s.as_raw_fd(),
                                events: POLLIN,
                                revents: 0,
                            });
                        }
                    }
                }
                let pr = unsafe { poll(fds.as_mut_ptr(), fds.len(), wait_ms) };
                if pr <= 0 {
                    st.poll_fds = fds;
                    return Err(pr);
                }
                let lr = (fds[0].revents & POLLIN) != 0;
                let mut tmp = [0u8; 4096];
                for pfd in fds.iter().skip(1) {
                    if pfd.revents == 0 {
                        continue;
                    }
                    let popped = st.idle_conns.get_mut(&listener_id).and_then(|pool| {
                        pool.iter()
                            .position(|ic| match ic.conn.stream {
                                ConnStream::Plain(ref s) => s.as_raw_fd() == pfd.fd,
                                #[cfg(feature = "tls")]
                                ConnStream::Tls(_) => false,
                            })
                            .map(|pos| pool.swap_remove(pos))
                    });
                    if let Some(mut ic) = popped
                        && (pfd.revents & (POLLIN | POLLHUP)) != 0
                    {
                        let rd = match ic.conn.stream {
                            ConnStream::Plain(ref mut s) => s.read(&mut tmp).unwrap_or(0),
                            #[cfg(feature = "tls")]
                            ConnStream::Tls(_) => 0,
                        };
                        if rd > 0 {
                            ic.conn.read_buf.extend_from_slice(&tmp[..rd]);
                            st.ready_queues
                                .entry(listener_id)
                                .or_default()
                                .push_back(ic.conn);
                        }
                    }
                }
                st.poll_fds = fds;
                Ok(lr)
            });
            match listener_ready {
                Err(0) => return Ok(None),
                Err(_) => return Err(()),
                Ok(lr) => {
                    if lr
                        && let Ok(m) = listeners().read()
                        && let Some(lk) = m.get(&listener_id)
                        && let ListenerKind::Plain(l) = lk
                    {
                        let _ = l.set_nonblocking(true);
                        if let Ok((s, _)) = l.accept() {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_nodelay(true);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            TL_WEB.with(|cell| {
                                cell.borrow_mut()
                                    .ready_queues
                                    .entry(listener_id)
                                    .or_default()
                                    .push_back(ActiveConn {
                                        listener_id,
                                        remote_ip: peer_ip_string(&s),
                                        stream: ConnStream::Plain(s),
                                        method: String::with_capacity(8),
                                        path: String::with_capacity(64),
                                        headers: String::with_capacity(512),
                                        body: String::new(),
                                        tag: String::with_capacity(32),
                                        resp_headers: String::new(),
                                        body_bytes: Vec::new(),
                                        keep_alive: false,
                                        in_epoll: false,
                                        reqs_served: 0,
                                        read_buf: Vec::with_capacity(4096),
                                        req_started: None,
                                    });
                            });
                        }
                    }
                    let next = TL_WEB.with(|cell| {
                        cell.borrow_mut()
                            .ready_queues
                            .get_mut(&listener_id)
                            .and_then(VecDeque::pop_front)
                    });
                    if let Some(c) = next {
                        return Ok(Some(c));
                    }
                    if let Some(dl) = deadline
                        && Instant::now() >= dl
                    {
                        return Ok(None);
                    }
                }
            }
        }

        // 2d. Windows WSAPoll event loop (Plain + TLS + Keep-Alive + idle sweep)
        #[cfg(target_os = "windows")]
        {
            let listener_sock: usize = {
                let Ok(m) = listeners().read() else {
                    return Err(());
                };
                let Some(lk) = m.get(&listener_id) else {
                    return Err(());
                };
                match lk {
                    ListenerKind::Plain(l) => l.as_raw_socket() as usize,
                    #[cfg(feature = "tls")]
                    ListenerKind::Tls(l, _) => l.as_raw_socket() as usize,
                }
            };
            let wait_ms: i32 = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        0
                    } else {
                        rem.as_millis().min(i32::MAX as u128) as i32
                    }
                }
                None => -1,
            };
            let listener_ready = TL_WEB.with(|cell| {
                let mut st = cell.borrow_mut();
                let now = Instant::now();
                if now.duration_since(st.last_sweep) >= Duration::from_millis(500) {
                    st.last_sweep = now;
                    if let Some(pool) = st.idle_conns.get_mut(&listener_id) {
                        pool.retain(|ic| {
                            now.duration_since(ic.idle_since) < Duration::from_secs(10)
                        });
                    }
                }
                let mut fds = std::mem::take(&mut st.wsa_poll_fds);
                fds.clear();
                fds.push(WsaPollFd {
                    fd: listener_sock,
                    events: WSA_POLLRDNORM,
                    revents: 0,
                });
                if let Some(pool) = st.idle_conns.get(&listener_id) {
                    for ic in pool {
                        let sock = match ic.conn.stream {
                            ConnStream::Plain(ref s) => s.as_raw_socket() as usize,
                            #[cfg(feature = "tls")]
                            ConnStream::Tls(ref t) => t.sock.as_raw_socket() as usize,
                        };
                        fds.push(WsaPollFd {
                            fd: sock,
                            events: WSA_POLLRDNORM,
                            revents: 0,
                        });
                    }
                }
                let pr = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, wait_ms) };
                if pr <= 0 {
                    st.wsa_poll_fds = fds;
                    return Err(pr);
                }
                let lr = (fds[0].revents & WSA_POLLRDNORM) != 0;
                let mut tmp = [0u8; 4096];
                for pfd in fds.iter().skip(1) {
                    if pfd.revents == 0 {
                        continue;
                    }
                    let popped = st.idle_conns.get_mut(&listener_id).and_then(|pool| {
                        pool.iter()
                            .position(|ic| {
                                let sock = match ic.conn.stream {
                                    ConnStream::Plain(ref s) => s.as_raw_socket() as usize,
                                    #[cfg(feature = "tls")]
                                    ConnStream::Tls(ref t) => t.sock.as_raw_socket() as usize,
                                };
                                sock == pfd.fd
                            })
                            .map(|pos| pool.swap_remove(pos))
                    });
                    if let Some(mut ic) = popped {
                        if (pfd.revents & (WSA_POLLERR | WSA_POLLHUP)) != 0
                            && (pfd.revents & WSA_POLLRDNORM) == 0
                        {
                            continue;
                        }
                        match ic.conn.stream {
                            ConnStream::Plain(ref mut s) => {
                                let rd = s.read(&mut tmp).unwrap_or(0);
                                if rd > 0 {
                                    ic.conn.read_buf.extend_from_slice(&tmp[..rd]);
                                    st.ready_queues
                                        .entry(listener_id)
                                        .or_default()
                                        .push_back(ic.conn);
                                }
                            }
                            #[cfg(feature = "tls")]
                            ConnStream::Tls(_) => {
                                st.ready_queues
                                    .entry(listener_id)
                                    .or_default()
                                    .push_back(ic.conn);
                            }
                        }
                    }
                }
                st.wsa_poll_fds = fds;
                Ok(lr)
            });
            match listener_ready {
                Err(0) => return Ok(None),
                Err(_) => return Err(()),
                Ok(lr) => {
                    if lr {
                        let mut new_conns: Vec<ActiveConn> = Vec::new();
                        if let Ok(m) = listeners().read()
                            && let Some(lk) = m.get(&listener_id)
                        {
                            for _ in 0..16 {
                                match lk {
                                    ListenerKind::Plain(l) => {
                                        let _ = l.set_nonblocking(true);
                                        match l.accept() {
                                            Ok((s, _)) => {
                                                let _ = s.set_nonblocking(false);
                                                let _ = s.set_nodelay(true);
                                                let _ = s
                                                    .set_read_timeout(Some(Duration::from_secs(5)));
                                                let _ = s.set_write_timeout(Some(
                                                    Duration::from_secs(5),
                                                ));
                                                let remote_ip = peer_ip_string(&s);
                                                new_conns.push(ActiveConn {
                                                    listener_id,
                                                    remote_ip,
                                                    stream: ConnStream::Plain(s),
                                                    method: String::with_capacity(8),
                                                    path: String::with_capacity(64),
                                                    headers: String::with_capacity(512),
                                                    body: String::new(),
                                                    tag: String::with_capacity(32),
                                                    resp_headers: String::new(),
                                                    body_bytes: Vec::new(),
                                                    keep_alive: false,
                                                    in_epoll: false,
                                                    reqs_served: 0,
                                                    read_buf: Vec::with_capacity(4096),
                                                    req_started: None,
                                                });
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                    #[cfg(feature = "tls")]
                                    ListenerKind::Tls(l, cfg) => {
                                        let _ = l.set_nonblocking(true);
                                        match l.accept() {
                                            Ok((s, _)) => {
                                                let _ = s.set_nonblocking(false);
                                                let _ = s.set_nodelay(true);
                                                let _ = s
                                                    .set_read_timeout(Some(Duration::from_secs(5)));
                                                let _ = s.set_write_timeout(Some(
                                                    Duration::from_secs(5),
                                                ));
                                                let remote_ip = peer_ip_string(&s);
                                                if let Ok(sc) =
                                                    rustls::ServerConnection::new(Arc::clone(cfg))
                                                {
                                                    new_conns.push(ActiveConn {
                                                        listener_id,
                                                        remote_ip,
                                                        stream: ConnStream::Tls(Box::new(
                                                            rustls::StreamOwned::new(sc, s),
                                                        )),
                                                        method: String::with_capacity(8),
                                                        path: String::with_capacity(64),
                                                        headers: String::with_capacity(512),
                                                        body: String::new(),
                                                        tag: String::with_capacity(32),
                                                        resp_headers: String::new(),
                                                        body_bytes: Vec::new(),
                                                        keep_alive: false,
                                                        in_epoll: false,
                                                        reqs_served: 0,
                                                        read_buf: Vec::with_capacity(4096),
                                                        req_started: None,
                                                    });
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                            }
                        }
                        if !new_conns.is_empty() {
                            TL_WEB.with(|cell| {
                                let mut st = cell.borrow_mut();
                                let q = st.ready_queues.entry(listener_id).or_default();
                                for c in new_conns {
                                    q.push_back(c);
                                }
                            });
                        }
                    }
                    let next = TL_WEB.with(|cell| {
                        cell.borrow_mut()
                            .ready_queues
                            .get_mut(&listener_id)
                            .and_then(VecDeque::pop_front)
                    });
                    if let Some(c) = next {
                        return Ok(Some(c));
                    }
                    if let Some(dl) = deadline
                        && Instant::now() >= dl
                    {
                        return Ok(None);
                    }
                }
            }
        }
    }
}

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 24 * 1024 * 1024;
const HARD_MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024 * 1024;
static MAX_HTTP_BODY_BYTES_ATOMIC: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_HTTP_BODY_BYTES);
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_URI_BYTES: usize = 8 * 1024;

#[inline]
fn max_http_body_bytes() -> usize {
    MAX_HTTP_BODY_BYTES_ATOMIC.load(Ordering::Relaxed)
}

/// Configure the maximum accepted HTTP request body size in bytes (default: 24 MiB, max: 2 GiB).
/// When `limit > 0`, updates the cap (clamped to `[1024, 2 GiB]`) and returns the previous cap.
/// When `limit <= 0`, returns the current cap without modifying it.
pub fn web_set_max_body_bytes(limit: i64) -> i64 {
    if limit <= 0 {
        return max_http_body_bytes() as i64;
    }
    let clamped = (limit as usize).clamp(1024, HARD_MAX_HTTP_BODY_BYTES);
    MAX_HTTP_BODY_BYTES_ATOMIC.swap(clamped, Ordering::Relaxed) as i64
}

#[inline]
fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpBodyMode {
    Fixed(usize),
    Chunked,
}

/// Strictly validate an HTTP/1.1 request head (request-line + headers before `\r\n\r\n`) against
/// RFC 9112 smuggling, integer overflow, CRLF/NUL injection, and header flooding attacks.
/// Supports both `Content-Length` and `Transfer-Encoding: chunked` (while strictly rejecting
/// `Transfer-Encoding` + `Content-Length` together as `400 Bad Request`).
pub fn validate_http_head_mode(
    head_bytes: &[u8],
) -> Result<(&str, &str, HttpBodyMode, bool), (u16, &'static str)> {
    if head_bytes.is_empty() {
        return Err((400, "Bad Request"));
    }
    if head_bytes.len() > MAX_HTTP_HEADER_BYTES {
        return Err((431, "Request Header Fields Too Large"));
    }
    // Reject NUL bytes anywhere in header block
    if head_bytes.contains(&0) {
        return Err((400, "Bad Request"));
    }
    let Ok(head) = std::str::from_utf8(head_bytes) else {
        return Err((400, "Bad Request"));
    };
    let mut lines = head.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    // Reject bare LF or CR inside request line
    if first_line.is_empty() || first_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err((400, "Bad Request"));
    }
    let mut parts = first_line.split(' ');
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return Err((400, "Bad Request"));
    }
    if method.is_empty() || method.len() > 16 || !method.bytes().all(is_http_token_byte) {
        return Err((400, "Bad Request"));
    }
    if path.is_empty()
        || path.len() > MAX_HTTP_URI_BYTES
        || !(path.starts_with('/') || (method == "OPTIONS" && path == "*"))
    {
        return Err((400, "Bad Request"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((400, "Bad Request"));
    }

    let mut content_len: Option<usize> = None;
    let mut te_chunked = false;
    let mut te_other = false;
    let mut hdr_count = 0usize;
    let mut host_count = 0usize;
    let mut conn_ka = false;
    let mut conn_close = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        hdr_count += 1;
        if hdr_count > MAX_HTTP_HEADERS {
            return Err((431, "Request Header Fields Too Large"));
        }
        // Reject bare CR/LF or control chars (except HTAB 0x09) inside header lines
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err((400, "Bad Request"));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err((400, "Bad Request"));
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err((400, "Bad Request"));
        }
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if val.is_empty() || host_count > 1 {
                return Err((400, "Bad Request"));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Bad Request"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| (413, "Payload Too Large"))?;
            if parsed > max_http_body_bytes() {
                return Err((413, "Payload Too Large"));
            }
            if let Some(prev) = content_len {
                if prev != parsed {
                    // Conflicting duplicate Content-Length (CL.CL request smuggling)
                    return Err((400, "Bad Request"));
                }
            } else {
                content_len = Some(parsed);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.eq_ignore_ascii_case("chunked") && !te_chunked {
                te_chunked = true;
            } else {
                // Reject duplicate/stacked/non-chunked Transfer-Encoding
                te_other = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("keep-alive") {
                    conn_ka = true;
                } else if t.eq_ignore_ascii_case("close") {
                    conn_close = true;
                }
            }
        }
    }

    if te_chunked || te_other {
        // RFC 9112 §6.3: NEVER accept both Transfer-Encoding and Content-Length (TE.CL smuggling!)
        if content_len.is_some() {
            return Err((400, "Bad Request"));
        }
        if te_other {
            return Err((501, "Not Implemented"));
        }
        if version == "HTTP/1.1" && host_count != 1 {
            return Err((400, "Bad Request"));
        }
        let keep_alive = if conn_close { false } else { conn_ka };
        return Ok((method, path, HttpBodyMode::Chunked, keep_alive));
    }

    if version == "HTTP/1.1" && host_count != 1 {
        return Err((400, "Bad Request"));
    }

    let keep_alive = if conn_close { false } else { conn_ka };
    Ok((
        method,
        path,
        HttpBodyMode::Fixed(content_len.unwrap_or(0)),
        keep_alive,
    ))
}

/// Convenience wrapper preserving `(method, path, content_length, keep_alive)` for fixed-length callers/tests.
pub fn validate_http_head(
    head_bytes: &[u8],
) -> Result<(&str, &str, usize, bool), (u16, &'static str)> {
    match validate_http_head_mode(head_bytes)? {
        (m, p, HttpBodyMode::Fixed(cl), ka) => Ok((m, p, cl, ka)),
        (m, p, HttpBodyMode::Chunked, ka) => Ok((m, p, 0, ka)),
    }
}

/// RFC 9112 §7.1 bounded streaming decoder for `Transfer-Encoding: chunked`.
#[derive(Debug, PartialEq, Eq)]
pub enum ChunkDecode {
    Complete { body: Vec<u8>, consumed: usize },
    Incomplete,
    Error(u16, &'static str),
}

pub fn decode_chunked_body(data: &[u8]) -> ChunkDecode {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut chunks = 0usize;
    loop {
        let Some(rel_crlf) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            if data.len() - pos > 256 {
                return ChunkDecode::Error(400, "Bad Request");
            }
            return ChunkDecode::Incomplete;
        };
        let size_line = &data[pos..pos + rel_crlf];
        let Ok(size_str) = std::str::from_utf8(size_line) else {
            return ChunkDecode::Error(400, "Bad Request");
        };
        // Strip optional chunk extension (`;ext=val`)
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty()
            || hex_part.len() > 16
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return ChunkDecode::Error(400, "Bad Request");
        }
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            return ChunkDecode::Error(413, "Payload Too Large");
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            // Optional trailer headers terminated by empty line `\r\n`
            if pos + 2 > data.len() {
                return ChunkDecode::Incomplete;
            }
            if &data[pos..pos + 2] == b"\r\n" {
                return ChunkDecode::Complete {
                    body: out,
                    consumed: pos + 2,
                };
            }
            let Some(tr_end) = data[pos..].windows(4).position(|w| w == b"\r\n\r\n") else {
                if data.len() - pos > 8192 {
                    return ChunkDecode::Error(431, "Request Header Fields Too Large");
                }
                return ChunkDecode::Incomplete;
            };
            return ChunkDecode::Complete {
                body: out,
                consumed: pos + tr_end + 4,
            };
        }
        chunks += 1;
        if chunks > 10_000 {
            return ChunkDecode::Error(413, "Payload Too Large");
        }
        let Some(new_total) = out.len().checked_add(chunk_len) else {
            return ChunkDecode::Error(413, "Payload Too Large");
        };
        if new_total > max_http_body_bytes() {
            return ChunkDecode::Error(413, "Payload Too Large");
        }
        let Some(chunk_end) = pos.checked_add(chunk_len).and_then(|x| x.checked_add(2)) else {
            return ChunkDecode::Error(413, "Payload Too Large");
        };
        if data.len() < chunk_end {
            return ChunkDecode::Incomplete;
        }
        if &data[pos + chunk_len..chunk_end] != b"\r\n" {
            return ChunkDecode::Error(400, "Bad Request");
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos = chunk_end;
    }
}

/// Extract a field value or uploaded file content from an RFC 7578 `multipart/form-data` request.
fn find_multipart_part<'a>(
    raw_headers: &str,
    body: &'a str,
    want_name: &str,
) -> Option<(Option<&'a str>, &'a str)> {
    let ct_hdr = web_header_slice(raw_headers, "Content-Type");
    let ct = if ct_hdr.is_empty() {
        raw_headers.trim()
    } else {
        ct_hdr
    };
    if !ct.to_ascii_lowercase().contains("multipart/form-data") {
        return None;
    }
    let mut boundary = "";
    for param in ct.split(';').skip(1) {
        if let Some((k, v)) = param.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            boundary = v.trim().trim_matches('"');
            break;
        }
    }
    if boundary.is_empty() || boundary.len() > 128 {
        return None;
    }
    let delim = format!("--{boundary}");
    for part in body.split(&delim).skip(1) {
        if part.starts_with("--") {
            break;
        }
        let trimmed = part.strip_prefix("\r\n").unwrap_or(part);
        let Some((phead, prest)) = trimmed.split_once("\r\n\r\n") else {
            continue;
        };
        let pval = prest.strip_suffix("\r\n").unwrap_or(prest);
        let disp = web_header_slice(phead, "Content-Disposition");
        let mut part_name: Option<&str> = None;
        let mut filename: Option<&str> = None;
        for kv in disp.split(';') {
            if let Some((k, v)) = kv.trim().split_once('=') {
                let k = k.trim();
                let v = v.trim().trim_matches('"');
                if k.eq_ignore_ascii_case("name") {
                    part_name = Some(v);
                } else if k.eq_ignore_ascii_case("filename") {
                    filename = Some(v);
                }
            }
        }
        if part_name == Some(want_name) {
            return Some((filename, pval));
        }
    }
    None
}

#[must_use]
pub fn web_multipart_get(raw_headers: &str, body: &str, name: &str) -> String {
    find_multipart_part(raw_headers, body, name)
        .map_or_else(String::new, |(_, val)| val.to_string())
}

/// Extract the sanitized upload filename for a `multipart/form-data` part (strips path traversal!).
#[must_use]
pub fn web_multipart_filename(raw_headers: &str, body: &str, name: &str) -> String {
    let Some((Some(raw_fn), _)) = find_multipart_part(raw_headers, body, name) else {
        return String::new();
    };
    // Take only the basename after any '/' or '\' and strip CR/LF/NUL/..
    let base = raw_fn
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .replace("..", "");
    base.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0' | '"'))
        .take(255)
        .collect()
}

enum ParseOutcome {
    Ok,
    Eof,
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    WouldBlock,
    Error(u16, &'static str),
}

/// Zero-allocation in-place HTTP/1.1 request reader & hardened anti-smuggling,
/// Slowloris-proof non-blocking parser supporting both `Content-Length` and `Transfer-Encoding: chunked`.
fn parse_req_in_place(conn: &mut ActiveConn, nonblocking_plain: bool) -> ParseOutcome {
    let mut tmp = [0u8; 4096];
    let mut hdr_end: Option<usize> = conn.read_buf.windows(4).position(|w| w == b"\r\n\r\n");
    let mut parsed_meta: Option<(HttpBodyMode, bool)> = None;
    let mut chunked_done: Option<(Vec<u8>, usize)> = None;

    loop {
        if let Some(he) = hdr_end {
            if parsed_meta.is_none() {
                match validate_http_head_mode(&conn.read_buf[..he]) {
                    Ok((_m, _p, mode, ka)) => {
                        if let HttpBodyMode::Fixed(cl) = mode
                            && he.checked_add(4).and_then(|x| x.checked_add(cl)).is_none()
                        {
                            return ParseOutcome::Error(413, "Payload Too Large");
                        }
                        parsed_meta = Some((mode, ka));
                    }
                    Err((code, reason)) => return ParseOutcome::Error(code, reason),
                }
            }
            match parsed_meta {
                Some((HttpBodyMode::Fixed(cl), _)) => {
                    if conn.read_buf.len() >= he + 4 + cl {
                        break;
                    }
                }
                Some((HttpBodyMode::Chunked, _)) => {
                    match decode_chunked_body(&conn.read_buf[he + 4..]) {
                        ChunkDecode::Complete { body, consumed } => {
                            chunked_done = Some((body, he + 4 + consumed));
                            break;
                        }
                        ChunkDecode::Error(code, reason) => {
                            return ParseOutcome::Error(code, reason);
                        }
                        ChunkDecode::Incomplete => {}
                    }
                }
                None => {}
            }
        } else {
            // Early fail-fast on oversized header block or NUL/invalid first line before waiting for timeout!
            if conn.read_buf.len() > MAX_HTTP_HEADER_BYTES {
                return ParseOutcome::Error(431, "Request Header Fields Too Large");
            }
            if conn.read_buf.contains(&0) {
                return ParseOutcome::Error(400, "Bad Request");
            }
            if let Some(eol) = conn.read_buf.windows(2).position(|w| w == b"\r\n") {
                let first = &conn.read_buf[..eol];
                if first.len() > MAX_HTTP_URI_BYTES + 32
                    || std::str::from_utf8(first).is_err()
                    || first.iter().filter(|&&b| b == b' ').count() != 2
                {
                    return ParseOutcome::Error(400, "Bad Request");
                }
            }
        }
        // Enforce total-request Slowloris deadline across trickle reads (both blocking & nonblocking).
        let now = Instant::now();
        let started = *conn.req_started.get_or_insert(now);
        if now.duration_since(started) >= Duration::from_secs(5) {
            return ParseOutcome::Error(408, "Request Timeout");
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        let read_res = if nonblocking_plain {
            #[cfg(target_os = "linux")]
            let nb_flag = MSG_DONTWAIT;
            #[cfg(not(target_os = "linux"))]
            let nb_flag = KQ_MSG_DONTWAIT;
            match conn.stream {
                ConnStream::Plain(ref s) => {
                    // SAFETY: Non-blocking `recv(MSG_DONTWAIT)` into valid stack buffer `tmp`.
                    let r = unsafe {
                        recv(
                            s.as_raw_fd(),
                            tmp.as_mut_ptr().cast::<std::ffi::c_void>(),
                            tmp.len(),
                            nb_flag,
                        )
                    };
                    if r < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(r as usize)
                    }
                }
                #[cfg(feature = "tls")]
                ConnStream::Tls(ref mut t) => {
                    // Drive TLS handshake & application-data reads non-blockingly so slow TLS peers
                    // park in epoll(7)/kqueue(2) instead of stalling worker threads!
                    let _ = t.sock.set_nonblocking(true);
                    let r = t.read(&mut tmp);
                    let _ = t.sock.set_nonblocking(false);
                    r
                }
            }
        } else {
            conn.stream.read(&mut tmp)
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )))]
        let read_res = {
            let _ = nonblocking_plain;
            conn.stream.read(&mut tmp)
        };

        match read_res {
            Ok(0) => {
                if conn.read_buf.is_empty() {
                    return ParseOutcome::Eof;
                }
                return ParseOutcome::Error(400, "Bad Request");
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            Err(e) if nonblocking_plain && e.kind() == io::ErrorKind::WouldBlock => {
                let now = Instant::now();
                let started = *conn.req_started.get_or_insert(now);
                if now.duration_since(started) >= Duration::from_secs(2) {
                    return ParseOutcome::Error(408, "Request Timeout");
                }
                return ParseOutcome::WouldBlock;
            }
            Err(_) => {
                if conn.read_buf.is_empty() {
                    return ParseOutcome::Eof;
                }
                return ParseOutcome::Error(400, "Bad Request");
            }
            Ok(n) => {
                conn.read_buf.extend_from_slice(&tmp[..n]);
                if hdr_end.is_none()
                    && let Some(pos) = conn.read_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    hdr_end = Some(pos);
                }
                if hdr_end.is_none() && conn.read_buf.len() > MAX_HTTP_HEADER_BYTES {
                    return ParseOutcome::Error(431, "Request Header Fields Too Large");
                }
                if conn.read_buf.len() > MAX_HTTP_HEADER_BYTES + max_http_body_bytes() + 4 {
                    return ParseOutcome::Error(413, "Payload Too Large");
                }
            }
        }
    }
    conn.req_started = None;
    let Some(he) = hdr_end else {
        return ParseOutcome::Error(400, "Bad Request");
    };
    let Some((mode, ka_flag)) = parsed_meta else {
        return ParseOutcome::Error(400, "Bad Request");
    };

    conn.headers.clear();
    if let Ok(s) = std::str::from_utf8(&conn.read_buf[..he]) {
        conn.headers.push_str(s);
    } else {
        return ParseOutcome::Error(400, "Bad Request");
    }
    conn.body.clear();
    conn.body_bytes.clear();
    let req_end = match mode {
        HttpBodyMode::Fixed(cl) => {
            let body_start = he + 4;
            let end = body_start + cl;
            if conn.read_buf.len() < end {
                return ParseOutcome::Error(400, "Bad Request");
            }
            if end > body_start {
                let raw_slice = &conn.read_buf[body_start..end];
                conn.body_bytes.extend_from_slice(raw_slice);
                match std::str::from_utf8(raw_slice) {
                    Ok(s) => conn.body.push_str(s),
                    Err(_) => conn.body.push_str(&String::from_utf8_lossy(raw_slice)),
                }
            }
            end
        }
        HttpBodyMode::Chunked => {
            let Some((decoded, consumed_end)) = chunked_done else {
                return ParseOutcome::Error(400, "Bad Request");
            };
            if !decoded.is_empty() {
                conn.body_bytes.extend_from_slice(&decoded);
                match std::str::from_utf8(&decoded) {
                    Ok(s) => conn.body.push_str(s),
                    Err(_) => conn.body.push_str(&String::from_utf8_lossy(&decoded)),
                }
            }
            consumed_end
        }
    };
    if req_end < conn.read_buf.len() {
        conn.read_buf.drain(..req_end);
    } else {
        conn.read_buf.clear();
    }

    let first_line = conn.headers.split("\r\n").next().unwrap_or("");
    let mut parts = first_line.split(' ');
    conn.method.clear();
    conn.method.push_str(parts.next().unwrap_or("GET"));
    conn.path.clear();
    conn.path.push_str(parts.next().unwrap_or("/"));
    conn.keep_alive = matches!(conn.stream, ConnStream::Plain(_)) && ka_flag;
    ParseOutcome::Ok
}

pub fn web_accept(listener_id: i64, timeout_ms: i64) -> i64 {
    match next_ready_conn(listener_id, timeout_ms) {
        Ok(Some(c)) => {
            let cid = next_id();
            TL_WEB.with(|cell| cell.borrow_mut().insert_conn(cid, c));
            cid
        }
        Ok(None) => 0,
        Err(()) => -1,
    }
}

/// High-throughput epoll accept + parse + static/pre-compressed asset fast-path dispatcher!
/// Serves `web_route_static` and unauthenticated `web_route_asset_unauth` routes directly inside
/// the epoll loop (zero FFI boundary crossings, zero string allocations!) and returns `conn_id > 0`
/// (with `method`, `path`, `headers`, `body`, and matched `tag` already parsed!) for dynamic routes.
pub fn web_accept_dispatch(listener_id: i64, router_id: i64, timeout_ms: i64) -> i64 {
    loop {
        let max_budget = WEB_BUDGET_MAX.load(Ordering::Relaxed);
        if max_budget > 0 && WEB_SERVED_TOTAL.load(Ordering::Relaxed) >= max_budget {
            return 0;
        }
        let mut conn = match next_ready_conn(listener_id, timeout_ms) {
            Ok(Some(c)) => c,
            Ok(None) => return 0,
            Err(()) => return -1,
        };
        match parse_req_in_place(&mut conn, true) {
            ParseOutcome::Ok => {}
            ParseOutcome::Eof => {
                conn.keep_alive = false;
                TL_WEB.with(|cell| cell.borrow_mut().recycle_or_drop(conn));
                continue;
            }
            #[cfg(target_os = "linux")]
            ParseOutcome::WouldBlock => {
                TL_WEB.with(|cell| cell.borrow_mut().park_partial_or_drop(conn));
                continue;
            }
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            ParseOutcome::WouldBlock => {
                TL_WEB.with(|cell| cell.borrow_mut().park_partial_or_drop_kq(conn));
                continue;
            }
            ParseOutcome::Error(code, reason) => {
                let err_resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
                    reason.len()
                );
                let _ = conn.stream.write_all(err_resp.as_bytes());
                conn.stream.graceful_error_teardown();
                conn.keep_alive = false;
                TL_WEB.with(|cell| cell.borrow_mut().recycle_or_drop(conn));
                continue;
            }
        }

        // Match route & handle static / pre-compressed fast paths right here!
        enum DispatchOutcome {
            ServedFast,
            Dynamic,
        }
        let outcome = (|| -> DispatchOutcome {
            let clean_path = conn.path.split('?').next().unwrap_or(&conn.path);
            let Ok(rm) = routers().read() else {
                return DispatchOutcome::Dynamic;
            };
            let Some(rt) = rm.get(&router_id) else {
                return DispatchOutcome::Dynamic;
            };
            if let Some(r) = rt.match_exact(&conn.method, clean_path) {
                match &r.fast {
                    FastRouteAction::StaticWire {
                        ka,
                        close,
                        gz_ka,
                        gz_close,
                    } => {
                        let ae = web_header_slice(&conn.headers, "Accept-Encoding");
                        let use_gz = !gz_ka.is_empty() && header_accepts_encoding(ae, "gzip");
                        let wire = if use_gz {
                            if conn.keep_alive { gz_ka } else { gz_close }
                        } else if conn.keep_alive {
                            ka
                        } else {
                            close
                        };
                        conn.reqs_served = conn.reqs_served.saturating_add(1);
                        if conn.stream.write_all(wire).is_err() {
                            conn.keep_alive = false;
                        }
                        return DispatchOutcome::ServedFast;
                    }
                    FastRouteAction::AssetIfNoCookie {
                        cookie_name,
                        asset_id,
                    } => {
                        let has_cookie = !cookie_name.is_empty()
                            && !crate::web_auth_core::web_cookie_get_slice(
                                &conn.headers,
                                cookie_name,
                            )
                            .is_empty();
                        if !has_cookie && let Some(asset) = get_asset(*asset_id) {
                            let _ = write_asset_for_conn(&mut conn, "", &asset);
                            return DispatchOutcome::ServedFast;
                        }
                        conn.tag.clear();
                        conn.tag.push_str(&r.tag);
                        LAST_PARAMS.with(|lp| {
                            let mut b = lp.borrow_mut();
                            if !b.is_empty() {
                                b.clear();
                            }
                        });
                        return DispatchOutcome::Dynamic;
                    }
                    FastRouteAction::Dynamic => {
                        conn.tag.clear();
                        conn.tag.push_str(&r.tag);
                        LAST_PARAMS.with(|lp| {
                            let mut b = lp.borrow_mut();
                            if !b.is_empty() {
                                b.clear();
                            }
                        });
                        return DispatchOutcome::Dynamic;
                    }
                }
            }
            if let Some((r, params)) = rt.match_params(&conn.method, clean_path, &conn.path) {
                conn.tag.clear();
                conn.tag.push_str(&r.tag);
                LAST_PARAMS.with(|lp| *lp.borrow_mut() = params);
                return DispatchOutcome::Dynamic;
            }
            conn.tag.clear();
            LAST_PARAMS.with(|lp| {
                let mut b = lp.borrow_mut();
                if !b.is_empty() {
                    b.clear();
                }
            });
            DispatchOutcome::Dynamic
        })();

        match outcome {
            DispatchOutcome::ServedFast => {
                TL_WEB.with(|cell| cell.borrow_mut().recycle_or_drop(conn));
                if web_budget_take() == 0 {
                    return 0;
                }
            }
            DispatchOutcome::Dynamic => {
                let cid = next_id();
                TL_WEB.with(|cell| cell.borrow_mut().insert_conn(cid, conn));
                return cid;
            }
        }
    }
}

pub fn web_req_read(conn_id: i64) -> String {
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(conn) = st.get_conn_mut(conn_id) else {
            return String::new();
        };
        match parse_req_in_place(conn, false) {
            ParseOutcome::Ok => format!("{} {}", conn.method, conn.path),
            ParseOutcome::Error(code, reason) => {
                let err_resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
                    reason.len()
                );
                let _ = conn.stream.write_all(err_resp.as_bytes());
                conn.stream.graceful_error_teardown();
                conn.keep_alive = false;
                String::new()
            }
            ParseOutcome::Eof => {
                conn.keep_alive = false;
                String::new()
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            ParseOutcome::WouldBlock => String::new(),
        }
    })
}

pub fn web_req_tag_into(conn_id: i64, out: &mut String) {
    out.clear();
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        if let Some(c) = st.get_conn(conn_id) {
            out.push_str(&c.tag);
        }
    });
}

pub fn web_req_tag(conn_id: i64) -> String {
    let mut out = String::new();
    web_req_tag_into(conn_id, &mut out);
    out
}

pub fn web_req_field_into(conn_id: i64, which: &str, key: &str, out: &mut String) {
    out.clear();
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        let Some(c) = st.get_conn(conn_id) else {
            return;
        };
        match which {
            "method" => out.push_str(&c.method),
            "path" => out.push_str(&c.path),
            "body" => out.push_str(&c.body),
            "headers" => out.push_str(&c.headers),
            "tag" => out.push_str(&c.tag),
            "remote_ip" => out.push_str(&c.remote_ip),
            "header" => out.push_str(web_header_slice(&c.headers, key)),
            "query" => {
                if key.is_empty() {
                    if let Some((_, qs)) = c.path.split_once('?') {
                        out.push_str(qs);
                    }
                } else {
                    web_query_into(&c.path, key, out);
                }
            }
            _ => {}
        }
    });
}

pub fn web_req_field(conn_id: i64, which: &str, key: &str) -> String {
    let mut out = String::new();
    web_req_field_into(conn_id, which, key, &mut out);
    out
}

/// First-class zero-alloc request header lookup (`web_req_header(conn, "Authorization")`).
pub fn web_req_header_into(conn_id: i64, name: &str, out: &mut String) {
    out.clear();
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        if let Some(c) = st.get_conn(conn_id) {
            out.push_str(web_header_slice(&c.headers, name));
        }
    });
}

/// First-class zero-alloc request cookie lookup (`web_req_cookie(conn, "tk_session")`).
pub fn web_req_cookie_into(conn_id: i64, name: &str, out: &mut String) {
    out.clear();
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        if let Some(c) = st.get_conn(conn_id) {
            out.push_str(crate::web_auth_core::web_cookie_get_slice(&c.headers, name));
        }
    });
}

/// Match an IP address against a trusted proxy entry supporting exact IP, `"*"`,
/// IPv4 CIDR (`10.0.0.0/8`, `172.16.0.0/12`), and IPv6 CIDR (`fc00::/7`, `::1/128`).
pub fn ip_matches_trusted(ip_str: &str, entry: &str) -> bool {
    let e = entry.trim();
    if e.is_empty() {
        return false;
    }
    if e == "*" || e == ip_str {
        return true;
    }
    let Some((net_s, prefix_s)) = e.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_s.parse::<u32>() else {
        return false;
    };
    let (Ok(ip), Ok(net)) = (
        ip_str.parse::<std::net::IpAddr>(),
        net_s.parse::<std::net::IpAddr>(),
    ) else {
        return false;
    };
    match (ip, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) if prefix <= 32 => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) if prefix <= 128 => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Extract raw untouched binary bytes of a `multipart/form-data` part (safe for PNG/PDF/ZIP uploads).
pub fn web_multipart_bytes_vec(conn_id: i64, want_name: &str) -> Vec<u8> {
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        let Some(c) = st.get_conn(conn_id) else {
            return Vec::new();
        };
        let ct = web_header_slice(&c.headers, "Content-Type");
        if !ct.to_ascii_lowercase().contains("multipart/form-data") {
            return Vec::new();
        }
        let mut boundary = "";
        for param in ct.split(';').skip(1) {
            if let Some((k, v)) = param.trim().split_once('=')
                && k.trim().eq_ignore_ascii_case("boundary")
            {
                boundary = v.trim().trim_matches('"');
                break;
            }
        }
        if boundary.is_empty() || boundary.len() > 128 {
            return Vec::new();
        }
        let raw = if c.body_bytes.is_empty() {
            c.body.as_bytes()
        } else {
            &c.body_bytes
        };
        let delim = format!("--{boundary}").into_bytes();
        let mut pos = 0usize;
        while let Some(rel) = find_bytes(&raw[pos..], &delim) {
            let part_start = pos + rel + delim.len();
            if part_start >= raw.len() {
                break;
            }
            if raw[part_start..].starts_with(b"--") {
                break;
            }
            let next_rel = find_bytes(&raw[part_start..], &delim);
            let part_end = next_rel.map_or(raw.len(), |r| part_start + r);
            let mut part = &raw[part_start..part_end];
            if let Some(stripped) = part.strip_prefix(b"\r\n") {
                part = stripped;
            }
            if let Some(sep) = find_bytes(part, b"\r\n\r\n") {
                let phead = String::from_utf8_lossy(&part[..sep]);
                let mut pval = &part[sep + 4..];
                if let Some(stripped) = pval.strip_suffix(b"\r\n") {
                    pval = stripped;
                }
                let disp = web_header_slice(&phead, "Content-Disposition");
                for kv in disp.split(';') {
                    if let Some((k, v)) = kv.trim().split_once('=')
                        && k.trim().eq_ignore_ascii_case("name")
                        && v.trim().trim_matches('"') == want_name
                    {
                        return pval.to_vec();
                    }
                }
            }
            pos = part_end;
        }
        Vec::new()
    })
}

/// Trusted-proxy client IP extractor: ONLY honors `X-Forwarded-For` / `X-Real-IP` when
/// `conn.remote_ip` matches `trusted_proxies_csv` (supports exact IPs AND IPv4/IPv6 CIDRs like
/// `"127.0.0.1,10.0.0.0/8,172.16.0.0/12,fc00::/7"`).
/// Walks ALL `X-Forwarded-For` header lines bottom-to-top, right-to-left (RFC 9110 §5.3).
pub fn web_client_ip_into(conn_id: i64, trusted_proxies_csv: &str, out: &mut String) {
    out.clear();
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        let Some(c) = st.get_conn(conn_id) else {
            return;
        };
        let is_trusted = !trusted_proxies_csv.is_empty()
            && trusted_proxies_csv
                .split(',')
                .any(|p| ip_matches_trusted(&c.remote_ip, p));
        if is_trusted {
            let mut saw_xff = false;
            for line in c.headers.lines().rev() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("x-forwarded-for")
                {
                    saw_xff = true;
                    for candidate in v.rsplit(',') {
                        let ip = candidate.trim();
                        if !ip.is_empty()
                            && !ip.bytes().any(|b| b <= 0x20 || b == 0x7f)
                            && !trusted_proxies_csv
                                .split(',')
                                .any(|p| ip_matches_trusted(ip, p))
                        {
                            out.push_str(ip);
                            return;
                        }
                    }
                }
            }
            if !saw_xff {
                let xri = web_header_slice(&c.headers, "X-Real-IP");
                if !xri.is_empty() && !xri.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                    out.push_str(xri);
                    return;
                }
            }
        }
        out.push_str(&c.remote_ip);
    });
}

/// First-class ergonomic response header setter (`web_resp_header(conn, "X-Request-Id", id)`).
/// Automatically strips CR/LF/NUL to prevent HTTP response splitting.
pub fn web_resp_header(conn_id: i64, name: &str, value: &str) -> i64 {
    if name.is_empty() || !name.bytes().all(is_http_token_byte) {
        return 0;
    }
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        c.resp_headers.push_str(name);
        c.resp_headers.push_str(": ");
        for ch in value.chars() {
            if !matches!(ch, '\r' | '\n' | '\0') {
                c.resp_headers.push(ch);
            }
        }
        c.resp_headers.push_str("\r\n");
        1
    })
}

/// First-class ergonomic response cookie setter (`web_resp_cookie(conn, "sid", val, 86400, "Secure")`).
/// Defaults to `Path=/; HttpOnly; SameSite=Lax`, sanitizes CR/LF/NUL/delimiters, and supports multiple cookies!
pub fn web_resp_cookie(conn_id: i64, name: &str, value: &str, max_age: i64, flags: &str) -> i64 {
    let hdr = crate::web_auth_core::web_cookie_set(name, value, max_age, flags);
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        c.resp_headers.push_str(&hdr);
        1
    })
}

/// First-class cookie clearer (`web_resp_clear_cookie(conn, "sid", "Secure")`).
pub fn web_resp_clear_cookie(conn_id: i64, name: &str, flags: &str) -> i64 {
    web_resp_cookie(conn_id, name, "", 0, flags)
}

/// Return the lossless raw binary request body bytes for `conn_id` (populated for all non-empty bodies).
pub fn web_req_body_bytes_vec(conn_id: i64) -> Vec<u8> {
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        st.get_conn(conn_id)
            .map(|c| c.body_bytes.clone())
            .unwrap_or_default()
    })
}

/// Send a lossless binary HTTP/1.1 response with the exact same `resp_headers` / keep-alive handling as `web_resp_send`.
pub fn web_resp_send_bytes(
    conn_id: i64,
    status: i64,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> i64 {
    let status = if (100..=599).contains(&status) {
        status
    } else {
        500
    };
    let reason = http_reason(status);
    let ct_raw = if content_type.is_empty() {
        "application/octet-stream"
    } else {
        content_type
    };
    let ct = sanitize_header_value(ct_raw);
    let safe_extra = sanitize_extra_headers(extra_headers);
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let mut hdr = std::mem::take(&mut st.hdr_buf);
        hdr.clear();
        let res = if let Some(c) = st.get_conn_mut(conn_id) {
            let conn_hdr = if c.keep_alive { "keep-alive" } else { "close" };
            let queued_hdrs = &c.resp_headers;
            let _ = write!(
                &mut hdr,
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n{queued_hdrs}{safe_extra}\r\n",
                body.len()
            );
            c.resp_headers.clear();
            c.reqs_served = c.reqs_served.saturating_add(1);
            let ok = write_all_pair(&mut c.stream, &hdr, body).is_ok()
                && match c.stream {
                    ConnStream::Plain(_) => true,
                    #[cfg(feature = "tls")]
                    ConnStream::Tls(_) => c.stream.flush().is_ok(),
                };
            if ok {
                1
            } else {
                c.keep_alive = false;
                0
            }
        } else {
            0
        };
        st.hdr_buf = hdr;
        res
    })
}

pub fn web_resp_send(
    conn_id: i64,
    status: i64,
    content_type: &str,
    extra_headers: &str,
    body: &str,
) -> i64 {
    let ct = if content_type.is_empty() {
        "text/plain; charset=utf-8"
    } else {
        content_type
    };
    web_resp_send_bytes(conn_id, status, ct, extra_headers, body.as_bytes())
}

pub fn web_sse_begin(conn_id: i64) -> i64 {
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        c.keep_alive = false;
        let mut hdr = String::with_capacity(128 + c.resp_headers.len());
        hdr.push_str(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n",
        );
        hdr.push_str(&c.resp_headers);
        c.resp_headers.clear();
        hdr.push_str("\r\n");
        i64::from(c.stream.write_all(hdr.as_bytes()).is_ok() && c.stream.flush().is_ok())
    })
}

fn format_sse_frame(event: &str, data: &str) -> String {
    let mut msg = String::with_capacity(event.len() + data.len() + 24);
    if !event.is_empty() {
        let safe_ev: String = event
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .collect();
        if !safe_ev.is_empty() {
            msg.push_str("event: ");
            msg.push_str(&safe_ev);
            msg.push('\n');
        }
    }
    // Split on CRLF, LF, AND bare CR per WHATWG EventSource spec (prevents bare-CR event injection!)
    let mut i = 0usize;
    let bytes = data.as_bytes();
    while i <= bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
            i += 1;
        }
        msg.push_str("data: ");
        msg.push_str(&data[start..i]);
        msg.push('\n');
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
        } else {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
    }
    msg.push('\n');
    msg
}

pub fn web_sse_send(conn_id: i64, event: &str, data: &str) -> i64 {
    let msg = format_sse_frame(event, data);
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        i64::from(c.stream.write_all(msg.as_bytes()).is_ok() && c.stream.flush().is_ok())
    })
}

// ============================================================================
// 1b. Non-Blocking O(ready) Epoll Pub/Sub SSE Hub + Multi-Replica Redis/PG Bridge
// ============================================================================
//
// Zero-mandatory-runtime: initialized lazily on the first `web_sse_subscribe`,
// `web_hub_bridge_redis`, or `web_hub_bridge_pg`.
// - On Linux: uses a dedicated `epoll(7)` + `eventfd(2)` hub loop (`O(ready)` wakeups,
//   0% idle CPU even with 50,000+ concurrent SSE subscribers).
// - Strict topic isolation, bounded 64 KiB per-client send queues, immediate
//   slow-consumer eviction (zero head-of-line blocking), and 25s `: ping\n\n` keepalives.
// - Multi-replica fan-out via zero-dep Redis Pub/Sub (`web_hub_bridge_redis`) or
//   PostgreSQL `LISTEN/NOTIFY` (`web_hub_bridge_pg`) with CSPRNG `replica_id`
//   echo-loop suppression and a bounded 4,096-frame outgoing bridge queue.

const MAX_HUB_CLIENT_QUEUE: usize = 64 * 1024;
const MAX_HUB_CLIENTS: usize = 65_536;
const MAX_TOPICS_PER_CLIENT: usize = 64;
const MAX_TOPIC_LEN: usize = 128;
const HUB_KEEPALIVE_SECS: u64 = 25;
const MAX_BRIDGE_OUTBOX: usize = 4096;

struct HubClient {
    conn: ActiveConn,
    topics: Vec<String>,
    out_buf: VecDeque<u8>,
    last_activity: Instant,
    #[cfg(target_os = "linux")]
    out_armed: bool,
}

struct HubState {
    clients: HashMap<i64, HubClient>,
    topics: HashMap<String, Vec<i64>>,
    #[cfg(target_os = "linux")]
    epfd: i32,
}

impl HubState {
    fn new(#[cfg(target_os = "linux")] epfd: i32) -> Self {
        Self {
            clients: HashMap::new(),
            topics: HashMap::new(),
            #[cfg(target_os = "linux")]
            epfd,
        }
    }

    fn remove_client(&mut self, cid: i64) {
        if let Some(client) = self.clients.remove(&cid) {
            #[cfg(target_os = "linux")]
            if self.epfd >= 0 {
                // SAFETY: Valid `epfd` and open socket FD before `client` drops.
                unsafe {
                    epoll_ctl(
                        self.epfd,
                        EPOLL_CTL_DEL,
                        client.conn.stream.raw_fd(),
                        std::ptr::null_mut(),
                    );
                }
            }
            for t in &client.topics {
                if let Some(list) = self.topics.get_mut(t) {
                    list.retain(|&id| id != cid);
                    if list.is_empty() {
                        self.topics.remove(t);
                    }
                }
            }
        }
    }
}

struct BridgeOutbox {
    active: bool,
    queue: VecDeque<String>,
}

struct SseHub {
    replica_id: String,
    shutdown: AtomicBool,
    state: Mutex<HubState>,
    #[cfg(target_os = "linux")]
    wake_evfd: i32,
    #[cfg(not(target_os = "linux"))]
    wake_cv: Condvar,
    bridge_out: Mutex<BridgeOutbox>,
    bridge_cv: Condvar,
}

static SSE_HUB: OnceLock<Arc<SseHub>> = OnceLock::new();

fn gen_replica_id() -> String {
    let mut rnd = [0u8; 8];
    crate::web_auth_core::fill_csprng(&mut rnd);
    let mut s = String::with_capacity(18);
    s.push_str("r-");
    for b in rnd {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
    }
    s
}

fn encode_bridge_envelope(origin: &str, topic: &str, event: &str, data: &str) -> String {
    let safe_topic: String = topic.chars().filter(|&c| c != '\x1f').collect();
    let safe_event: String = event.chars().filter(|&c| c != '\x1f').collect();
    let mut out =
        String::with_capacity(origin.len() + safe_topic.len() + safe_event.len() + data.len() + 3);
    out.push_str(origin);
    out.push('\x1f');
    out.push_str(&safe_topic);
    out.push('\x1f');
    out.push_str(&safe_event);
    out.push('\x1f');
    out.push_str(data);
    out
}

fn decode_bridge_envelope(raw: &str) -> Option<(&str, &str, &str, &str)> {
    let mut it = raw.splitn(4, '\x1f');
    let origin = it.next()?;
    let topic = it.next()?;
    let event = it.next()?;
    let data = it.next()?;
    if origin.is_empty() || topic.is_empty() {
        return None;
    }
    Some((origin, topic, event, data))
}

fn try_flush_hub_client(client: &mut HubClient) -> Result<(), ()> {
    while !client.out_buf.is_empty() {
        let (front, _) = client.out_buf.as_slices();
        if front.is_empty() {
            client.out_buf.make_contiguous();
            continue;
        }
        match client.conn.stream.write(front) {
            Ok(0) => return Err(()),
            Ok(n) => {
                client.out_buf.drain(..n);
                client.last_activity = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    match client.conn.stream.flush() {
        Ok(()) => Ok(()),
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted =>
        {
            Ok(())
        }
        Err(_) => Err(()),
    }
}

fn probe_hub_client_alive(client: &mut HubClient) -> bool {
    let mut b = [0u8; 32];
    let mut reads = 0usize;
    loop {
        match client.conn.stream.read(&mut b) {
            Ok(0) => return false,
            Ok(_) => {
                reads += 1;
                // SSE is strictly server->client; evict peers flooding unexpected bytes.
                if reads > 4 {
                    return false;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

#[cfg(target_os = "linux")]
fn hub_sync_epoll_interest(epfd: i32, cid: i64, client: &mut HubClient) {
    if epfd < 0 {
        return;
    }
    let want_out = !client.out_buf.is_empty();
    if want_out == client.out_armed {
        return;
    }
    let mut ev = EpollEvent {
        events: EPOLLIN | EPOLLRDHUP | if want_out { EPOLLOUT } else { 0 },
        data: cid as u64,
    };
    // SAFETY: Valid `epfd` and registered socket FD.
    if unsafe { epoll_ctl(epfd, EPOLL_CTL_MOD, client.conn.stream.raw_fd(), &mut ev) } == 0 {
        client.out_armed = want_out;
    }
}

impl SseHub {
    fn new() -> Arc<Self> {
        #[cfg(target_os = "linux")]
        let (epfd, wake_evfd) = {
            // SAFETY: Standard Linux `epoll_create1` + `eventfd`.
            let ep = unsafe { epoll_create1(EPOLL_CLOEXEC) };
            let ev = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
            if ep >= 0 && ev >= 0 {
                let mut e = EpollEvent {
                    events: EPOLLIN,
                    data: 0,
                };
                unsafe {
                    epoll_ctl(ep, EPOLL_CTL_ADD, ev, &mut e);
                }
            }
            (ep, ev)
        };
        let hub = Arc::new(Self {
            replica_id: gen_replica_id(),
            shutdown: AtomicBool::new(false),
            state: Mutex::new(HubState::new(
                #[cfg(target_os = "linux")]
                epfd,
            )),
            #[cfg(target_os = "linux")]
            wake_evfd,
            #[cfg(not(target_os = "linux"))]
            wake_cv: Condvar::new(),
            bridge_out: Mutex::new(BridgeOutbox {
                active: false,
                queue: VecDeque::new(),
            }),
            bridge_cv: Condvar::new(),
        });
        let bg = Arc::clone(&hub);
        let _ = std::thread::Builder::new()
            .name("tektite-sse-hub".into())
            .spawn(move || bg.run_event_loop());
        hub
    }

    fn wake(&self) {
        #[cfg(target_os = "linux")]
        if self.wake_evfd >= 0 {
            let one: u64 = 1;
            // SAFETY: Valid non-blocking `eventfd` and 8-byte u64 counter increment.
            let _ = unsafe {
                write(
                    self.wake_evfd,
                    (&raw const one).cast::<std::ffi::c_void>(),
                    8,
                )
            };
        }
        #[cfg(not(target_os = "linux"))]
        self.wake_cv.notify_one();
    }

    #[allow(dead_code)]
    fn stop(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.wake();
        self.bridge_cv.notify_all();
    }

    fn run_event_loop(self: Arc<Self>) {
        #[cfg(target_os = "linux")]
        {
            let epfd = match self.state.lock() {
                Ok(g) => g.epfd,
                Err(e) => e.into_inner().epfd,
            };
            if epfd >= 0 {
                let mut events = [EpollEvent { events: 0, data: 0 }; 128];
                let mut last_ping_sweep = Instant::now();
                loop {
                    if self.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    // O(ready) kernel epoll wait: 0% CPU when idle even at 50k+ SSE sockets!
                    // SAFETY: `events` is a valid stack array of 128 `EpollEvent`s.
                    let n = unsafe { epoll_wait(epfd, events.as_mut_ptr(), 128, 5000) };
                    if self.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let mut st = match self.state.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    let mut evict: Vec<i64> = Vec::new();
                    if n > 0 {
                        for ev in &events[..n as usize] {
                            let tag = ev.data;
                            if tag == 0 {
                                if self.wake_evfd >= 0 {
                                    let mut v: u64 = 0;
                                    unsafe {
                                        let _ = read(
                                            self.wake_evfd,
                                            (&raw mut v).cast::<std::ffi::c_void>(),
                                            8,
                                        );
                                    }
                                }
                                continue;
                            }
                            let cid = tag as i64;
                            if (ev.events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0 {
                                evict.push(cid);
                                continue;
                            }
                            if let Some(client) = st.clients.get_mut(&cid) {
                                if (ev.events & EPOLLOUT) != 0 {
                                    if try_flush_hub_client(client).is_err() {
                                        evict.push(cid);
                                        continue;
                                    }
                                    hub_sync_epoll_interest(epfd, cid, client);
                                }
                                if (ev.events & EPOLLIN) != 0 && !probe_hub_client_alive(client) {
                                    evict.push(cid);
                                }
                            }
                        }
                    }
                    let now = Instant::now();
                    if !st.clients.is_empty()
                        && now.duration_since(last_ping_sweep) >= Duration::from_secs(5)
                    {
                        last_ping_sweep = now;
                        for (&cid, client) in &mut st.clients {
                            if now.duration_since(client.last_activity)
                                >= Duration::from_secs(HUB_KEEPALIVE_SECS)
                            {
                                let ping = b": ping\n\n";
                                if client.out_buf.len() + ping.len() > MAX_HUB_CLIENT_QUEUE {
                                    evict.push(cid);
                                    continue;
                                }
                                client.out_buf.extend(ping);
                                client.last_activity = now;
                                if try_flush_hub_client(client).is_err() {
                                    evict.push(cid);
                                } else {
                                    hub_sync_epoll_interest(epfd, cid, client);
                                }
                            }
                        }
                    }
                    for cid in evict {
                        st.remove_client(cid);
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut last_probe = Instant::now();
            loop {
                if self.shutdown.load(Ordering::Acquire) {
                    break;
                }
                let st = match self.state.lock() {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
                let has_pending = st.clients.values().any(|c| !c.out_buf.is_empty());
                let wait_dur = if has_pending {
                    Duration::from_millis(15)
                } else {
                    Duration::from_secs(2)
                };
                let (mut st, _) = match self.wake_cv.wait_timeout(st, wait_dur) {
                    Ok(pair) => pair,
                    Err(e) => e.into_inner(),
                };
                if st.clients.is_empty() {
                    continue;
                }
                let now = Instant::now();
                let do_probe = now.duration_since(last_probe) >= Duration::from_secs(2);
                if do_probe {
                    last_probe = now;
                }
                let mut evict: Vec<i64> = Vec::new();
                for (&cid, client) in &mut st.clients {
                    if !client.out_buf.is_empty() && try_flush_hub_client(client).is_err() {
                        evict.push(cid);
                        continue;
                    }
                    if do_probe && !probe_hub_client_alive(client) {
                        evict.push(cid);
                        continue;
                    }
                    if now.duration_since(client.last_activity)
                        >= Duration::from_secs(HUB_KEEPALIVE_SECS)
                    {
                        let ping = b": ping\n\n";
                        if client.out_buf.len() + ping.len() > MAX_HUB_CLIENT_QUEUE {
                            evict.push(cid);
                            continue;
                        }
                        client.out_buf.extend(ping);
                        client.last_activity = now;
                        if try_flush_hub_client(client).is_err() {
                            evict.push(cid);
                        }
                    }
                }
                for cid in evict {
                    st.remove_client(cid);
                }
            }
        }
    }

    fn subscribe_conn(&self, mut c: ActiveConn, topics: Vec<String>) -> i64 {
        if c.stream.set_nonblocking(true).is_err() {
            return 0;
        }
        // Socket is leaving the HTTP worker for the SSE hub: release HTTP worker load slot now
        // and clear temporary request buffers so each idle SSE subscriber stays ~0.8 KB in RAM.
        #[cfg(target_os = "linux")]
        if let Some(inbox) = c.balancer_inbox.take() {
            inbox.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
        let mut init = String::with_capacity(160 + c.resp_headers.len());
        init.push_str(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache, no-transform\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n",
        );
        init.push_str(&c.resp_headers);
        init.push_str("\r\n: connected\n\n");
        c.method = String::new();
        c.path = String::new();
        c.headers = String::new();
        c.body = String::new();
        c.tag = String::new();
        c.resp_headers = String::new();
        c.body_bytes = Vec::new();
        c.read_buf = Vec::new();
        let mut client = HubClient {
            conn: c,
            topics: topics.clone(),
            out_buf: VecDeque::from(init.into_bytes()),
            last_activity: Instant::now(),
            #[cfg(target_os = "linux")]
            out_armed: false,
        };
        if try_flush_hub_client(&mut client).is_err() {
            return 0;
        }
        let has_pending = !client.out_buf.is_empty();
        let cid = next_id();
        let inserted = {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            if st.clients.len() >= MAX_HUB_CLIENTS {
                false
            } else {
                #[cfg(target_os = "linux")]
                if st.epfd >= 0 {
                    let mut ev = EpollEvent {
                        events: EPOLLIN | EPOLLRDHUP | if has_pending { EPOLLOUT } else { 0 },
                        data: cid as u64,
                    };
                    // SAFETY: Valid `epfd` and open socket FD.
                    if unsafe {
                        epoll_ctl(st.epfd, EPOLL_CTL_ADD, client.conn.stream.raw_fd(), &mut ev)
                    } == 0
                    {
                        client.out_armed = has_pending;
                    }
                }
                st.clients.insert(cid, client);
                for t in topics {
                    st.topics.entry(t).or_default().push(cid);
                }
                true
            }
        };
        if !inserted {
            return 0;
        }
        if has_pending {
            self.wake();
        }
        1
    }

    fn publish_local(&self, topic: &str, event: &str, data: &str) -> i64 {
        if topic.is_empty() {
            return 0;
        }
        let frame = format_sse_frame(event, data);
        let fbytes = frame.as_bytes();
        if fbytes.is_empty() || fbytes.len() > MAX_HUB_CLIENT_QUEUE {
            return 0;
        }
        let mut delivered = 0i64;
        let mut any_pending = false;
        {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            #[cfg(target_os = "linux")]
            let epfd = st.epfd;
            let Some(sub_ids) = st.topics.get(topic).cloned() else {
                return 0;
            };
            let mut evict: Vec<i64> = Vec::new();
            for cid in sub_ids {
                let Some(client) = st.clients.get_mut(&cid) else {
                    evict.push(cid);
                    continue;
                };
                if !client.out_buf.is_empty() && try_flush_hub_client(client).is_err() {
                    evict.push(cid);
                    continue;
                }
                if client.out_buf.len() + fbytes.len() > MAX_HUB_CLIENT_QUEUE {
                    // Slow-consumer backpressure eviction: never stall healthy subscribers.
                    evict.push(cid);
                    continue;
                }
                client.out_buf.extend(fbytes);
                if try_flush_hub_client(client).is_err() {
                    evict.push(cid);
                    continue;
                }
                #[cfg(target_os = "linux")]
                hub_sync_epoll_interest(epfd, cid, client);
                delivered += 1;
                if !client.out_buf.is_empty() {
                    any_pending = true;
                }
            }
            for cid in evict {
                st.remove_client(cid);
            }
        }
        if any_pending {
            self.wake();
        }
        delivered
    }

    fn enqueue_bridge(&self, topic: &str, event: &str, data: &str) {
        let mut bo = match self.bridge_out.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if !bo.active {
            return;
        }
        if bo.queue.len() >= MAX_BRIDGE_OUTBOX {
            bo.queue.pop_front();
        }
        bo.queue
            .push_back(encode_bridge_envelope(&self.replica_id, topic, event, data));
        drop(bo);
        self.bridge_cv.notify_one();
    }

    fn handle_remote_envelope(&self, raw: &str) -> i64 {
        let Some((origin, topic, event, data)) = decode_bridge_envelope(raw) else {
            return 0;
        };
        // Echo-loop suppression: never re-deliver our own broadcast back to local clients!
        if origin == self.replica_id {
            return 0;
        }
        self.publish_local(topic, event, data)
    }

    fn publish(&self, topic: &str, event: &str, data: &str) -> i64 {
        if topic.is_empty() {
            return 0;
        }
        let delivered = self.publish_local(topic, event, data);
        self.enqueue_bridge(topic, event, data);
        delivered
    }

    fn subscribers(&self, topic: &str) -> i64 {
        let st = match self.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if topic.is_empty() {
            st.clients.len() as i64
        } else {
            st.topics.get(topic).map_or(0, |v| v.len() as i64)
        }
    }

    fn attach_redis_bridge(self: &Arc<Self>, addr: &str, channel: &str) -> i64 {
        if addr.is_empty() || channel.is_empty() {
            return 0;
        }
        let Ok(mut addrs) = addr.to_socket_addrs() else {
            return 0;
        };
        let Some(sa) = addrs.next() else {
            return 0;
        };
        // Verify initial Redis connectivity synchronously so misconfiguration fails fast.
        let Ok(pub_stream) = TcpStream::connect_timeout(&sa, Duration::from_secs(3)) else {
            return 0;
        };
        let _ = pub_stream.set_nodelay(true);
        let _ = pub_stream.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = pub_stream.set_read_timeout(Some(Duration::from_secs(5)));

        {
            let mut bo = match self.bridge_out.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            bo.active = true;
        }

        // Publisher thread: drains bounded `bridge_out` via Redis `PUBLISH`.
        let pub_hub = Arc::clone(self);
        let pub_addr = addr.to_string();
        let pub_chan = channel.to_string();
        let _ = std::thread::Builder::new()
            .name("tektite-sse-redis-pub".into())
            .spawn(move || {
                let mut conn: Option<io::BufReader<TcpStream>> =
                    Some(io::BufReader::new(pub_stream));
                let mut backoff_ms = 200u64;
                loop {
                    if pub_hub.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let msg = {
                        let mut bo = match pub_hub.bridge_out.lock() {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        while bo.queue.is_empty() && !pub_hub.shutdown.load(Ordering::Acquire) {
                            bo = match pub_hub.bridge_cv.wait(bo) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                        if pub_hub.shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        bo.queue.pop_front()
                    };
                    let Some(payload) = msg else {
                        continue;
                    };
                    if conn.is_none()
                        && let Ok(mut it) = pub_addr.to_socket_addrs()
                        && let Some(target) = it.next()
                        && let Ok(s) = TcpStream::connect_timeout(&target, Duration::from_secs(3))
                    {
                        let _ = s.set_nodelay(true);
                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        conn = Some(io::BufReader::new(s));
                        backoff_ms = 200;
                    }
                    if let Some(ref mut r) = conn {
                        let wire = crate::wire_db_core::resp_encode_args(&[
                            "PUBLISH", &pub_chan, &payload,
                        ]);
                        let ok = r.get_mut().write_all(&wire).is_ok()
                            && r.get_mut().flush().is_ok()
                            && crate::wire_db_core::read_resp_array(r).is_ok();
                        if !ok {
                            conn = None;
                            std::thread::sleep(Duration::from_millis(backoff_ms));
                            backoff_ms = (backoff_ms * 2).min(4000);
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(4000);
                    }
                }
            });

        // Subscriber thread: holds 1 persistent `SUBSCRIBE <channel>` TCP stream with auto-reconnect.
        let sub_hub = Arc::clone(self);
        let sub_addr = addr.to_string();
        let sub_chan = channel.to_string();
        let _ = std::thread::Builder::new()
            .name("tektite-sse-redis-sub".into())
            .spawn(move || {
                let mut backoff_ms = 200u64;
                loop {
                    if sub_hub.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let stream_opt = sub_addr
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut it| it.next())
                        .and_then(|target| {
                            TcpStream::connect_timeout(&target, Duration::from_secs(3)).ok()
                        });
                    let Some(stream) = stream_opt else {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(4000);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = io::BufReader::new(stream);
                    let wire = crate::wire_db_core::resp_encode_args(&["SUBSCRIBE", &sub_chan]);
                    if reader.get_mut().write_all(&wire).is_err()
                        || reader.get_mut().flush().is_err()
                    {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(4000);
                        continue;
                    }
                    backoff_ms = 200;
                    loop {
                        if sub_hub.shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        match crate::wire_db_core::read_resp_array(&mut reader) {
                            Ok(arr) => {
                                if arr.len() >= 3 && arr[0] == "message" {
                                    let _ = sub_hub.handle_remote_envelope(&arr[2]);
                                }
                            }
                            Err(e)
                                if e.kind() == io::ErrorKind::WouldBlock
                                    || e.kind() == io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(4000);
                }
            });
        1
    }

    fn attach_pg_bridge(
        self: &Arc<Self>,
        addr: &str,
        user: &str,
        db: &str,
        password: &str,
        channel: &str,
    ) -> i64 {
        let valid_chan = !channel.is_empty()
            && channel.len() <= 63
            && channel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !channel.as_bytes()[0].is_ascii_digit();
        if addr.is_empty() || !valid_chan {
            return 0;
        }
        let Ok(pub_stream) = crate::wire_db_core::pg_open_stream(addr, user, db, password) else {
            return 0;
        };
        {
            let mut bo = match self.bridge_out.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            bo.active = true;
        }

        // Notifier thread: drains `bridge_out` via parameterized `SELECT pg_notify($1, $2)`.
        let pub_hub = Arc::clone(self);
        let pub_addr = addr.to_string();
        let pub_user = user.to_string();
        let pub_db = db.to_string();
        let pub_pw = password.to_string();
        let pub_chan = channel.to_string();
        let _ = std::thread::Builder::new()
            .name("tektite-sse-pg-pub".into())
            .spawn(move || {
                let mut conn: Option<TcpStream> = Some(pub_stream);
                let mut backoff_ms = 200u64;
                loop {
                    if pub_hub.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let msg = {
                        let mut bo = match pub_hub.bridge_out.lock() {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        while bo.queue.is_empty() && !pub_hub.shutdown.load(Ordering::Acquire) {
                            bo = match pub_hub.bridge_cv.wait(bo) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                        if pub_hub.shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        bo.queue.pop_front()
                    };
                    let Some(payload) = msg else {
                        continue;
                    };
                    if conn.is_none()
                        && let Ok(s) = crate::wire_db_core::pg_open_stream(
                            &pub_addr, &pub_user, &pub_db, &pub_pw,
                        )
                    {
                        conn = Some(s);
                        backoff_ms = 200;
                    }
                    if let Some(ref mut s) = conn {
                        if crate::wire_db_core::pg_notify_send(s, &pub_chan, &payload).is_err() {
                            conn = None;
                            std::thread::sleep(Duration::from_millis(backoff_ms));
                            backoff_ms = (backoff_ms * 2).min(4000);
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(4000);
                    }
                }
            });

        // Listener thread: `LISTEN <channel>`, reads PG async NotificationResponse (`'A'`) packets.
        let sub_hub = Arc::clone(self);
        let sub_addr = addr.to_string();
        let sub_user = user.to_string();
        let sub_db = db.to_string();
        let sub_pw = password.to_string();
        let sub_chan = channel.to_string();
        let _ = std::thread::Builder::new()
            .name("tektite-sse-pg-sub".into())
            .spawn(move || {
                let mut backoff_ms = 200u64;
                loop {
                    let Ok(mut stream) =
                        crate::wire_db_core::pg_open_stream(&sub_addr, &sub_user, &sub_db, &sub_pw)
                    else {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(4000);
                        continue;
                    };
                    let _ = stream.set_read_timeout(None);
                    let mut q = format!("LISTEN {sub_chan}").into_bytes();
                    q.push(0);
                    if crate::wire_db_core::pg_write_msg(&mut stream, b'Q', &q).is_err() {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(4000);
                        continue;
                    }
                    backoff_ms = 200;
                    while let Ok((tag, body)) = crate::wire_db_core::pg_read_msg(&mut stream) {
                        if tag == b'A' && body.len() > 6 {
                            // PG NotificationResponse: Int32 pid | CString channel | CString payload
                            let rest = &body[4..];
                            if let Some(nul1) = rest.iter().position(|&b| b == 0) {
                                let after_ch = &rest[nul1 + 1..];
                                let nul2 = after_ch
                                    .iter()
                                    .position(|&b| b == 0)
                                    .unwrap_or(after_ch.len());
                                let payload = String::from_utf8_lossy(&after_ch[..nul2]);
                                let _ = sub_hub.handle_remote_envelope(&payload);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(4000);
                }
            });
        1
    }
}

fn sse_hub() -> &'static Arc<SseHub> {
    SSE_HUB.get_or_init(SseHub::new)
}

/// Hand off an active HTTP connection to the non-blocking SSE Pub/Sub hub under one or more
/// comma-separated `topics_csv` (e.g. `"user:alice"` or `"role:admin,system"`).
/// Detaches the socket from the worker thread immediately so the HTTP worker never blocks.
/// Returns `1` on success, `0` on invalid topics / capacity full / closed peer.
pub fn web_sse_subscribe(conn_id: i64, topics_csv: &str) -> i64 {
    let mut topics: Vec<String> = Vec::new();
    for raw in topics_csv.split(',') {
        let t = raw.trim();
        if t.is_empty() || t.len() > MAX_TOPIC_LEN {
            continue;
        }
        if !topics.iter().any(|x| x == t) {
            topics.push(t.to_string());
            if topics.len() >= MAX_TOPICS_PER_CLIENT {
                break;
            }
        }
    }
    if topics.is_empty() {
        return 0;
    }
    let taken = TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let mut c = st.remove_conn(conn_id)?;
        #[cfg(target_os = "linux")]
        if c.in_epoll
            && let Some(&epfd) = st.epfds.get(&c.listener_id)
        {
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_DEL, c.stream.raw_fd(), std::ptr::null_mut());
            }
            c.in_epoll = false;
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        if c.in_epoll
            && let Some(&kqfd) = st.kqfds.get(&c.listener_id)
        {
            let ev = KEvent {
                ident: c.stream.raw_fd() as usize,
                filter: EVFILT_READ,
                flags: EV_DELETE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
            c.in_epoll = false;
        }
        c.keep_alive = false;
        Some(c)
    });
    let Some(c) = taken else {
        return 0;
    };
    sse_hub().subscribe_conn(c, topics)
}

/// Publish an SSE event to all subscribers currently subscribed to `topic` (locally AND
/// across all replicas if a Redis or PostgreSQL bridge is attached).
/// Non-blocking: healthy subscribers flush immediately; slow consumers whose queue would
/// exceed `64 KiB` (or whose TCP pipe broke) are evicted without stalling healthy peers.
/// Returns the number of local subscribers that received/enqueued the event.
pub fn web_hub_publish(topic: &str, event: &str, data: &str) -> i64 {
    if topic.is_empty() {
        return 0;
    }
    let Some(hub) = SSE_HUB.get() else {
        return 0;
    };
    hub.publish(topic, event, data)
}

/// Return the live number of SSE subscribers on `topic` (or total subscribers if `topic` is empty).
pub fn web_hub_subscribers(topic: &str) -> i64 {
    let Some(hub) = SSE_HUB.get() else {
        return 0;
    };
    hub.subscribers(topic)
}

/// Bridge this replica's SSE Hub to a Redis / Valkey Pub/Sub channel for horizontal multi-replica
/// live fan-out (`addr` like `"127.0.0.1:6379"`, `channel` like `"tektite:events"`).
/// Returns `1` on successful initial connection, `0` on error.
pub fn web_hub_bridge_redis(addr: &str, channel: &str) -> i64 {
    sse_hub().attach_redis_bridge(addr, channel)
}

/// Bridge this replica's SSE Hub to PostgreSQL `LISTEN`/`NOTIFY` for horizontal multi-replica
/// live fan-out with zero extra broker infrastructure (`channel` must be a valid SQL identifier).
/// Returns `1` on successful initial connection, `0` on error.
pub fn web_hub_bridge_pg(addr: &str, user: &str, db: &str, password: &str, channel: &str) -> i64 {
    sse_hub().attach_pg_bridge(addr, user, db, password, channel)
}

/// Integration-test harness verifying two independent `SseHub` replicas communicating over a
/// live TCP RESP2 Pub/Sub broker with CSPRNG echo-loop suppression, cross-tenant isolation,
/// and Linux `epoll(7)` disconnect cleanup.
#[doc(hidden)]
pub fn verify_multi_replica_redis_bridge_e2e() {
    let broker_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock redis");
    let broker_addr = broker_listener.local_addr().unwrap().to_string();
    let subs: Arc<Mutex<Vec<(String, TcpStream)>>> = Arc::new(Mutex::new(Vec::new()));
    let subs_srv = Arc::clone(&subs);
    std::thread::spawn(move || {
        for stream in broker_listener.incoming().flatten() {
            let subs_c = Arc::clone(&subs_srv);
            std::thread::spawn(move || {
                let _ = stream.set_nodelay(true);
                let mut reader = io::BufReader::new(stream);
                while let Ok(arr) = crate::wire_db_core::read_resp_array(&mut reader) {
                    if arr.is_empty() {
                        continue;
                    }
                    match arr[0].to_ascii_uppercase().as_str() {
                        "SUBSCRIBE" if arr.len() >= 2 => {
                            let ch = arr[1].clone();
                            let ack =
                                crate::wire_db_core::resp_encode_args(&["subscribe", &ch, "1"]);
                            if reader.get_mut().write_all(&ack).is_err()
                                || reader.get_mut().flush().is_err()
                            {
                                break;
                            }
                            if let Ok(dup) = reader.get_ref().try_clone()
                                && let Ok(mut list) = subs_c.lock()
                            {
                                list.push((ch, dup));
                            }
                        }
                        "PUBLISH" if arr.len() >= 3 => {
                            let ch = &arr[1];
                            let msg = &arr[2];
                            let frame =
                                crate::wire_db_core::resp_encode_args(&["message", ch, msg]);
                            let mut delivered = 0usize;
                            if let Ok(mut list) = subs_c.lock() {
                                list.retain_mut(|(sub_ch, s)| {
                                    if sub_ch != ch {
                                        return true;
                                    }
                                    if s.write_all(&frame).is_ok() && s.flush().is_ok() {
                                        delivered += 1;
                                        true
                                    } else {
                                        false
                                    }
                                });
                            }
                            let reply = format!(":{delivered}\r\n");
                            if reader.get_mut().write_all(reply.as_bytes()).is_err()
                                || reader.get_mut().flush().is_err()
                            {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let replica_a = SseHub::new();
    let replica_b = SseHub::new();
    assert_ne!(replica_a.replica_id, replica_b.replica_id);
    assert_eq!(replica_a.attach_redis_bridge(&broker_addr, "tek:notes"), 1);
    assert_eq!(replica_b.attach_redis_bridge(&broker_addr, "tek:notes"), 1);

    for _ in 0..80 {
        if subs.lock().map(|l| l.len()).unwrap_or(0) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(subs.lock().unwrap().len() >= 2);

    let make_pair = |hub: &Arc<SseHub>, topic: &str| -> TcpStream {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let mut client = TcpStream::connect(a).unwrap();
        let (server_sock, _) = l.accept().unwrap();
        let conn = ActiveConn {
            listener_id: 0,
            remote_ip: "127.0.0.1".into(),
            stream: ConnStream::Plain(server_sock),
            method: String::new(),
            path: String::new(),
            headers: String::new(),
            body: String::new(),
            tag: String::new(),
            resp_headers: String::new(),
            body_bytes: Vec::new(),
            keep_alive: false,
            in_epoll: false,
            #[cfg(target_os = "linux")]
            balancer_inbox: None,
            reqs_served: 0,
            read_buf: Vec::new(),
            req_started: None,
        };
        assert_eq!(hub.subscribe_conn(conn, vec![topic.to_string()]), 1);
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 256];
        while !head.windows(12).any(|w| w == b": connected\n") {
            let n = client.read(&mut tmp).unwrap();
            assert!(n > 0);
            head.extend_from_slice(&tmp[..n]);
        }
        client
    };

    let mut alice_on_a = make_pair(&replica_a, "user:alice");
    let mut bob_on_a = make_pair(&replica_a, "user:bob");
    let mut admin_on_b = make_pair(&replica_b, "role:admin");

    assert_eq!(
        replica_b.publish("user:alice", "note", r#"{"id":"n77","owner":"alice"}"#),
        0
    );
    assert_eq!(
        replica_b.publish("role:admin", "note", r#"{"id":"n77","owner":"alice"}"#),
        1
    );

    let mut buf = [0u8; 512];
    let n = alice_on_a.read(&mut buf).unwrap();
    let alice_txt = String::from_utf8_lossy(&buf[..n]);
    assert!(
        alice_txt.contains("event: note\ndata: {\"id\":\"n77\",\"owner\":\"alice\"}\n\n"),
        "alice on Replica A missed bridged event: {alice_txt}"
    );

    let n_adm = admin_on_b.read(&mut buf).unwrap();
    let adm_txt = String::from_utf8_lossy(&buf[..n_adm]);
    assert!(adm_txt.contains("\"id\":\"n77\""));
    admin_on_b
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    assert!(
        admin_on_b.read(&mut buf).is_err(),
        "echo loop! admin on Replica B received a duplicate echoed frame!"
    );

    bob_on_a
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    assert!(
        bob_on_a.read(&mut buf).is_err(),
        "cross-tenant leak across bridge! bob on Replica A received alice's event!"
    );

    let _ = alice_on_a.shutdown(std::net::Shutdown::Both);
    let _ = bob_on_a.shutdown(std::net::Shutdown::Both);
    let _ = admin_on_b.shutdown(std::net::Shutdown::Both);
    drop(alice_on_a);
    drop(bob_on_a);
    drop(admin_on_b);
    for _ in 0..80 {
        if replica_a.subscribers("") == 0 && replica_b.subscribers("") == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(replica_a.subscribers(""), 0);
    assert_eq!(replica_b.subscribers(""), 0);
    replica_a.stop();
    replica_b.stop();
}

fn sha1_raw_20(data: &[u8]) -> [u8; 20] {
    let hex = sha1_bytes_hex(data);
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

pub fn web_ws_accept(conn_id: i64) -> i64 {
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        let upgrade = web_header_slice(&c.headers, "Upgrade");
        if !upgrade.eq_ignore_ascii_case("websocket") {
            return 0;
        }
        let ws_ver = web_header_slice(&c.headers, "Sec-WebSocket-Version");
        if !ws_ver.is_empty() && ws_ver != "13" {
            return 0;
        }
        let key = web_header_slice(&c.headers, "Sec-WebSocket-Key");
        if key.is_empty() || key.len() > 64 || key.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return 0;
        }
        let magic = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = sha1_raw_20(magic.as_bytes());
        let accept = String::from_utf8_lossy(&base64_encode(&digest, false)).into_owned();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        c.keep_alive = false;
        if c.stream.write_all(resp.as_bytes()).is_ok() && c.stream.flush().is_ok() {
            // Clear the inherited 5s HTTP request read timeout so idle WebSockets
            // stay open cleanly (callers may override via `web_ws_set_timeout`).
            let _ = c.stream.set_read_timeout(None);
            1
        } else {
            0
        }
    })
}

/// Configure the read timeout (in milliseconds) on an active WebSocket/HTTP connection.
/// `ms <= 0` clears the read timeout (infinite wait); `ms > 0` sets `Duration::from_millis(ms)`.
/// Returns `1` on success, `0` if `conn_id` is invalid or the socket call failed.
pub fn web_ws_set_timeout(conn_id: i64, ms: i64) -> i64 {
    TL_WEB.with(|cell| {
        let st = cell.borrow();
        let Some(c) = st.get_conn(conn_id) else {
            return 0;
        };
        let dur = if ms <= 0 {
            None
        } else {
            Some(Duration::from_millis(ms as u64))
        };
        i64::from(c.stream.set_read_timeout(dur).is_ok())
    })
}

fn ws_read_exact(c: &mut ActiveConn, mut dst: &mut [u8]) -> io::Result<()> {
    if !c.read_buf.is_empty() {
        let take = dst.len().min(c.read_buf.len());
        dst[..take].copy_from_slice(&c.read_buf[..take]);
        c.read_buf.drain(..take);
        dst = &mut dst[take..];
    }
    if !dst.is_empty() {
        c.stream.read_exact(dst)?;
    }
    Ok(())
}

/// Receive a single RFC 6455 WebSocket frame (text or binary), returning `(opcode, payload)`.
/// `opcode` is `1` (text), `2` (binary), `8` (close), or `-1` (error/EOF).
/// Handles Ping (9) -> Pong (10) automatically and enforces RFC 6455 framing/masking limits.
pub fn web_ws_recv_frame(conn_id: i64) -> (i64, Vec<u8>) {
    const MAX_WS_FRAME_BYTES: u64 = 16 * 1024 * 1024; // Hard 16 MiB cap per frame (prevents OOM & stream desync)
    const MAX_WS_CTRL_FRAMES: usize = 32; // Prevent Ping/Pong flood from spinning forever
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return (-1, Vec::new());
        };
        let mut ctrl_frames = 0usize;
        let mut msg_opcode: i64 = -1;
        let mut msg_buf: Vec<u8> = Vec::new();
        loop {
            let mut hdr = [0u8; 2];
            if ws_read_exact(c, &mut hdr).is_err() {
                return (-1, Vec::new());
            }
            // RFC 6455 §5.2: RSV1/2/3 MUST be 0 when no extension is negotiated
            if (hdr[0] & 0x70) != 0 {
                return (-1, Vec::new());
            }
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            if opcode == 8 {
                return (8, Vec::new());
            }
            let masked = (hdr[1] & 0x80) != 0;
            // RFC 6455 §5.1: client-to-server frames MUST be masked!
            if !masked {
                return (-1, Vec::new());
            }
            let mut len = u64::from(hdr[1] & 0x7f);
            if len == 126 {
                let mut ext = [0u8; 2];
                if ws_read_exact(c, &mut ext).is_err() {
                    return (-1, Vec::new());
                }
                len = u64::from(u16::from_be_bytes(ext));
            } else if len == 127 {
                let mut ext = [0u8; 8];
                if ws_read_exact(c, &mut ext).is_err() {
                    return (-1, Vec::new());
                }
                len = u64::from_be_bytes(ext);
            }
            // RFC 6455 §5.5: control frames MUST have FIN=1 and payload <= 125 bytes
            if opcode >= 8 && (!fin || len > 125) {
                return (-1, Vec::new());
            }
            if len > MAX_WS_FRAME_BYTES
                || (msg_buf.len() as u64).saturating_add(len) > MAX_WS_FRAME_BYTES
            {
                return (-1, Vec::new());
            }
            let mut mask = [0u8; 4];
            if ws_read_exact(c, &mut mask).is_err() {
                return (-1, Vec::new());
            }
            // Read incrementally in 16 KiB chunks so a slow/fake large header doesn't pre-allocate!
            let total = len as usize;
            let mut payload = Vec::with_capacity(total.min(16 * 1024));
            let mut chunk = [0u8; 16 * 1024];
            while payload.len() < total {
                let want = (total - payload.len()).min(chunk.len());
                if ws_read_exact(c, &mut chunk[..want]).is_err() {
                    return (-1, Vec::new());
                }
                payload.extend_from_slice(&chunk[..want]);
            }
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            // RFC 6455 §5.5.2: respond to Ping (9) with Pong (10) automatically!
            if opcode == 9 {
                ctrl_frames += 1;
                if ctrl_frames > MAX_WS_CTRL_FRAMES {
                    return (-1, Vec::new());
                }
                let mut pong = Vec::with_capacity(payload.len() + 4);
                pong.push(0x8a);
                if payload.len() < 126 {
                    pong.push(payload.len() as u8);
                } else {
                    pong.push(126);
                    pong.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                }
                pong.extend_from_slice(&payload);
                let _ = c.stream.write_all(&pong);
                let _ = c.stream.flush();
                continue;
            }
            if opcode == 10 {
                ctrl_frames += 1;
                if ctrl_frames > MAX_WS_CTRL_FRAMES {
                    return (-1, Vec::new());
                }
                continue;
            }
            if opcode == 0 {
                if msg_opcode < 0 {
                    return (-1, Vec::new());
                }
                msg_buf.extend_from_slice(&payload);
            } else {
                if msg_opcode >= 0 {
                    return (-1, Vec::new());
                }
                msg_opcode = i64::from(opcode);
                msg_buf = payload;
            }
            if fin {
                return (msg_opcode, msg_buf);
            }
        }
    })
}

pub fn web_ws_recv(conn_id: i64) -> String {
    let (op, payload) = web_ws_recv_frame(conn_id);
    if op == 1 || op == 2 {
        String::from_utf8_lossy(&payload).into_owned()
    } else {
        String::new()
    }
}

thread_local! {
    static TL_WS_LAST_BIN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Receive a raw WebSocket frame into a thread-local buffer and expose `(ptr, len)` to C11 `TkBuf`.
/// Returns opcode (`1`=text, `2`=binary, `8`=close, `-1`=error/EOF).
pub fn web_ws_recv_raw_tls(conn_id: i64) -> (i64, *const u8, usize) {
    let (op, payload) = web_ws_recv_frame(conn_id);
    TL_WS_LAST_BIN.with(|cell| {
        let mut buf = cell.borrow_mut();
        *buf = payload;
        (op, buf.as_ptr(), buf.len())
    })
}

pub fn web_ws_send_frame(conn_id: i64, first_byte: u8, data: &[u8]) -> i64 {
    let mut hdr = [0u8; 10];
    hdr[0] = first_byte;
    let hdr_len = if data.len() < 126 {
        hdr[1] = data.len() as u8;
        2
    } else if data.len() < 65536 {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(data.len() as u16).to_be_bytes());
        4
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(data.len() as u64).to_be_bytes());
        10
    };
    let total = hdr_len + data.len();
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        let Some(c) = st.get_conn_mut(conn_id) else {
            return 0;
        };
        let wrote = if total <= 4096 {
            let mut stack_frame = [0u8; 4096];
            stack_frame[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
            stack_frame[hdr_len..total].copy_from_slice(data);
            c.stream.write_all(&stack_frame[..total]).is_ok()
        } else {
            let mut frame = Vec::with_capacity(total);
            frame.extend_from_slice(&hdr[..hdr_len]);
            frame.extend_from_slice(data);
            c.stream.write_all(&frame).is_ok()
        };
        i64::from(wrote && c.stream.flush().is_ok())
    })
}

pub fn web_ws_send(conn_id: i64, msg: &str) -> i64 {
    web_ws_send_frame(conn_id, 0x81, msg.as_bytes())
}

pub fn web_ws_send_bin(conn_id: i64, data: &[u8]) -> i64 {
    web_ws_send_frame(conn_id, 0x82, data)
}

// ============================================================================
// Detached Full-Duplex WebSocket Server + Native ws:///wss:// Client (RFC 6455)
// ============================================================================

#[cfg(unix)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WsPollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const WS_POLLIN: i16 = 0x0001;
const WS_POLLOUT: i16 = 0x0004;

#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "poll"]
    fn ws_libc_poll(fds: *mut WsPollFd, nfds: usize, timeout: i32) -> i32;
    #[link_name = "pipe"]
    fn ws_libc_pipe(fds: *mut i32) -> i32;
    #[link_name = "fcntl"]
    fn ws_libc_fcntl(fd: i32, cmd: i32, ...) -> i32;
    #[link_name = "read"]
    fn ws_libc_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "write"]
    fn ws_libc_write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn ws_libc_close(fd: i32) -> i32;
}

#[cfg(unix)]
fn ws_make_wake_pipe() -> Option<(i32, i32)> {
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const O_NONBLOCK_VAL: i32 = 0x0004;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const O_NONBLOCK_VAL: i32 = 0x0800;

    let mut fds = [-1i32; 2];
    // SAFETY: Standard POSIX `pipe(2)` with 2-element stack array.
    if unsafe { ws_libc_pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    for &fd in &fds {
        // SAFETY: Setting `FD_CLOEXEC` and `O_NONBLOCK` on freshly opened pipe descriptors.
        unsafe {
            let _ = ws_libc_fcntl(fd, F_SETFD, FD_CLOEXEC);
            let fl = ws_libc_fcntl(fd, F_GETFL);
            if fl >= 0 {
                let _ = ws_libc_fcntl(fd, F_SETFL, fl | O_NONBLOCK_VAL);
            }
        }
    }
    Some((fds[0], fds[1]))
}

enum WsTransport {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    TlsServer(Box<(rustls::ServerConnection, TcpStream)>),
    #[cfg(feature = "tls")]
    TlsClient(Box<(rustls::ClientConnection, TcpStream)>),
}

impl WsTransport {
    #[cfg(unix)]
    fn raw_fd(&self) -> i32 {
        match self {
            Self::Plain(s) => s.as_raw_fd(),
            #[cfg(feature = "tls")]
            Self::TlsServer(b) => b.1.as_raw_fd(),
            #[cfg(feature = "tls")]
            Self::TlsClient(b) => b.1.as_raw_fd(),
        }
    }

    fn set_nonblocking(&self, nb: bool) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_nonblocking(nb),
            #[cfg(feature = "tls")]
            Self::TlsServer(b) => b.1.set_nonblocking(nb),
            #[cfg(feature = "tls")]
            Self::TlsClient(b) => b.1.set_nonblocking(nb),
        }
    }

    fn shutdown_both(&self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            #[cfg(feature = "tls")]
            Self::TlsServer(b) => {
                let _ = b.1.shutdown(std::net::Shutdown::Both);
            }
            #[cfg(feature = "tls")]
            Self::TlsClient(b) => {
                let _ = b.1.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    /// Attempt to read available plaintext bytes into `out` without blocking.
    /// Returns `Ok(n > 0)` when bytes were appended, `Ok(0)` on clean EOF,
    /// `Err(WouldBlock)` when waiting for socket readability, or other `Err` on fatal error.
    fn try_read_into(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        let mut tmp = [0u8; 16 * 1024];
        match self {
            Self::Plain(sock) => {
                let n = sock.read(&mut tmp)?;
                if n > 0 {
                    out.extend_from_slice(&tmp[..n]);
                }
                Ok(n)
            }
            #[cfg(feature = "tls")]
            Self::TlsServer(b) => {
                let (conn, sock) = &mut **b;
                // 1. Drain any plaintext already decrypted inside rustls first.
                match conn.reader().read(&mut tmp) {
                    Ok(n) if n > 0 => {
                        out.extend_from_slice(&tmp[..n]);
                        return Ok(n);
                    }
                    Ok(_) => return Ok(0),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                // 2. Pull more ciphertext from the non-blocking socket.
                let tls_n = conn.read_tls(sock)?;
                if tls_n == 0 {
                    return Ok(0);
                }
                let state = conn
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                // Flush any TLS protocol replies (e.g. KeyUpdate/CloseNotify) best-effort.
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
                if state.plaintext_bytes_to_read() > 0 {
                    let n = conn.reader().read(&mut tmp)?;
                    if n > 0 {
                        out.extend_from_slice(&tmp[..n]);
                        return Ok(n);
                    }
                }
                if state.peer_has_closed() {
                    return Ok(0);
                }
                Err(io::Error::new(io::ErrorKind::WouldBlock, "tls need more"))
            }
            #[cfg(feature = "tls")]
            Self::TlsClient(b) => {
                let (conn, sock) = &mut **b;
                match conn.reader().read(&mut tmp) {
                    Ok(n) if n > 0 => {
                        out.extend_from_slice(&tmp[..n]);
                        return Ok(n);
                    }
                    Ok(_) => return Ok(0),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                let tls_n = conn.read_tls(sock)?;
                if tls_n == 0 {
                    return Ok(0);
                }
                let state = conn
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
                if state.plaintext_bytes_to_read() > 0 {
                    let n = conn.reader().read(&mut tmp)?;
                    if n > 0 {
                        out.extend_from_slice(&tmp[..n]);
                        return Ok(n);
                    }
                }
                if state.peer_has_closed() {
                    return Ok(0);
                }
                Err(io::Error::new(io::ErrorKind::WouldBlock, "tls need more"))
            }
        }
    }

    /// Enqueue plaintext into TLS writer (no-op for Plain; Plain writes directly from slice).
    fn enqueue_tls_write(&mut self, data: &[u8]) -> io::Result<bool> {
        match self {
            Self::Plain(_) => {
                let _ = data;
                Ok(false)
            }
            #[cfg(feature = "tls")]
            Self::TlsServer(b) => {
                b.0.writer().write_all(data)?;
                Ok(true)
            }
            #[cfg(feature = "tls")]
            Self::TlsClient(b) => {
                b.0.writer().write_all(data)?;
                Ok(true)
            }
        }
    }

    /// Flush any pending TLS ciphertext non-blockingly. Returns `Ok(true)` if completely flushed,
    /// `Ok(false)` if socket would block and needs `POLLOUT`.
    fn try_flush_tls(&mut self) -> io::Result<bool> {
        match self {
            Self::Plain(_) => Ok(true),
            #[cfg(feature = "tls")]
            Self::TlsServer(b) => {
                let (conn, sock) = &mut **b;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "tls write 0"));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                        Err(e) => return Err(e),
                    }
                }
                Ok(true)
            }
            #[cfg(feature = "tls")]
            Self::TlsClient(b) => {
                let (conn, sock) = &mut **b;
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "tls write 0"));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                        Err(e) => return Err(e),
                    }
                }
                Ok(true)
            }
        }
    }
}

struct WsIoState {
    transport: WsTransport,
    rx_buf: Vec<u8>,
    frag_opcode: i64,
    frag_buf: Vec<u8>,
}

struct WsConn {
    is_client: bool,
    closed: AtomicBool,
    #[cfg(unix)]
    sock_fd: i32,
    #[cfg(unix)]
    wake_r: i32,
    #[cfg(unix)]
    wake_w: i32,
    io: Mutex<WsIoState>,
    recv_mu: Mutex<()>,
}

impl WsConn {
    fn new(transport: WsTransport, is_client: bool, initial_rx: Vec<u8>) -> Option<Self> {
        transport.set_nonblocking(true).ok()?;
        #[cfg(unix)]
        let sock_fd = transport.raw_fd();
        #[cfg(unix)]
        let (wake_r, wake_w) = ws_make_wake_pipe()?;
        Some(Self {
            is_client,
            closed: AtomicBool::new(false),
            #[cfg(unix)]
            sock_fd,
            #[cfg(unix)]
            wake_r,
            #[cfg(unix)]
            wake_w,
            io: Mutex::new(WsIoState {
                transport,
                rx_buf: initial_rx,
                frag_opcode: -1,
                frag_buf: Vec::new(),
            }),
            recv_mu: Mutex::new(()),
        })
    }

    fn wake_waiters(&self) {
        #[cfg(unix)]
        {
            let b: u8 = 1;
            // SAFETY: Non-blocking 1-byte write to owned self-pipe write end.
            unsafe {
                let _ = ws_libc_write(self.wake_w, (&b as *const u8).cast::<std::ffi::c_void>(), 1);
            }
        }
    }

    fn poll_socket(&self, events: i16, timeout_ms: i32) -> i32 {
        #[cfg(unix)]
        {
            let mut fds = [
                WsPollFd {
                    fd: self.sock_fd,
                    events,
                    revents: 0,
                },
                WsPollFd {
                    fd: self.wake_r,
                    events: WS_POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: Valid 2-element `pollfd` array for owned descriptors.
            let rc = unsafe { ws_libc_poll(fds.as_mut_ptr(), 2, timeout_ms) };
            if rc > 0 && (fds[1].revents & WS_POLLIN) != 0 {
                let mut drain = [0u8; 16];
                unsafe {
                    let _ = ws_libc_read(
                        self.wake_r,
                        drain.as_mut_ptr().cast::<std::ffi::c_void>(),
                        drain.len(),
                    );
                }
            }
            rc
        }
        #[cfg(not(unix))]
        {
            let _ = events;
            let sleep_ms = if timeout_ms < 0 {
                5u64
            } else {
                (timeout_ms as u64).min(5)
            };
            if sleep_ms > 0 {
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
            1
        }
    }
}

impl Drop for WsConn {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = ws_libc_close(self.wake_r);
            let _ = ws_libc_close(self.wake_w);
        }
    }
}

static WS_CONNS: OnceLock<RwLock<HashMap<i64, Arc<WsConn>>>> = OnceLock::new();

fn ws_conns() -> &'static RwLock<HashMap<i64, Arc<WsConn>>> {
    WS_CONNS.get_or_init(|| RwLock::new(HashMap::new()))
}

fn ws_get(ws_id: i64) -> Option<Arc<WsConn>> {
    ws_conns().read().ok()?.get(&ws_id).cloned()
}

fn ws_build_frame(first_byte: u8, data: &[u8], masked: bool) -> Vec<u8> {
    let mask_bit = if masked { 0x80u8 } else { 0u8 };
    let mut frame = Vec::with_capacity(data.len() + 14);
    frame.push(first_byte);
    if data.len() < 126 {
        frame.push(mask_bit | (data.len() as u8));
    } else if data.len() < 65536 {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(data.len() as u64).to_be_bytes());
    }
    if masked {
        let mut mask = [0u8; 4];
        if !crate::crypto_pq_ssh::fill_os_random(&mut mask) {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0xA5A5_5A5Au32, |d| d.subsec_nanos());
            mask = t.to_be_bytes();
        }
        frame.extend_from_slice(&mask);
        let start = frame.len();
        frame.extend_from_slice(data);
        for (i, b) in frame[start..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    } else {
        frame.extend_from_slice(data);
    }
    frame
}

fn ws_write_all_duplex(conn: &WsConn, frame: &[u8]) -> bool {
    if conn.closed.load(Ordering::Acquire) {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    // First lock: for TLS enqueue the entire frame once, for Plain write as much as possible.
    let mut plain_off = 0usize;
    let is_tls = {
        let mut io = match conn.io.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if conn.closed.load(Ordering::Acquire) {
            return false;
        }
        match io.transport.enqueue_tls_write(frame) {
            Ok(true) => match io.transport.try_flush_tls() {
                Ok(true) => return true,
                Ok(false) => true,
                Err(_) => return false,
            },
            Ok(false) => {
                #[allow(irrefutable_let_patterns)]
                if let WsTransport::Plain(ref mut sock) = io.transport {
                    while plain_off < frame.len() {
                        match sock.write(&frame[plain_off..]) {
                            Ok(0) => return false,
                            Ok(n) => plain_off += n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => return false,
                        }
                    }
                    if plain_off == frame.len() {
                        return true;
                    }
                }
                false
            }
            Err(_) => return false,
        }
    };

    // Socket write buffer full: poll(POLLOUT) WITHOUT holding `conn.io` mutex!
    loop {
        if conn.closed.load(Ordering::Acquire) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let rem_ms = (deadline - now).as_millis().min(2000) as i32;
        let rc = conn.poll_socket(WS_POLLOUT, rem_ms.max(1));
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if conn.closed.load(Ordering::Acquire) {
            return false;
        }
        let mut io = match conn.io.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if is_tls {
            match io.transport.try_flush_tls() {
                Ok(true) => return true,
                Ok(false) => {}
                Err(_) => return false,
            }
        } else {
            #[allow(irrefutable_let_patterns)]
            if let WsTransport::Plain(ref mut sock) = io.transport {
                while plain_off < frame.len() {
                    match sock.write(&frame[plain_off..]) {
                        Ok(0) => return false,
                        Ok(n) => plain_off += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return false,
                    }
                }
                if plain_off == frame.len() {
                    return true;
                }
            }
        }
    }
}

enum WsParsedFrame {
    Incomplete,
    Data(i64, Vec<u8>),
    Close,
    Ping(Vec<u8>),
    Pong,
    ProtocolError,
}

/// Parse at most one RFC 6455 frame from `io.rx_buf` without consuming partial bytes on `Incomplete`.
fn ws_try_parse_next(io: &mut WsIoState, is_client: bool) -> WsParsedFrame {
    const MAX_WS_FRAME_BYTES: u64 = 16 * 1024 * 1024;
    let buf = &io.rx_buf;
    if buf.len() < 2 {
        return WsParsedFrame::Incomplete;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 {
        return WsParsedFrame::ProtocolError;
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    // RFC 6455 §5.1: server requires masked client frames; client requires unmasked server frames.
    if is_client == masked {
        return WsParsedFrame::ProtocolError;
    }
    let mut hdr_len = 2usize;
    let payload_len = match b1 & 0x7f {
        126 => {
            if buf.len() < 4 {
                return WsParsedFrame::Incomplete;
            }
            hdr_len = 4;
            u64::from(u16::from_be_bytes([buf[2], buf[3]]))
        }
        127 => {
            if buf.len() < 10 {
                return WsParsedFrame::Incomplete;
            }
            hdr_len = 10;
            u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ])
        }
        n => u64::from(n),
    };
    if opcode >= 8 && (!fin || payload_len > 125) {
        return WsParsedFrame::ProtocolError;
    }
    if payload_len > MAX_WS_FRAME_BYTES
        || (io.frag_buf.len() as u64).saturating_add(payload_len) > MAX_WS_FRAME_BYTES
    {
        return WsParsedFrame::ProtocolError;
    }
    let mask_offset = hdr_len;
    if masked {
        hdr_len += 4;
    }
    let total_len = hdr_len.saturating_add(payload_len as usize);
    if buf.len() < total_len {
        return WsParsedFrame::Incomplete;
    }
    let mut payload = buf[hdr_len..total_len].to_vec();
    if masked {
        let mask = [
            buf[mask_offset],
            buf[mask_offset + 1],
            buf[mask_offset + 2],
            buf[mask_offset + 3],
        ];
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    io.rx_buf.drain(..total_len);
    match opcode {
        8 => WsParsedFrame::Close,
        9 => WsParsedFrame::Ping(payload),
        10 => WsParsedFrame::Pong,
        0 => {
            if io.frag_opcode < 0 {
                return WsParsedFrame::ProtocolError;
            }
            io.frag_buf.extend_from_slice(&payload);
            if fin {
                let op = io.frag_opcode;
                io.frag_opcode = -1;
                let full = std::mem::take(&mut io.frag_buf);
                WsParsedFrame::Data(op, full)
            } else {
                WsParsedFrame::Incomplete
            }
        }
        1 | 2 => {
            if io.frag_opcode >= 0 {
                return WsParsedFrame::ProtocolError;
            }
            if fin {
                WsParsedFrame::Data(i64::from(opcode), payload)
            } else {
                io.frag_opcode = i64::from(opcode);
                io.frag_buf = payload;
                WsParsedFrame::Incomplete
            }
        }
        _ => WsParsedFrame::ProtocolError,
    }
}

/// Upgrade an accepted HTTP connection (`conn_id`) to a detached, thread-safe full-duplex
/// WebSocket (`ws_id > 0`), immediately removing it from `TL_WEB` and the worker epoll/kqueue
/// loop so the HTTP worker is freed and any thread can concurrently read/write `ws_id`.
/// Works on both plain TCP (`web_listen`) and TLS (`web_listen_tls`). Returns `0` on failure.
pub fn web_ws_accept_duplex(conn_id: i64) -> i64 {
    let taken = TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        {
            let c = st.get_conn(conn_id)?;
            let upgrade = web_header_slice(&c.headers, "Upgrade");
            if !upgrade.eq_ignore_ascii_case("websocket") {
                return None;
            }
            let ws_ver = web_header_slice(&c.headers, "Sec-WebSocket-Version");
            if !ws_ver.is_empty() && ws_ver != "13" {
                return None;
            }
            let key = web_header_slice(&c.headers, "Sec-WebSocket-Key");
            if key.is_empty() || key.len() > 64 || key.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                return None;
            }
        }
        let mut c = st.remove_conn(conn_id)?;
        #[cfg(target_os = "linux")]
        if c.in_epoll
            && let Some(&epfd) = st.epfds.get(&c.listener_id)
        {
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_DEL, c.stream.raw_fd(), std::ptr::null_mut());
            }
            c.in_epoll = false;
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        if c.in_epoll
            && let Some(&kqfd) = st.kqfds.get(&c.listener_id)
        {
            let ev = KEvent {
                ident: c.stream.raw_fd() as usize,
                filter: EVFILT_READ,
                flags: EV_DELETE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            unsafe {
                kevent(kqfd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
            }
            c.in_epoll = false;
        }
        #[cfg(target_os = "linux")]
        if let Some(inbox) = c.balancer_inbox.take() {
            inbox.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
        c.keep_alive = false;
        Some(c)
    });
    let Some(mut c) = taken else {
        return 0;
    };
    let key = web_header_slice(&c.headers, "Sec-WebSocket-Key").to_string();
    let magic = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_raw_20(magic.as_bytes());
    let accept = String::from_utf8_lossy(&base64_encode(&digest, false)).into_owned();
    let mut resp = String::with_capacity(160 + c.resp_headers.len());
    resp.push_str(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ",
    );
    resp.push_str(&accept);
    resp.push_str("\r\n");
    resp.push_str(&c.resp_headers);
    resp.push_str("\r\n");
    if c.stream.set_nonblocking(false).is_err()
        || c.stream.write_all(resp.as_bytes()).is_err()
        || c.stream.flush().is_err()
    {
        return 0;
    }
    let _ = c.stream.set_read_timeout(None);
    let _ = c.stream.set_write_timeout(None);
    let initial_rx = std::mem::take(&mut c.read_buf);
    let _ = std::mem::take(&mut c.remote_ip);
    let _ = std::mem::take(&mut c.method);
    let _ = std::mem::take(&mut c.path);
    let _ = std::mem::take(&mut c.headers);
    let _ = std::mem::take(&mut c.body);
    let _ = std::mem::take(&mut c.tag);
    let _ = std::mem::take(&mut c.resp_headers);
    let _ = std::mem::take(&mut c.body_bytes);
    #[cfg(target_os = "linux")]
    let _ = c.balancer_inbox.take();
    let md = std::mem::ManuallyDrop::new(c);
    // SAFETY: All other owned fields of `ActiveConn` were taken/cleared above, and
    // `ManuallyDrop` suppresses `ActiveConn::drop` so `stream` is moved out exactly once.
    let raw_stream = unsafe { std::ptr::read(&md.stream) };
    let transport = match raw_stream {
        ConnStream::Plain(s) => WsTransport::Plain(s),
        #[cfg(feature = "tls")]
        ConnStream::Tls(t) => {
            let (conn, sock) = t.into_parts();
            WsTransport::TlsServer(Box::new((conn, sock)))
        }
    };
    let Some(ws) = WsConn::new(transport, false, initial_rx) else {
        return 0;
    };
    let ws_id = next_id();
    if let Ok(mut tbl) = ws_conns().write() {
        tbl.insert(ws_id, Arc::new(ws));
        ws_id
    } else {
        0
    }
}

fn parse_ws_url(url: &str) -> Option<(bool, String, String, u16, String)> {
    let trimmed = url.trim();
    let (is_wss, rest) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, r)
    } else {
        let r = trimmed.strip_prefix("ws://")?;
        (false, r)
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        },
    };
    if authority.is_empty()
        || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let default_port = if is_wss { 443u16 } else { 80u16 };
    let (host_only, port) = if let Some(bracket_end) = authority.find(']') {
        if !authority.starts_with('[') {
            return None;
        }
        let h = &authority[1..bracket_end];
        let after = &authority[bracket_end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host_only.is_empty() {
        return None;
    }
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Some((is_wss, authority.to_string(), host_only, port, req_path))
}

/// Dial an outbound RFC 6455 WebSocket (`ws://` or `wss://` via `rustls` + `webpki-root-certs`)
/// with optional custom headers (`"Authorization: Bearer ...\nX-Node-Id: ..."`).
/// Returns a thread-safe duplex `ws_id > 0` or `0` on failure.
pub fn ws_connect(url: &str, extra_headers: &str, timeout_ms: i64) -> i64 {
    use std::net::ToSocketAddrs;
    let Some((is_wss, host_port, host_only, port, path)) = parse_ws_url(url) else {
        return 0;
    };
    let timeout = Duration::from_millis(if timeout_ms <= 0 {
        10_000
    } else {
        (timeout_ms as u64).clamp(100, 120_000)
    });
    let Ok(mut addrs) = (host_only.as_str(), port).to_socket_addrs() else {
        return 0;
    };
    let mut stream_opt: Option<TcpStream> = None;
    for addr in addrs.by_ref() {
        if let Ok(s) = TcpStream::connect_timeout(&addr, timeout) {
            stream_opt = Some(s);
            break;
        }
    }
    let Some(stream) = stream_opt else {
        return 0;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut nonce = [0u8; 16];
    if !crate::crypto_pq_ssh::fill_os_random(&mut nonce) {
        return 0;
    }
    let ws_key = String::from_utf8_lossy(&base64_encode(&nonce, false)).into_owned();
    let expected_accept = String::from_utf8_lossy(&base64_encode(
        &sha1_raw_20(format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()),
        false,
    ))
    .into_owned();

    let safe_extra = sanitize_extra_headers(extra_headers);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n{safe_extra}\r\n"
    );

    let do_handshake = |rw: &mut dyn Read, w: &mut dyn Write| -> Option<Vec<u8>> {
        w.write_all(req.as_bytes()).ok()?;
        w.flush().ok()?;
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            let n = rw.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                return None;
            }
        };
        let hdr_str = std::str::from_utf8(&buf[..hdr_end]).ok()?;
        let status_line = hdr_str.lines().next()?;
        let status_code = status_line.split_whitespace().nth(1)?;
        if status_code != "101" {
            return None;
        }
        let mut got_upgrade = false;
        let mut got_accept = false;
        for line in hdr_str.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let kt = k.trim();
                let vt = v.trim();
                if kt.eq_ignore_ascii_case("upgrade") && vt.eq_ignore_ascii_case("websocket") {
                    got_upgrade = true;
                } else if kt.eq_ignore_ascii_case("sec-websocket-accept") && vt == expected_accept {
                    got_accept = true;
                }
            }
        }
        if !got_upgrade || !got_accept {
            return None;
        }
        Some(buf[hdr_end + 4..].to_vec())
    };

    let (transport, trailing_rx) = if is_wss {
        #[cfg(feature = "tls")]
        {
            let mut roots = rustls::RootCertStore::empty();
            let _ = roots.add_parsable_certificates(
                webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned(),
            );
            if let Ok(ca_path) = std::env::var("TEKTITE_TLS_CA_FILE")
                && let Ok(ca_bytes) = std::fs::read(&ca_path)
            {
                use rustls_pki_types::pem::PemObject as _;
                for cert in rustls_pki_types::CertificateDer::pem_slice_iter(&ca_bytes).flatten() {
                    let _ = roots.add(cert);
                }
            }
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let Ok(cfg_b) = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
            else {
                return 0;
            };
            let cfg = cfg_b.with_root_certificates(roots).with_no_client_auth();
            let Ok(server_name) = rustls_pki_types::ServerName::try_from(host_only) else {
                return 0;
            };
            let Ok(conn) = rustls::ClientConnection::new(Arc::new(cfg), server_name) else {
                return 0;
            };
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            // Write request + read 101 response over blocking TLS stream first.
            let read_handshake = |ts: &mut rustls::StreamOwned<
                rustls::ClientConnection,
                TcpStream,
            >|
             -> Option<Vec<u8>> {
                ts.write_all(req.as_bytes()).ok()?;
                ts.flush().ok()?;
                let mut buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 2048];
                let hdr_end = loop {
                    let n = ts.read(&mut tmp).ok()?;
                    if n == 0 {
                        return None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    if buf.len() > MAX_HTTP_HEADER_BYTES {
                        return None;
                    }
                };
                let hdr_str = std::str::from_utf8(&buf[..hdr_end]).ok()?;
                let status_code = hdr_str.lines().next()?.split_whitespace().nth(1)?;
                if status_code != "101" {
                    return None;
                }
                let mut got_upgrade = false;
                let mut got_accept = false;
                for line in hdr_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        let kt = k.trim();
                        let vt = v.trim();
                        if kt.eq_ignore_ascii_case("upgrade")
                            && vt.eq_ignore_ascii_case("websocket")
                        {
                            got_upgrade = true;
                        } else if kt.eq_ignore_ascii_case("sec-websocket-accept")
                            && vt == expected_accept
                        {
                            got_accept = true;
                        }
                    }
                }
                if !got_upgrade || !got_accept {
                    return None;
                }
                Some(buf[hdr_end + 4..].to_vec())
            };
            let _ = &do_handshake;
            let Some(tail) = read_handshake(&mut tls_stream) else {
                return 0;
            };
            let (conn, sock) = tls_stream.into_parts();
            let _ = sock.set_read_timeout(None);
            let _ = sock.set_write_timeout(None);
            (WsTransport::TlsClient(Box::new((conn, sock))), tail)
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (&do_handshake, &host_only, &req, &expected_accept);
            return 0;
        }
    } else {
        let mut reader = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let mut writer = stream;
        let Some(tail) = do_handshake(&mut reader, &mut writer) else {
            return 0;
        };
        drop(reader);
        let _ = writer.set_read_timeout(None);
        let _ = writer.set_write_timeout(None);
        (WsTransport::Plain(writer), tail)
    };

    let Some(ws) = WsConn::new(transport, true, trailing_rx) else {
        return 0;
    };
    let ws_id = next_id();
    if let Ok(mut tbl) = ws_conns().write() {
        tbl.insert(ws_id, Arc::new(ws));
        ws_id
    } else {
        0
    }
}

pub fn ws_send_text(ws_id: i64, msg: &str) -> i64 {
    let Some(conn) = ws_get(ws_id) else {
        return 0;
    };
    let frame = ws_build_frame(0x81, msg.as_bytes(), conn.is_client);
    i64::from(ws_write_all_duplex(&conn, &frame))
}

pub fn ws_send_bin(ws_id: i64, data: &[u8]) -> i64 {
    let Some(conn) = ws_get(ws_id) else {
        return 0;
    };
    let frame = ws_build_frame(0x82, data, conn.is_client);
    i64::from(ws_write_all_duplex(&conn, &frame))
}

pub fn ws_send_ping(ws_id: i64, payload: &str) -> i64 {
    let Some(conn) = ws_get(ws_id) else {
        return 0;
    };
    let bytes = payload.as_bytes();
    let capped = &bytes[..bytes.len().min(125)];
    let frame = ws_build_frame(0x89, capped, conn.is_client);
    i64::from(ws_write_all_duplex(&conn, &frame))
}

/// Receive a complete RFC 6455 frame on a detached duplex `ws_id` with optional timeout (`timeout_ms`).
/// Returns `(status, payload)`:
/// - `1` = text frame payload
/// - `2` = binary frame payload
/// - `8` = close frame received
/// - `0` = timed out / WouldBlock cleanly with all partial bytes preserved (zero stream desync)
/// - `-1` = EOF / protocol error / closed
pub fn ws_recv_frame_timeout(ws_id: i64, timeout_ms: i64) -> (i64, Vec<u8>) {
    const MAX_WS_CTRL_FRAMES: usize = 32;
    let Some(conn) = ws_get(ws_id) else {
        return (-1, Vec::new());
    };
    let _recv_guard = match conn.recv_mu.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let deadline = if timeout_ms > 0 {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };
    let mut ctrl_frames = 0usize;
    loop {
        if conn.closed.load(Ordering::Acquire) {
            return (-1, Vec::new());
        }
        // Step 1: Parse buffered frames or pull non-blocking socket bytes under short-held `io` lock.
        let mut ping_reply: Option<Vec<u8>> = None;
        let need_poll = {
            let mut io = match conn.io.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            match ws_try_parse_next(&mut io, conn.is_client) {
                WsParsedFrame::Data(op, payload) => return (op, payload),
                WsParsedFrame::Close => return (8, Vec::new()),
                WsParsedFrame::ProtocolError => return (-1, Vec::new()),
                WsParsedFrame::Ping(p) => {
                    ctrl_frames += 1;
                    if ctrl_frames > MAX_WS_CTRL_FRAMES {
                        return (-1, Vec::new());
                    }
                    ping_reply = Some(p);
                    false
                }
                WsParsedFrame::Pong => {
                    ctrl_frames += 1;
                    if ctrl_frames > MAX_WS_CTRL_FRAMES {
                        return (-1, Vec::new());
                    }
                    false
                }
                WsParsedFrame::Incomplete => {
                    // Only pull from the non-blocking socket when `rx_buf` has no complete frame.
                    // Returning `false` sends us straight back to `ws_try_parse_next` so every
                    // buffered frame (e.g. Pong + Text in one TCP segment) is drained before polling!
                    let io_ref = &mut *io;
                    match io_ref.transport.try_read_into(&mut io_ref.rx_buf) {
                        Ok(0) => return (-1, Vec::new()),
                        Ok(_) => false,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => false,
                        Err(_) => return (-1, Vec::new()),
                    }
                }
            }
        };

        if let Some(p) = ping_reply {
            let pong = ws_build_frame(0x8a, &p, conn.is_client);
            let _ = ws_write_all_duplex(&conn, &pong);
            continue;
        }
        if !need_poll {
            continue;
        }
        if conn.closed.load(Ordering::Acquire) {
            return (-1, Vec::new());
        }
        // Step 2: Poll WITHOUT holding `conn.io` so concurrent `ws_send_*` and `ws_close` never block!
        let wait_ms: i32 = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return (0, Vec::new());
                }
                (dl - now).as_millis().min(i32::MAX as u128).max(1) as i32
            }
            None => -1,
        };
        let rc = conn.poll_socket(WS_POLLIN, wait_ms);
        if rc == 0 {
            return (0, Vec::new());
        }
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return (-1, Vec::new());
        }
    }
}

/// Receive a detached duplex WebSocket frame into a thread-local scratch buffer for C11 `TkBuf`.
pub fn ws_recv_raw_tls(ws_id: i64, timeout_ms: i64) -> (i64, *const u8, usize) {
    let (op, payload) = ws_recv_frame_timeout(ws_id, timeout_ms);
    TL_WS_LAST_BIN.with(|cell| {
        let mut buf = cell.borrow_mut();
        *buf = payload;
        (op, buf.as_ptr(), buf.len())
    })
}

/// Send an RFC 6455 Close frame, shut down the socket (immediately unblocking any thread
/// waiting in `ws_recv_buf`), and remove `ws_id` from `WS_CONNS`.
pub fn ws_close(ws_id: i64) -> i64 {
    let removed = ws_conns()
        .write()
        .ok()
        .and_then(|mut tbl| tbl.remove(&ws_id));
    let Some(conn) = removed else {
        return 0;
    };
    let already_closed = conn.closed.swap(true, Ordering::AcqRel);
    if !already_closed {
        let close_frame = ws_build_frame(0x88, &[], conn.is_client);
        if let Ok(mut io) = conn.io.lock() {
            match io.transport {
                WsTransport::Plain(ref mut sock) => {
                    let _ = sock.write(&close_frame);
                }
                #[cfg(feature = "tls")]
                WsTransport::TlsServer(ref mut b) => {
                    let _ = b.0.writer().write_all(&close_frame);
                    let _ = b.0.write_tls(&mut b.1);
                }
                #[cfg(feature = "tls")]
                WsTransport::TlsClient(ref mut b) => {
                    let _ = b.0.writer().write_all(&close_frame);
                    let _ = b.0.write_tls(&mut b.1);
                }
            }
            io.transport.shutdown_both();
        }
        conn.wake_waiters();
    }
    1
}

pub fn web_conn_close(conn_id: i64) -> i64 {
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        if let Some(c) = st.remove_conn(conn_id) {
            st.recycle_or_drop(c);
        }
    });
    0
}

pub fn web_listener_close(listener_id: i64) -> i64 {
    if let Ok(mut lm) = listeners().write() {
        lm.remove(&listener_id);
    }
    TL_WEB.with(|cell| {
        let mut st = cell.borrow_mut();
        st.ready_queues.remove(&listener_id);
        #[cfg(target_os = "linux")]
        {
            st.idle_maps.remove(&listener_id);
            if let Some(epfd) = st.epfds.remove(&listener_id) {
                // SAFETY: Close thread-local epoll fd owned exclusively by this thread.
                unsafe {
                    close(epfd);
                }
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            st.idle_maps.remove(&listener_id);
            if let Some(kqfd) = st.kqfds.remove(&listener_id) {
                unsafe {
                    close(kqfd);
                }
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )))]
        {
            st.idle_conns.remove(&listener_id);
        }
    });
    0
}

// ============================================================================
// 3. Structured Leveled Logging (`std/log`) — pretty, logfmt, json + ANSI color
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFormat {
    Pretty,
    Logfmt,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogColor {
    Auto,
    Always,
    Never,
}

struct LogState {
    min_level: u8, // 0=debug, 1=info, 2=warn, 3=error
    format: LogFormat,
    color: LogColor,
}

fn parse_log_format(fmt: &str) -> LogFormat {
    match fmt.trim().to_ascii_lowercase().as_str() {
        "json" | "ndjson" => LogFormat::Json,
        "logfmt" | "kv" => LogFormat::Logfmt,
        "pretty" | "text" | "human" => LogFormat::Pretty,
        _ => {
            if io_isatty(2) != 0 {
                LogFormat::Pretty
            } else {
                LogFormat::Json
            }
        }
    }
}

fn parse_log_color(c: &str) -> LogColor {
    match c.trim().to_ascii_lowercase().as_str() {
        "always" | "on" | "true" | "1" | "yes" => LogColor::Always,
        "never" | "off" | "false" | "0" | "no" => LogColor::Never,
        _ => LogColor::Auto,
    }
}

fn use_log_color(color: LogColor, format: LogFormat) -> bool {
    match color {
        LogColor::Always => true,
        LogColor::Never => false,
        LogColor::Auto => {
            if format == LogFormat::Json {
                return false;
            }
            if std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty()) {
                return false;
            }
            if std::env::var("CLICOLOR_FORCE").is_ok_and(|v| !v.is_empty() && v != "0") {
                return true;
            }
            io_isatty(2) != 0
        }
    }
}

static LOG_STATE: OnceLock<Mutex<LogState>> = OnceLock::new();
fn log_state() -> &'static Mutex<LogState> {
    LOG_STATE.get_or_init(|| {
        let lvl = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
        let fmt = std::env::var("LOG_FORMAT").unwrap_or_else(|_| "auto".to_string());
        let col = std::env::var("LOG_COLOR").unwrap_or_else(|_| "auto".to_string());
        Mutex::new(LogState {
            min_level: parse_log_level(&lvl),
            format: parse_log_format(&fmt),
            color: parse_log_color(&col),
        })
    })
}

fn parse_log_level(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "debug" | "trace" => 0,
        "info" => 1,
        "warn" | "warning" => 2,
        "error" | "err" => 3,
        _ => 1,
    }
}

pub fn log_init(level: &str, format: &str) -> i64 {
    if let Ok(mut st) = log_state().lock() {
        if !level.is_empty() {
            st.min_level = parse_log_level(level);
        }
        if !format.is_empty() {
            st.format = parse_log_format(format);
        }
    }
    0
}

pub fn log_init_color(level: &str, format: &str, color: &str) -> i64 {
    if let Ok(mut st) = log_state().lock() {
        if !level.is_empty() {
            st.min_level = parse_log_level(level);
        }
        if !format.is_empty() {
            st.format = parse_log_format(format);
        }
        if !color.is_empty() {
            st.color = parse_log_color(color);
        }
    }
    0
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn logfmt_quote(s: &str) -> String {
    let needs_quote = s.is_empty()
        || s.bytes()
            .any(|b| b <= b' ' || b == b'=' || b == b'"' || b == b'\\');
    if needs_quote {
        format!("\"{}\"", escape_json_str(s))
    } else {
        s.to_string()
    }
}

pub fn log_emit(level: &str, msg: &str, fields_kv: &str) -> i64 {
    let lvl_num = parse_log_level(level);
    let (min_lvl, format, color_mode) = log_state()
        .lock()
        .map_or((1, LogFormat::Pretty, LogColor::Auto), |st| {
            (st.min_level, st.format, st.color)
        });
    if lvl_num < min_lvl {
        return 0;
    }
    let ts_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let lvl_up = match lvl_num {
        0 => "DEBUG",
        1 => "INFO",
        2 => "WARN",
        _ => "ERROR",
    };
    let lvl_lo = match lvl_num {
        0 => "debug",
        1 => "info",
        2 => "warn",
        _ => "error",
    };
    let colored = use_log_color(color_mode, format);
    let lvl_ansi = match lvl_num {
        0 => "\x1b[36m",
        1 => "\x1b[32m",
        2 => "\x1b[33m",
        _ => "\x1b[1;31m",
    };

    let line = match format {
        LogFormat::Json => {
            let mut s = if colored {
                format!(
                    "\x1b[2m{{\x1b[0m\x1b[36m\"ts\"\x1b[0m:{ts_secs},\x1b[36m\"level\"\x1b[0m:{lvl_ansi}\"{lvl_up}\"\x1b[0m,\x1b[36m\"msg\"\x1b[0m:\"{}\"",
                    escape_json_str(msg)
                )
            } else {
                format!(
                    "{{\"ts\":{ts_secs},\"level\":\"{lvl_up}\",\"msg\":\"{}\"",
                    escape_json_str(msg)
                )
            };
            for part in fields_kv
                .split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                if let Some((k, v)) = part.split_once('=') {
                    let ek = escape_json_str(k.trim());
                    let ev = escape_json_str(v.trim());
                    if colored {
                        s.push_str(&format!(",\x1b[36m\"{ek}\"\x1b[0m:\"{ev}\""));
                    } else {
                        s.push_str(&format!(",\"{ek}\":\"{ev}\""));
                    }
                }
            }
            if colored {
                s.push_str("\x1b[2m}\x1b[0m");
            } else {
                s.push('}');
            }
            s
        }
        LogFormat::Logfmt => {
            let mut s = if colored {
                format!(
                    "\x1b[2mts={ts_secs}\x1b[0m \x1b[36mlevel\x1b[0m={lvl_ansi}{lvl_lo}\x1b[0m \x1b[36mmsg\x1b[0m={}",
                    logfmt_quote(msg)
                )
            } else {
                format!("ts={ts_secs} level={lvl_lo} msg={}", logfmt_quote(msg))
            };
            for part in fields_kv
                .split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                if let Some((k, v)) = part.split_once('=') {
                    let kk = k.trim();
                    let vv = logfmt_quote(v.trim());
                    if colored {
                        s.push_str(&format!(" \x1b[36m{kk}\x1b[0m={vv}"));
                    } else {
                        s.push_str(&format!(" {kk}={vv}"));
                    }
                }
            }
            s
        }
        LogFormat::Pretty => {
            let hh = (ts_secs / 3600) % 24;
            let mm = (ts_secs / 60) % 60;
            let ss = ts_secs % 60;
            let mut s = if colored {
                format!(
                    "\x1b[2m{hh:02}:{mm:02}:{ss:02}\x1b[0m {lvl_ansi}{lvl_up:<5}\x1b[0m \x1b[1m{msg}\x1b[0m"
                )
            } else {
                format!("{hh:02}:{mm:02}:{ss:02} {lvl_up:<5} {msg}")
            };
            for part in fields_kv
                .split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                if let Some((k, v)) = part.split_once('=') {
                    let kk = k.trim();
                    let vv = v.trim();
                    if colored {
                        s.push_str(&format!("  \x1b[36m{kk}\x1b[0m\x1b[2m=\x1b[0m{vv}"));
                    } else {
                        s.push_str(&format!("  {kk}={vv}"));
                    }
                }
            }
            s
        }
    };
    let _ = writeln!(io::stderr(), "{line}");
    1
}

// ============================================================================
// 4. Layered Config + `.env` Loader (`std/config`)
// ============================================================================

static CONFIGS: OnceLock<Mutex<HashMap<i64, HashMap<String, String>>>> = OnceLock::new();
fn configs() -> &'static Mutex<HashMap<i64, HashMap<String, String>>> {
    CONFIGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn parse_flat_kv(text: &str, out: &mut HashMap<String, String>) {
    let t = text.trim();
    if t.starts_with('{') {
        if let Ok(crate::toolbox_jq::JVal::Obj(pairs)) = crate::toolbox_jq::parse_json_str(t) {
            for (k, v) in pairs {
                let s = match v {
                    crate::toolbox_jq::JVal::Str(sv) => sv,
                    crate::toolbox_jq::JVal::Int(n) => n.to_string(),
                    crate::toolbox_jq::JVal::Float(f) => f.to_string(),
                    crate::toolbox_jq::JVal::Bool(b) => b.to_string(),
                    _ => String::new(),
                };
                out.insert(k.to_ascii_lowercase(), s);
            }
        }
        return;
    }
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let pair = line.split_once('=').or_else(|| line.split_once(':'));
        if let Some((k, v)) = pair {
            let key_clean = k.trim().to_ascii_lowercase();
            let full_key = if section.is_empty() {
                key_clean
            } else {
                format!("{section}.{key_clean}")
            };
            let val_clean = v.trim().trim_matches('"').trim_matches('\'').to_string();
            out.insert(full_key, val_clean);
        }
    }
}

pub fn cfg_load(dotenv_path: &str, config_path: &str, env_prefix: &str) -> i64 {
    let mut map = HashMap::new();
    if !config_path.is_empty()
        && let Ok(txt) = fs::read_to_string(config_path)
    {
        parse_flat_kv(&txt, &mut map);
    }
    if !dotenv_path.is_empty()
        && let Ok(txt) = fs::read_to_string(dotenv_path)
    {
        parse_flat_kv(&txt, &mut map);
    }
    let pref = env_prefix.to_ascii_uppercase();
    for (k, v) in std::env::vars() {
        if !pref.is_empty()
            && let Some(rest) = k.strip_prefix(&pref)
        {
            let norm = rest
                .trim_start_matches('_')
                .to_ascii_lowercase()
                .replace("__", ".");
            map.insert(norm, v);
        }
    }
    let id = next_id();
    if let Ok(mut cs) = configs().lock() {
        cs.insert(id, map);
    }
    id
}

pub fn cfg_get(handle: i64, key: &str, default_val: &str) -> String {
    let k = key.to_ascii_lowercase();
    if let Ok(cs) = configs().lock()
        && let Some(m) = cs.get(&handle)
        && let Some(v) = m.get(&k)
    {
        return v.clone();
    }
    default_val.to_string()
}

pub fn cfg_get_i64(handle: i64, key: &str, default_val: i64) -> i64 {
    let s = cfg_get(handle, key, "");
    s.trim().parse::<i64>().unwrap_or(default_val)
}

// ============================================================================
// 5. Rate Limiter, Exponential Backoff, 5-Field Cron Matcher, & File Watcher
// ============================================================================

const MAX_RATE_KEYS: usize = 16_384;

struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
    per_key: HashMap<String, (f64, Instant)>,
}

static LIMITERS: OnceLock<Mutex<HashMap<i64, TokenBucket>>> = OnceLock::new();
fn limiters() -> &'static Mutex<HashMap<i64, TokenBucket>> {
    LIMITERS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn rate_limiter_new(rate_per_sec: i64, burst: i64) -> i64 {
    let id = next_id();
    let r = rate_per_sec.max(1) as f64;
    let b = burst.max(1) as f64;
    if let Ok(mut m) = limiters().lock() {
        m.insert(
            id,
            TokenBucket {
                rate: r,
                burst: b,
                tokens: b,
                last: Instant::now(),
                per_key: HashMap::new(),
            },
        );
    }
    id
}

pub fn rate_limiter_allow(handle: i64) -> i64 {
    let Ok(mut m) = limiters().lock() else {
        return 0;
    };
    let Some(tb) = m.get_mut(&handle) else {
        return 0;
    };
    let now = Instant::now();
    let elapsed = now.duration_since(tb.last).as_secs_f64();
    tb.tokens = (tb.tokens + elapsed * tb.rate).min(tb.burst);
    tb.last = now;
    if tb.tokens >= 1.0 {
        tb.tokens -= 1.0;
        1
    } else {
        0
    }
}

/// Per-key (e.g., per-client-IP or per-user) bounded token-bucket rate limiter.
/// Automatically evicts stale buckets when > 16,384 keys are tracked so spoofed IPs cannot OOM.
pub fn rate_limiter_allow_key(handle: i64, key: &str) -> i64 {
    let Ok(mut m) = limiters().lock() else {
        return 0;
    };
    let Some(tb) = m.get_mut(&handle) else {
        return 0;
    };
    let now = Instant::now();
    let effective_key: &str = if tb.per_key.len() >= MAX_RATE_KEYS && !tb.per_key.contains_key(key)
    {
        let stale_secs = (tb.burst / tb.rate).max(10.0);
        // 1. First prune stale entries whose bucket has refilled
        tb.per_key
            .retain(|_, (_, last)| now.duration_since(*last).as_secs_f64() < stale_secs);
        // 2. If still saturated, evict only unthrottled buckets — NEVER wipe actively throttled abusers!
        if tb.per_key.len() >= MAX_RATE_KEYS {
            tb.per_key.retain(|_, (toks, _)| *toks < 1.0);
        }
        // 3. If all 16,384 slots are actively throttled, route overflow keys to a shared cap bucket
        if tb.per_key.len() >= MAX_RATE_KEYS {
            "__tk_rl_overflow__"
        } else {
            key
        }
    } else {
        key
    };
    let entry = tb
        .per_key
        .entry(effective_key.to_string())
        .or_insert((tb.burst, now));
    let elapsed = now.duration_since(entry.1).as_secs_f64();
    entry.0 = (entry.0 + elapsed * tb.rate).min(tb.burst);
    entry.1 = now;
    if entry.0 >= 1.0 {
        entry.0 -= 1.0;
        1
    } else {
        0
    }
}

pub fn retry_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64 {
    let shift = attempt.clamp(0, 20) as u32;
    let raw = base_ms
        .max(1)
        .saturating_mul(1i64 << shift)
        .min(max_ms.max(1));
    let jitter_seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(17u64, |d| d.subsec_nanos() as u64);
    let jitter = (jitter_seed % ((raw as u64 / 4).max(1))) as i64;
    (raw + jitter).min(max_ms.max(1))
}

fn cron_field_matches(field: &str, val: u32) -> bool {
    for part in field.split(',') {
        let p = part.trim();
        let (range_s, step) = if let Some((r, st)) = p.split_once('/') {
            (r, st.parse::<u32>().unwrap_or(1).max(1))
        } else {
            (p, 1)
        };
        if range_s == "*" {
            if val.is_multiple_of(step) {
                return true;
            }
        } else if let Some((a, b)) = range_s.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.parse::<u32>(), b.parse::<u32>())
                && val >= lo
                && val <= hi
                && (val - lo).is_multiple_of(step)
            {
                return true;
            }
        } else if let Ok(exact) = range_s.parse::<u32>()
            && val == exact
        {
            return true;
        }
    }
    false
}

/// Howard Hinnant UTC decomposition for 5-field POSIX cron matching.
pub fn cron_matches(expr: &str, epoch_secs: i64) -> i64 {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return 0;
    }
    let ts = if epoch_secs <= 0 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    } else {
        epoch_secs
    };
    let days = ts.div_euclid(86_400);
    let sod = ts.rem_euclid(86_400) as u32;
    let minute = (sod % 3600) / 60;
    let hour = sod / 3600;
    let dow = (days + 4).rem_euclid(7) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mon = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;

    i64::from(
        cron_field_matches(fields[0], minute)
            && cron_field_matches(fields[1], hour)
            && cron_field_matches(fields[2], dom)
            && cron_field_matches(fields[3], mon)
            && cron_field_matches(fields[4], dow),
    )
}

fn dir_fingerprint(path: &Path) -> u64 {
    let mut fp = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |v: u64| {
        fp ^= v;
        fp = fp.wrapping_mul(0x100_0000_01b3);
    };
    if let Ok(m) = fs::metadata(path) {
        mix(m.len());
        if let Ok(mt) = m.modified()
            && let Ok(d) = mt.duration_since(UNIX_EPOCH)
        {
            mix(d.as_nanos() as u64);
        }
        if m.is_dir()
            && let Ok(rd) = fs::read_dir(path)
        {
            for ent in rd.flatten() {
                mix(dir_fingerprint(&ent.path()));
            }
        }
    }
    fp
}

pub fn fs_watch_poll(path: &str, timeout_ms: i64) -> i64 {
    let p = Path::new(path);
    let initial = dir_fingerprint(p);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(10) as u64);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        if dir_fingerprint(p) != initial {
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_query_cors_rate_limiter_cron_and_config_work() {
        let r = web_router_new();
        web_route(r, "GET", "/users/:id/posts/:pid", "get_post");
        web_route(r, "GET", "/assets/*file", "static_file");
        assert_eq!(
            web_match(r, "GET", "/users/42/posts/99?sort=asc"),
            "get_post"
        );
        assert_eq!(web_param("id"), "42");
        assert_eq!(web_param("pid"), "99");
        assert_eq!(
            web_query("/users/42?sort=asc&q=hello+world", "q"),
            "hello world"
        );
        assert_eq!(web_match(r, "GET", "/assets/css/app.css"), "static_file");
        assert_eq!(web_param("file"), "css/app.css");
        assert_eq!(web_match(r, "POST", "/users/42/posts/99"), "");

        let rl = rate_limiter_new(10, 2);
        assert_eq!(rate_limiter_allow(rl), 1);
        assert_eq!(rate_limiter_allow(rl), 1);
        assert_eq!(rate_limiter_allow(rl), 0);

        // 1970-01-01 00:05:00 UTC (Thursday, dow=4)
        assert_eq!(cron_matches("*/5 * * * *", 300), 1);
        assert_eq!(cron_matches("*/5 * * * *", 360), 0);
        assert_eq!(cron_matches("5 0 1 1 4", 300), 1);
    }

    #[test]
    fn keep_alive_and_precompressed_asset_negotiation_work() {
        let raw = b"<html><body>Hello precompressed Tektite asset!</body></html>";
        let fake_gz = b"GZ_BYTES_123";
        let fake_br = b"BR_BYTES_9";
        let asset = web_asset_register(
            "text/html; charset=utf-8",
            "\"b3-deadbeef01020304\"",
            raw,
            fake_gz,
            fake_br,
        );
        assert_eq!(web_asset_mime(asset), "text/html; charset=utf-8");
        assert_eq!(web_asset_etag(asset), "\"b3-deadbeef01020304\"");
        assert_eq!(web_asset_size(asset, "raw"), raw.len() as i64);
        assert_eq!(web_asset_size(asset, "gzip"), fake_gz.len() as i64);
        assert_eq!(web_asset_size(asset, "br"), fake_br.len() as i64);

        // Spin up a local listener and send 4 requests over ONE single Keep-Alive TCP socket!
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let lid = web_listen(&format!("127.0.0.1:{port}"));
        assert!(lid > 0);
        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let cid = web_accept(lid, 2000);
                assert!(cid > 0);
                let _ = web_req_read(cid);
                let hdrs = web_req_field(cid, "headers", "");
                let _ = web_resp_asset(cid, &hdrs, asset);
                let _ = web_conn_close(cid);
            }
            let _ = web_listener_close(lid);
        });

        let mut sock = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let read_one = |s: &mut TcpStream| -> Vec<u8> {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let mut hdr_end = None;
            loop {
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if hdr_end.is_none()
                    && let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    hdr_end = Some(p);
                }
                if let Some(he) = hdr_end {
                    let h = String::from_utf8_lossy(&buf[..he]);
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
                    if buf.len() >= he + 4 + cl {
                        return buf;
                    }
                }
            }
        };

        // 1. Accept-Encoding: gzip, deflate, br -> Brotli wins!
        sock.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAccept-Encoding: gzip, deflate, br\r\n\r\n").unwrap();
        let r1 = String::from_utf8_lossy(&read_one(&mut sock)).into_owned();
        assert!(
            r1.contains("Content-Encoding: br")
                && r1.contains("Connection: keep-alive")
                && r1.ends_with("BR_BYTES_9"),
            "expected br:\n{r1}"
        );

        // 2. Accept-Encoding: gzip (on SAME TCP socket!) -> Gzip wins!
        sock.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAccept-Encoding: gzip\r\n\r\n").unwrap();
        let r2 = String::from_utf8_lossy(&read_one(&mut sock)).into_owned();
        assert!(
            r2.contains("Content-Encoding: gzip") && r2.ends_with("GZ_BYTES_123"),
            "expected gzip:\n{r2}"
        );

        // 3. No Accept-Encoding (on SAME TCP socket!) -> Identity raw!
        sock.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .unwrap();
        let r3 = String::from_utf8_lossy(&read_one(&mut sock)).into_owned();
        assert!(
            !r3.contains("Content-Encoding:")
                && r3.ends_with("Hello precompressed Tektite asset!</body></html>"),
            "expected raw:\n{r3}"
        );

        // 4. If-None-Match (on SAME TCP socket!) -> 304 Not Modified!
        sock.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nIf-None-Match: \"b3-deadbeef01020304\"\r\n\r\n").unwrap();
        let r4 = String::from_utf8_lossy(&read_one(&mut sock)).into_owned();
        assert!(r4.contains("304 Not Modified"), "expected 304:\n{r4}");

        srv.join().unwrap();
    }

    #[test]
    fn sse_hub_fanout_topic_isolation_and_backpressure_eviction() {
        let router = web_router_new();
        web_route(router, "GET", "/events", "events");
        let port = 29487u16;
        let lid = web_listen(&format!("127.0.0.1:{port}"));
        assert!(lid > 0);

        let srv = std::thread::spawn(move || {
            let mut accepted = 0usize;
            while accepted < 32 {
                let conn = web_accept_dispatch(lid, router, 3000);
                if conn <= 0 {
                    break;
                }
                let q = web_req_field(conn, "query", "topic");
                let ok = web_sse_subscribe(conn, &q);
                assert_eq!(ok, 1, "subscribe failed for {q}");
                web_conn_close(conn); // must be safe no-op after handoff
                accepted += 1;
            }
            web_listener_close(lid);
        });

        let connect_sse = |topic: &str| -> TcpStream {
            let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let req = format!("GET /events?topic={topic} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 256];
            while !head.windows(12).any(|w| w == b": connected\n") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0);
                head.extend_from_slice(&buf[..n]);
            }
            s
        };

        let topic_a = format!("test-alice-{port}");
        let topic_b = format!("test-bob-{port}");
        let topic_admin = format!("test-admin-{port}");
        let topic_slow = format!("test-slow-{port}");

        let mut alice_socks: Vec<TcpStream> = (0..15).map(|_| connect_sse(&topic_a)).collect();
        let mut bob_socks: Vec<TcpStream> = (0..15).map(|_| connect_sse(&topic_b)).collect();
        let mut admin_sock = connect_sse(&topic_admin);
        let slow_sock = connect_sse(&topic_slow);

        srv.join().unwrap();

        assert_eq!(web_hub_subscribers(&topic_a), 15);
        assert_eq!(web_hub_subscribers(&topic_b), 15);
        assert_eq!(web_hub_subscribers(&topic_admin), 1);
        assert_eq!(web_hub_subscribers(&topic_slow), 1);

        // Publish to alice + admin -> bob must NOT receive alice's payload!
        let n_a = web_hub_publish(&topic_a, "note", r#"{"owner":"alice","id":42}"#);
        let n_adm = web_hub_publish(&topic_admin, "note", r#"{"owner":"alice","id":42}"#);
        assert_eq!(n_a, 15);
        assert_eq!(n_adm, 1);

        for s in &mut alice_socks {
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).unwrap();
            let txt = String::from_utf8_lossy(&buf[..n]);
            assert!(
                txt.contains("event: note\ndata: {\"owner\":\"alice\",\"id\":42}\n\n"),
                "alice missing event: {txt}"
            );
        }
        {
            let mut buf = [0u8; 512];
            let n = admin_sock.read(&mut buf).unwrap();
            let txt = String::from_utf8_lossy(&buf[..n]);
            assert!(txt.contains("\"owner\":\"alice\""));
        }
        for s in &mut bob_socks {
            s.set_read_timeout(Some(Duration::from_millis(40))).unwrap();
            let mut buf = [0u8; 128];
            let r = s.read(&mut buf);
            assert!(r.is_err(), "cross-topic leak! bob received alice's event!");
        }

        // Backpressure eviction: slow_sock never reads; flood 8 KiB frames until kernel + 64 KiB hub queue fills.
        let chunk = "x".repeat(8192);
        let mut evicted = false;
        for _ in 0..512 {
            if web_hub_publish(&topic_slow, "flood", &chunk) == 0 {
                evicted = true;
                break;
            }
        }
        assert!(evicted, "slow consumer must be evicted on queue overflow");
        assert_eq!(web_hub_subscribers(&topic_slow), 0);

        // Healthy alice clients must still receive events immediately after slow consumer eviction!
        assert_eq!(web_hub_publish(&topic_a, "ping", "still-alive"), 15);
        for s in &mut alice_socks {
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("still-alive"));
        }
        drop(slow_sock);
        drop(alice_socks);
        drop(bob_socks);
        drop(admin_sock);
    }

    #[test]
    fn sse_hub_bridge_envelope_roundtrip_and_sanitization() {
        let enc = encode_bridge_envelope("r-abc123", "user:alice", "note", r#"{"a":1,"x":"y"}"#);
        let (o, t, e, d) = decode_bridge_envelope(&enc).expect("valid envelope");
        assert_eq!(o, "r-abc123");
        assert_eq!(t, "user:alice");
        assert_eq!(e, "note");
        assert_eq!(d, r#"{"a":1,"x":"y"}"#);
        let enc2 = encode_bridge_envelope("r-1", "user\x1falice", "ev\x1fname", "a\x1fb");
        let (_, t2, e2, d2) = decode_bridge_envelope(&enc2).expect("sanitized envelope");
        assert_eq!(t2, "useralice");
        assert_eq!(e2, "evname");
        assert_eq!(d2, "a\x1fb");
        assert!(decode_bridge_envelope("malformed").is_none());
    }

    #[test]
    fn web_route_static_auto_gzip_precompression_and_negotiation() {
        let router = web_router_new();
        let css = ".tk-panel { background: #16181f; border: 1px solid #262934; }\n".repeat(40);
        assert_eq!(
            web_route_static(
                router,
                "GET",
                "/ui.css",
                200,
                "text/css; charset=utf-8",
                "Cache-Control: public, max-age=3600\r\n",
                &css
            ),
            1
        );
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let listener = web_listen(&format!("127.0.0.1:{port}"));
        assert!(listener > 0);
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let _ = web_accept_dispatch(listener, router, 500);
            }
            let _ = web_listener_close(listener);
        });

        // 1. Accept-Encoding: gzip receives pre-baked RFC 1952 gzip bytes!
        let mut s1 = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        s1.write_all(
            b"GET /ui.css HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).unwrap();
        let split1 = resp1.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr1 = String::from_utf8_lossy(&resp1[..split1]);
        let body1 = &resp1[split1 + 4..];
        assert!(hdr1.contains("Content-Encoding: gzip"), "hdr:\n{hdr1}");
        assert!(hdr1.contains("Vary: Accept-Encoding"), "hdr:\n{hdr1}");
        assert!(body1.starts_with(&[0x1f, 0x8b, 0x08]), "not valid gzip");
        assert!(
            body1.len() < css.len() / 2,
            "expected >2x gzip compression: {} vs {}",
            body1.len(),
            css.len()
        );

        // 2. Accept-Encoding: identity receives raw CSS!
        let mut s2 = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        s2.write_all(
            b"GET /ui.css HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).unwrap();
        let split2 = resp2.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr2 = String::from_utf8_lossy(&resp2[..split2]);
        let body2 = &resp2[split2 + 4..];
        assert!(!hdr2.contains("Content-Encoding: gzip"), "hdr:\n{hdr2}");
        assert_eq!(body2, css.as_bytes());
        srv.join().unwrap();
    }
}
