//! Zero-dependency HTTP/1.1 server & client, RFC 3339 UTC clock, RFC 8259 JSON escaping,
//! and nested JSON / YAML / CSV -> flat numeric metric extraction for standalone static binaries.

#[cfg(feature = "web")]
use std::collections::VecDeque;
use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "web")]
use std::io::{self, Read, Write};
#[cfg(feature = "web")]
use std::net::{TcpListener, TcpStream};
#[cfg(feature = "web")]
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ============================================================================
// 1. RFC 3339 UTC Timestamp & Sleep (zero `chrono` dependency)
// ============================================================================

/// Current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[must_use]
pub fn utc_rfc3339_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian calendar).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as i64, d as i64)
}

/// Zero-alloc RFC 8259 JSON string escaper appending directly into `out`.
pub fn json_escape_append(s: &str, out: &mut String) {
    if !s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push_str(s);
        return;
    }
    use std::fmt::Write as _;
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// Escape a string for inclusion inside a JSON string literal (RFC 8259).
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    json_escape_append(s, &mut out);
    out
}

// ============================================================================
// 2. Zero-Dependency HTTP/1.1 Server + HTTP/1.1 GET Client
// ============================================================================

static NEXT_HTTP_ID: AtomicI64 = AtomicI64::new(1);

fn next_http_id() -> i64 {
    NEXT_HTTP_ID.fetch_add(1, Ordering::Relaxed)
}

#[cfg(feature = "web")]
pub use http_web_impl::*;

#[cfg(feature = "web")]
mod http_web_impl {
    use super::*;

    pub struct HttpRequestHandle {
        pub stream: TcpStream,
        pub method: String,
        pub uri: String,
        pub headers_json: String,
        pub body: String,
    }

    static HTTP_SERVERS: OnceLock<Mutex<BTreeMap<i64, (TcpListener, u16)>>> = OnceLock::new();
    static HTTP_REQS: OnceLock<Mutex<BTreeMap<i64, HttpRequestHandle>>> = OnceLock::new();

    fn http_servers() -> &'static Mutex<BTreeMap<i64, (TcpListener, u16)>> {
        HTTP_SERVERS.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    fn http_reqs() -> &'static Mutex<BTreeMap<i64, HttpRequestHandle>> {
        HTTP_REQS.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    pub fn http_listen(addr: &str, port: u16) -> io::Result<i64> {
        let _ = crate::linux_sys::install_signals();
        let bind_addr = format!("{addr}:{port}");
        let listener = TcpListener::bind(&bind_addr)?;
        let _ = listener.set_nonblocking(true);
        let actual_port = listener.local_addr()?.port();
        let id = next_http_id();
        if let Ok(mut tbl) = http_servers().lock() {
            tbl.insert(id, (listener, actual_port));
        }
        Ok(id)
    }

    #[must_use]
    pub fn http_port(srv_id: i64) -> i64 {
        http_servers()
            .lock()
            .ok()
            .and_then(|t| t.get(&srv_id).map(|(_, p)| i64::from(*p)))
            .unwrap_or(-1)
    }

    pub fn http_close(srv_id: i64) -> bool {
        http_servers()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&srv_id).is_some())
    }

    /// Accept one HTTP/1.1 connection using signal-aware `poll(2)` so `SIGINT`/`SIGTERM`
    /// causes clean graceful exit (`ErrorKind::Interrupted`).
    pub fn http_accept(srv_id: i64) -> io::Result<i64> {
        let listener = {
            let tbl = http_servers()
                .lock()
                .map_err(|_| io::Error::other("lock poisoned"))?;
            let (l, _) = tbl
                .get(&srv_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown server"))?;
            l.try_clone()?
        };
        let stream = loop {
            if crate::linux_sys::shutdown_requested() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "shutdown signal received",
                ));
            }
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        let _ = crate::linux_sys::poll_fd(i64::from(listener.as_raw_fd()), 50);
                    }
                    #[cfg(not(unix))]
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => return Err(e),
            }
        };
        parse_incoming_http_stream(stream)
    }

    fn parse_incoming_http_stream(mut stream: TcpStream) -> io::Result<i64> {
        use crate::app_platform_core::{
            ChunkDecode, HttpBodyMode, decode_chunked_body, validate_http_head_mode,
        };
        const MAX_HDR: usize = 64 * 1024;
        const MAX_BODY: usize = 24 * 1024 * 1024;

        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let mut raw = Vec::with_capacity(2048);
        let mut tmp = [0u8; 16384];
        let mut hdr_end: Option<usize> = None;
        while hdr_end.is_none() {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty request",
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
            if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                hdr_end = Some(p);
            } else if raw.len() > MAX_HDR {
                let _ = stream.write_all(
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "headers exceed 64 KiB",
                ));
            }
        }
        let he = hdr_end.unwrap();
        let (method, uri, body_mode) = match validate_http_head_mode(&raw[..he]) {
            Ok((m, u, mode, _)) => (m.to_string(), u.to_string(), mode),
            Err((code, reason)) => {
                let err = format!(
                    "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reason}",
                    reason.len()
                );
                let _ = stream.write_all(err.as_bytes());
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
        };

        let head_str = std::str::from_utf8(&raw[..he]).unwrap_or("");
        let mut hdr_pairs = Vec::new();
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                hdr_pairs.push(format!(
                    "\"{}\":\"{}\"",
                    json_escape(&k.trim().to_ascii_lowercase()),
                    json_escape(v.trim())
                ));
            }
        }
        let headers_json = format!("{{{}}}", hdr_pairs.join(","));

        let body = match body_mode {
            HttpBodyMode::Fixed(cl) => {
                let need = he + 4 + cl;
                while raw.len() < need {
                    let n = stream.read(&mut tmp)?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated body",
                        ));
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if raw.len() > MAX_HDR + MAX_BODY + 4 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
                    }
                }
                String::from_utf8_lossy(&raw[he + 4..need]).into_owned()
            }
            HttpBodyMode::Chunked => loop {
                match decode_chunked_body(&raw[he + 4..]) {
                    ChunkDecode::Complete { body, .. } => {
                        break String::from_utf8_lossy(&body).into_owned();
                    }
                    ChunkDecode::Error(_, reason) => {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                    }
                    ChunkDecode::Incomplete => {
                        let n = stream.read(&mut tmp)?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated chunked body",
                            ));
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if raw.len() > MAX_HDR + MAX_BODY + 4 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "body too large",
                            ));
                        }
                    }
                }
            },
        };

        let rid = next_http_id();
        if let Ok(mut tbl) = http_reqs().lock() {
            tbl.insert(
                rid,
                HttpRequestHandle {
                    stream,
                    method,
                    uri,
                    headers_json,
                    body,
                },
            );
        }
        Ok(rid)
    }

    #[must_use]
    pub fn http_req_field(rid: i64, which: &str) -> String {
        http_reqs()
            .lock()
            .ok()
            .and_then(|t| {
                let r = t.get(&rid)?;
                Some(match which {
                    "method" => r.method.clone(),
                    "uri" => r.uri.clone(),
                    "headers" => r.headers_json.clone(),
                    "body" => r.body.clone(),
                    _ => String::new(),
                })
            })
            .unwrap_or_default()
    }

    /// Write a complete HTTP/1.1 response and drop the request handle.
    pub fn http_respond(
        rid: i64,
        status: u16,
        content_type: &str,
        extra_headers_csv: &str,
        body: &str,
    ) -> io::Result<()> {
        let req = http_reqs()
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?
            .remove(&rid)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown request"))?;
        let reason = match status {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            301 => "Moved Permanently",
            302 => "Found",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "OK",
        };
        let clean_ct: String = content_type
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .collect();
        let mut resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {clean_ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for pair in extra_headers_csv.split(',') {
            if let Some((k, v)) = pair.split_once(':') {
                let kt: String = k
                    .trim()
                    .chars()
                    .filter(|&c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    .collect();
                let vt: String = v
                    .trim()
                    .chars()
                    .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                if !kt.is_empty() {
                    resp.push_str(&format!("{kt}: {vt}\r\n"));
                }
            }
        }
        resp.push_str("\r\n");
        resp.push_str(body);
        let mut stream = req.stream;
        stream.write_all(resp.as_bytes())?;
        stream.flush()?;
        Ok(())
    }

    /// Serve HTTP/1.1 connections concurrently across `workers` OS threads, invoking the compiled
    /// Tektite callback `handler(req_id: i64) -> i64` on each accepted connection.
    /// Drains cleanly and returns `0` on `SIGINT`/`SIGTERM` or once `max_reqs` requests finish.
    ///
    /// # Safety
    /// `handler_fn_ptr` must be a valid `extern "C" fn(i64) -> i64` pointer.
    pub unsafe fn http_serve_concurrent(
        srv_id: i64,
        workers: usize,
        max_reqs: i64,
        handler_fn_ptr: usize,
    ) -> io::Result<i64> {
        if handler_fn_ptr == 0
            || !crate::is_registered_callback(handler_fn_ptr, crate::CB_SIG_I64_I64)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unregistered or wrong-signature HTTP handler callback",
            ));
        }
        let listener = {
            let tbl = http_servers()
                .lock()
                .map_err(|_| io::Error::other("lock poisoned"))?;
            let (l, _) = tbl
                .get(&srv_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown server"))?;
            l.try_clone()?
        };
        let _ = crate::linux_sys::install_signals();

        type ConnQueue = Arc<(Mutex<(VecDeque<TcpStream>, bool)>, Condvar)>;
        let n_workers = workers.clamp(1, 64);
        let queue: ConnQueue = Arc::new((Mutex::new((VecDeque::new(), false)), Condvar::new()));

        let mut handles = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let q = Arc::clone(&queue);
            handles.push(std::thread::spawn(move || {
                // SAFETY: Caller guarantees `handler_fn_ptr` is a valid `extern "C" fn(i64) -> i64`.
                let cb: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(handler_fn_ptr) };
                loop {
                    let stream = {
                        let Ok(mut g) = q.0.lock() else {
                            return;
                        };
                        while g.0.is_empty() && !g.1 {
                            let Ok(ng) = q.1.wait(g) else {
                                return;
                            };
                            g = ng;
                        }
                        if let Some(s) = g.0.pop_front() {
                            s
                        } else {
                            return;
                        }
                    };
                    if let Ok(rid) = parse_incoming_http_stream(stream) {
                        let _ = cb(rid);
                        // Prevent handle/socket leaks if a handler returns without calling `http_respond`
                        if let Ok(mut tbl) = http_reqs().lock() {
                            tbl.remove(&rid);
                        }
                    }
                }
            }));
        }

        let mut accepted: i64 = 0;
        while max_reqs == 0 || accepted < max_reqs {
            if crate::linux_sys::shutdown_requested() {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted += 1;
                    if let Ok(mut g) = queue.0.lock()
                        && g.0.len() < 4096
                    {
                        g.0.push_back(stream);
                        queue.1.notify_one();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        let _ = crate::linux_sys::poll_fd(i64::from(listener.as_raw_fd()), 50);
                    }
                    #[cfg(not(unix))]
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }

        // Signal workers to drain queued requests and exit cleanly.
        if let Ok(mut g) = queue.0.lock() {
            g.1 = true;
            queue.1.notify_all();
        }
        for h in handles {
            let _ = h.join();
        }
        Ok(accepted)
    }
} // mod http_web_impl

// ---------- Background Periodic Timer Thread ----------

struct BgTimerHandle {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

static BG_TIMERS: OnceLock<Mutex<BTreeMap<i64, BgTimerHandle>>> = OnceLock::new();

fn bg_timers() -> &'static Mutex<BTreeMap<i64, BgTimerHandle>> {
    BG_TIMERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Start a real background OS thread that executes `cb() -> i64` immediately and then
/// every `interval_ms` milliseconds until `bg_interval_stop(id)` or `SIGINT`/`SIGTERM`.
///
/// # Safety
/// `cb_fn_ptr` must be a valid `extern "C" fn() -> i64` pointer.
pub unsafe fn bg_interval_start(interval_ms: i64, cb_fn_ptr: usize) -> i64 {
    if cb_fn_ptr == 0 || !crate::is_registered_callback(cb_fn_ptr, crate::CB_SIG_VOID_I64) {
        return -1;
    }
    let period_ms = interval_ms.max(10) as u64;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let join = std::thread::spawn(move || {
        // SAFETY: Caller guarantees `cb_fn_ptr` is a valid `extern "C" fn() -> i64`.
        let cb: extern "C" fn() -> i64 = unsafe { std::mem::transmute(cb_fn_ptr) };
        loop {
            if stop_bg.load(Ordering::SeqCst) || crate::linux_sys::shutdown_requested() {
                break;
            }
            let _ = cb();
            let mut slept = 0u64;
            while slept < period_ms {
                if stop_bg.load(Ordering::SeqCst) || crate::linux_sys::shutdown_requested() {
                    return;
                }
                let slice = (period_ms - slept).min(50);
                std::thread::sleep(Duration::from_millis(slice));
                slept += slice;
            }
        }
    });
    let id = next_http_id();
    if let Ok(mut tbl) = bg_timers().lock() {
        tbl.insert(
            id,
            BgTimerHandle {
                stop,
                join: Some(join),
            },
        );
    }
    id
}

pub fn bg_interval_stop(id: i64) -> i64 {
    let handle = bg_timers().lock().ok().and_then(|mut t| t.remove(&id));
    if let Some(mut h) = handle {
        h.stop.store(true, Ordering::SeqCst);
        if let Some(j) = h.join.take() {
            let _ = j.join();
        }
        return 1;
    }
    0
}

// ---------- Thread-Safe String-Keyed Map (`StrMap`, Per-Map FNV-1a HashMap) & `SharedStr` ----------

#[derive(Default, Clone)]
struct FnvHasher(u64);

impl std::hash::Hasher for FnvHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 {
            0xcbf2_9ce4_8422_2325u64
        } else {
            self.0
        };
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.0 = h;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

#[derive(Default, Clone)]
struct FnvBuildHasher;

impl std::hash::BuildHasher for FnvBuildHasher {
    type Hasher = FnvHasher;
    #[inline]
    fn build_hasher(&self) -> FnvHasher {
        FnvHasher(0xcbf2_9ce4_8422_2325)
    }
}

type SmapHashMap = HashMap<String, String, FnvBuildHasher>;
type SmapInner = Arc<RwLock<SmapHashMap>>;
type SmapHandleCache = (u64, HashMap<i64, SmapInner, FnvBuildHasher>);

static SMAP_TBL: OnceLock<RwLock<HashMap<i64, SmapInner, FnvBuildHasher>>> = OnceLock::new();
static SMAP_FREE_GEN: AtomicU64 = AtomicU64::new(1);
static SMAP_NAMES: OnceLock<Mutex<BTreeMap<String, i64>>> = OnceLock::new();
static SHARED_STR_TBL: OnceLock<Mutex<BTreeMap<i64, Arc<RwLock<String>>>>> = OnceLock::new();

thread_local! {
    static TL_SMAP_CACHE: std::cell::RefCell<SmapHandleCache> =
        const { std::cell::RefCell::new((0, HashMap::with_hasher(FnvBuildHasher))) };
}

fn smap_tbl() -> &'static RwLock<HashMap<i64, SmapInner, FnvBuildHasher>> {
    SMAP_TBL.get_or_init(|| RwLock::new(HashMap::with_hasher(FnvBuildHasher)))
}

#[inline]
fn smap_with_entry<R>(id: i64, f: impl FnOnce(&RwLock<SmapHashMap>) -> R) -> Option<R> {
    let gen_now = SMAP_FREE_GEN.load(Ordering::Acquire);
    let mut f_opt = Some(f);
    let hit = TL_SMAP_CACHE.with(|cell| {
        let cache = cell.borrow();
        if cache.0 == gen_now {
            cache
                .1
                .get(&id)
                .and_then(|arc| f_opt.take().map(|cb| cb(arc.as_ref())))
        } else {
            None
        }
    });
    if hit.is_some() {
        return hit;
    }
    let loaded = smap_tbl().read().ok().and_then(|t| {
        let g = SMAP_FREE_GEN.load(Ordering::Acquire);
        t.get(&id).map(|arc| (g, Arc::clone(arc)))
    })?;
    let res = f_opt.take()?(loaded.1.as_ref());
    TL_SMAP_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.0 != loaded.0 {
            cache.1.clear();
            cache.0 = loaded.0;
        }
        if cache.1.len() < 64 {
            cache.1.insert(id, loaded.1);
        }
    });
    Some(res)
}

#[inline]
fn smap_with_fast<R>(id: i64, mut f: impl FnMut(&SmapHashMap) -> R) -> Option<R> {
    smap_with_entry(id, |rw| rw.read().ok().map(|m| f(&m))).flatten()
}

fn smap_names() -> &'static Mutex<BTreeMap<String, i64>> {
    SMAP_NAMES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn shared_str_tbl() -> &'static Mutex<BTreeMap<i64, Arc<RwLock<String>>>> {
    SHARED_STR_TBL.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn smap_new() -> i64 {
    let id = next_http_id();
    if let Ok(mut t) = smap_tbl().write() {
        t.insert(
            id,
            Arc::new(RwLock::new(HashMap::with_hasher(FnvBuildHasher))),
        );
    }
    id
}

/// Get or create a process-global thread-safe `StrMap` by name (shared across worker & timer threads).
pub fn smap_named(name: String) -> i64 {
    let Ok(mut names) = smap_names().lock() else {
        return -1;
    };
    if let Some(&id) = names.get(&name) {
        return id;
    }
    let id = smap_new();
    names.insert(name, id);
    id
}

pub fn smap_set(id: i64, key: String, val: String) -> i64 {
    smap_with_entry(id, |rw| {
        if let Ok(mut m) = rw.write() {
            if let Some(existing) = m.get_mut(&key) {
                existing.clear();
                existing.push_str(&val);
            } else {
                m.insert(key, val);
            }
            return m.len() as i64;
        }
        -1
    })
    .unwrap_or(-1)
}

pub fn smap_set_ref(id: i64, key: &str, val: &str) -> i64 {
    smap_with_entry(id, |rw| {
        if let Ok(mut m) = rw.write() {
            if let Some(existing) = m.get_mut(key) {
                existing.clear();
                existing.push_str(val);
            } else {
                m.insert(key.to_string(), val.to_string());
            }
            return m.len() as i64;
        }
        -1
    })
    .unwrap_or(-1)
}

pub fn smap_inc(id: i64, key: String, delta: i64) -> i64 {
    smap_with_entry(id, |rw| {
        if let Ok(mut m) = rw.write() {
            let cur = m.get(&key).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            let next = cur.saturating_add(delta);
            if let Some(existing) = m.get_mut(&key) {
                existing.clear();
                use std::fmt::Write as _;
                let _ = write!(existing, "{next}");
            } else {
                m.insert(key, next.to_string());
            }
            return next;
        }
        -1
    })
    .unwrap_or(-1)
}

pub fn smap_get_into(id: i64, key: &str, out: &mut String) {
    out.clear();
    let _ = smap_with_fast(id, |m| {
        if let Some(v) = m.get(key) {
            out.push_str(v);
        }
    });
}

#[must_use]
pub fn smap_get(id: i64, key: &str) -> String {
    let mut out = String::new();
    smap_get_into(id, key, &mut out);
    out
}

#[must_use]
pub fn smap_get_i64(id: i64, key: &str) -> i64 {
    smap_with_fast(id, |m| {
        m.get(key).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0)
    })
    .unwrap_or(0)
}

#[must_use]
pub fn smap_has(id: i64, key: &str) -> i64 {
    i64::from(smap_with_fast(id, |m| m.contains_key(key)).unwrap_or(false))
}

pub fn smap_del(id: i64, key: &str) -> i64 {
    smap_with_entry(id, |rw| {
        if let Ok(mut m) = rw.write() {
            return i64::from(m.remove(key).is_some());
        }
        0
    })
    .unwrap_or(0)
}

#[must_use]
pub fn smap_len(id: i64) -> i64 {
    smap_with_fast(id, |m| m.len() as i64).unwrap_or(0)
}

#[must_use]
pub fn smap_key_at(id: i64, idx: i64) -> String {
    if idx < 0 {
        return String::new();
    }
    smap_with_fast(id, |m| {
        let mut keys: Vec<&str> = m.keys().map(String::as_str).collect();
        keys.sort_unstable();
        keys.get(idx as usize).map(|s| (*s).to_string())
    })
    .flatten()
    .unwrap_or_default()
}

#[must_use]
pub fn smap_val_at(id: i64, idx: i64) -> String {
    if idx < 0 {
        return String::new();
    }
    smap_with_fast(id, |m| {
        let mut pairs: Vec<(&str, &str)> =
            m.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
        pairs.get(idx as usize).map(|(_, v)| (*v).to_string())
    })
    .flatten()
    .unwrap_or_default()
}

#[must_use]
pub fn smap_val_i64_at(id: i64, idx: i64) -> i64 {
    smap_val_at(id, idx).parse::<i64>().unwrap_or(0)
}

pub fn smap_free(id: i64) -> i64 {
    if let Ok(mut t) = smap_tbl().write()
        && t.remove(&id).is_some()
    {
        SMAP_FREE_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

pub fn shared_str_new(init: String) -> i64 {
    let id = next_http_id();
    if let Ok(mut t) = shared_str_tbl().lock() {
        t.insert(id, Arc::new(RwLock::new(init)));
    }
    id
}

pub fn shared_str_set(id: i64, val: String) -> i64 {
    let slot = shared_str_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).cloned());
    if let Some(rw) = slot
        && let Ok(mut g) = rw.write()
    {
        *g = val;
        return 1;
    }
    0
}

#[must_use]
pub fn shared_str_get(id: i64) -> String {
    let slot = shared_str_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).cloned());
    slot.and_then(|rw| rw.read().ok().map(|g| g.clone()))
        .unwrap_or_default()
}

/// General-purpose slim static HTTP/1.1 client supporting any HTTP method (`GET`, `POST`, `PUT`,
/// `PATCH`, `DELETE`, `HEAD`), custom request headers (CRLF/NUL-injection-guarded), request body,
/// chunked response decoding, 16 MiB OOM cap, and pure-Rust `https://` via `rustls` + `ring` +
/// `webpki-root-certs` when built with `--features tls`.
///
/// Returns `(status_code, content_type_hint, body)`.
#[cfg(feature = "web")]
pub type HttpDetailedResp = (u16, String, Vec<(String, String)>, String);

#[cfg(feature = "web")]
pub fn http_request_detailed(
    method: &str,
    url: &str,
    extra_headers: &str,
    body: &str,
) -> io::Result<HttpDetailedResp> {
    http_request_detailed_bytes(method, url, extra_headers, body.as_bytes())
}

#[cfg(feature = "web")]
pub fn http_request_detailed_bytes(
    method: &str,
    url: &str,
    extra_headers: &str,
    body: &[u8],
) -> io::Result<HttpDetailedResp> {
    let has_ctrl = |s: &str| s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
    if method.is_empty()
        || method.len() > 16
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || has_ctrl(url)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP method or URL",
        ));
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected http:// or https:// URL",
        ));
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if host_port.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty host in URL",
        ));
    }
    let host_only = host_port.split(':').next().unwrap_or(host_port);
    let default_port = if is_https { 443 } else { 80 };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{default_port}")
    };

    // Sanitize caller-provided `extra_headers` (`Key: Val\r\n` or `Key: Val\n`):
    // block bare CR/LF injection inside names/values and skip conflicting Host/Content-Length/Connection.
    let mut hdr_block = String::new();
    for raw_line in extra_headers.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid control character in header",
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "malformed HTTP header line",
            ));
        };
        let k = k.trim();
        let v = v.trim();
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP header name",
            ));
        }
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        hdr_block.push_str(k);
        hdr_block.push_str(": ");
        hdr_block.push_str(v);
        hdr_block.push_str("\r\n");
    }

    let cl_hdr = if !body.is_empty()
        || matches!(
            method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        ) {
        format!("Content-Length: {}\r\n", body.len())
    } else {
        String::new()
    };
    const MAX_RESP_BYTES: usize = 16 * 1024 * 1024;
    if is_https {
        let req_head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: tektite-http/0.1\r\nAccept: */*\r\n{cl_hdr}{hdr_block}Connection: close\r\n\r\n"
        );
        let stream = TcpStream::connect(&addr)?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let mut raw: Vec<u8> = Vec::new();
        #[cfg(feature = "tls")]
        {
            let cfg = cached_http_tls_config()?;
            let server_name = rustls_pki_types::ServerName::try_from(host_only.to_string())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let conn = rustls::ClientConnection::new(cfg, server_name)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            tls_stream.write_all(req_head.as_bytes())?;
            if !body.is_empty() {
                tls_stream.write_all(body)?;
            }
            tls_stream.flush()?;
            let _ = tls_stream.take(MAX_RESP_BYTES as u64).read_to_end(&mut raw);
            let text = String::from_utf8_lossy(&raw);
            let (head, body_raw) = text
                .split_once("\r\n\r\n")
                .or_else(|| text.split_once("\n\n"))
                .unwrap_or(("", text.as_ref()));
            return Ok(parse_http_client_response_parts(head, body_raw, false));
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (host_only, req_head, body, &stream, &mut raw);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "https:// requires tektite-runtime-core built with `--features tls`",
            ));
        }
    }

    // Plain HTTP: reuse persistent HTTP/1.1 keep-alive connections via a thread-local pool
    // (max 8 idle sockets, 30s TTL) with automatic single retry on stale-socket EOF.
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: tektite-http/0.1\r\nAccept: */*\r\n{cl_hdr}{hdr_block}Connection: keep-alive\r\n\r\n"
    );
    let is_head = method.eq_ignore_ascii_case("HEAD");
    thread_local! {
        static TL_HTTP_CLIENT_POOL: std::cell::RefCell<Vec<(String, TcpStream, std::time::Instant)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    let pop_pooled = |key: &str| -> Option<TcpStream> {
        TL_HTTP_CLIENT_POOL.with(|cell| {
            let mut pool = cell.borrow_mut();
            let now = std::time::Instant::now();
            pool.retain(|(_, _, ts)| now.duration_since(*ts) < Duration::from_secs(30));
            pool.iter()
                .rposition(|(k, _, _)| k == key)
                .map(|pos| pool.swap_remove(pos).1)
        })
    };
    let put_pooled = |key: String, s: TcpStream| {
        TL_HTTP_CLIENT_POOL.with(|cell| {
            let mut pool = cell.borrow_mut();
            if pool.len() >= 8 {
                pool.remove(0);
            }
            pool.push((key, s, std::time::Instant::now()));
        });
    };

    for attempt in 0..2 {
        let (mut stream, from_pool) = match pop_pooled(&addr) {
            Some(s) => (s, true),
            None => {
                let s = TcpStream::connect(&addr)?;
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
                (s, false)
            }
        };
        let write_res = stream.write_all(req_head.as_bytes()).and_then(|()| {
            if !body.is_empty() {
                stream.write_all(body)?;
            }
            stream.flush()
        });
        if let Err(e) = write_res {
            if from_pool && attempt == 0 {
                continue;
            }
            return Err(e);
        }
        match read_http1_client_response(&mut stream, is_head, MAX_RESP_BYTES) {
            Ok((head_bytes, body_bytes, already_dechunked, keep_alive)) => {
                if keep_alive {
                    put_pooled(addr, stream);
                }
                let head = String::from_utf8_lossy(&head_bytes);
                let body_raw = String::from_utf8_lossy(&body_bytes);
                return Ok(parse_http_client_response_parts(
                    &head,
                    &body_raw,
                    already_dechunked,
                ));
            }
            Err(_) if from_pool && attempt == 0 => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "http client read failed",
    ))
}

#[cfg(all(feature = "web", feature = "tls"))]
fn cached_http_tls_config() -> io::Result<Arc<rustls::ClientConfig>> {
    // Respect per-call `TEKTITE_TLS_CA_FILE` overrides when set (e.g. local self-signed tests)
    if let Ok(ca_path) = std::env::var("TEKTITE_TLS_CA_FILE")
        && !ca_path.is_empty()
    {
        let mut roots = rustls::RootCertStore::empty();
        let _ = roots
            .add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        if let Ok(ca_bytes) = std::fs::read(&ca_path) {
            use rustls_pki_types::pem::PemObject as _;
            for cert in rustls_pki_types::CertificateDer::pem_slice_iter(&ca_bytes).flatten() {
                let _ = roots.add(cert);
            }
        }
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }
    static DEFAULT_TLS_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let res = DEFAULT_TLS_CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        let _ = roots
            .add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
            .map_err(|e| e.to_string())
    });
    res.as_ref()
        .map(Arc::clone)
        .map_err(|e| io::Error::other(e.clone()))
}

#[cfg(feature = "web")]
fn parse_http_client_response_parts(
    head: &str,
    body_raw: &str,
    already_dechunked: bool,
) -> (u16, String, Vec<(String, String)>, String) {
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut fmt = String::new();
    let mut is_chunked = false;
    let mut resp_headers: Vec<(String, String)> = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if !kt.is_empty() {
                resp_headers.push((kt.to_ascii_lowercase(), vt.to_string()));
            }
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with("content-type:") {
            if low.contains("json") {
                fmt = "json".to_string();
            } else if low.contains("yaml") || low.contains("yml") {
                fmt = "yaml".to_string();
            } else if low.contains("csv") {
                fmt = "csv".to_string();
            }
        } else if low.starts_with("transfer-encoding:") && low.contains("chunked") {
            is_chunked = true;
        }
    }
    let body_out = if is_chunked && !already_dechunked {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_string()
    };
    (status, fmt, resp_headers, body_out)
}

#[cfg(feature = "web")]
fn read_http1_client_response(
    stream: &mut TcpStream,
    is_head: bool,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, Vec<u8>, bool, bool)> {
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http response headers too large",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof before response headers",
                ));
            }
            head_end = buf.len();
            sep_len = 0;
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let head_bytes = buf[..head_end].to_vec();
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("");
    let is_http10 = status_line.starts_with("HTTP/1.0");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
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
    let mut body = buf[head_end + sep_len..].to_vec();
    if is_head || status == 204 || status == 304 || (100..200).contains(&status) {
        let can_ka = !conn_close && (!is_http10 || conn_keep_alive) && body.is_empty();
        return Ok((head_bytes, Vec::new(), true, can_ka));
    }
    if is_chunked {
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
                    return Ok((head_bytes, decoded, true, false));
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
        return Ok((head_bytes, decoded, true, can_ka));
    }
    if let Some(cl) = content_len {
        if body.len() < cl {
            body.reserve(cl - body.len());
            while body.len() < cl {
                let want = (cl - body.len()).min(tmp.len());
                let n = stream.read(&mut tmp[..want])?;
                if n == 0 {
                    return Ok((head_bytes, body, false, false));
                }
                body.extend_from_slice(&tmp[..n]);
            }
        }
        let exact = body.len() == cl;
        if body.len() > cl {
            body.truncate(cl);
        }
        let can_ka = exact && !conn_close && (!is_http10 || conn_keep_alive);
        return Ok((head_bytes, body, false, can_ka));
    }
    let rem_cap = max_bytes.saturating_sub(body.len()) as u64;
    let _ = stream.take(rem_cap).read_to_end(&mut body);
    Ok((head_bytes, body, false, false))
}

#[cfg(feature = "web")]
pub struct HttpClientResponse {
    pub status: i64,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[cfg(feature = "web")]
static HTTP_CLIENT_RESPS: OnceLock<Mutex<BTreeMap<i64, HttpClientResponse>>> = OnceLock::new();

#[cfg(feature = "web")]
fn http_client_resps() -> &'static Mutex<BTreeMap<i64, HttpClientResponse>> {
    HTTP_CLIENT_RESPS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(feature = "web")]
pub fn http_client_fetch_bytes(method: &str, url: &str, extra_headers: &str, body: &[u8]) -> i64 {
    let resp = match http_request_detailed_bytes(method, url, extra_headers, body) {
        Ok((st, _fmt, headers, b)) => HttpClientResponse {
            status: i64::from(st),
            headers,
            body: b,
        },
        Err(e) => HttpClientResponse {
            status: 0,
            headers: Vec::new(),
            body: e.to_string(),
        },
    };
    let id = next_http_id();
    if let Ok(mut tbl) = http_client_resps().lock() {
        tbl.insert(id, resp);
    }
    id
}

#[cfg(feature = "web")]
pub fn http_client_fetch(method: &str, url: &str, extra_headers: &str, body: &str) -> i64 {
    http_client_fetch_bytes(method, url, extra_headers, body.as_bytes())
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_resp_status(id: i64) -> i64 {
    http_client_resps()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|r| r.status))
        .unwrap_or(0)
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_resp_headers_json(id: i64) -> String {
    let Ok(tbl) = http_client_resps().lock() else {
        return "{}".to_string();
    };
    let Some(r) = tbl.get(&id) else {
        return "{}".to_string();
    };
    let mut out = String::from("{");
    for (i, (k, v)) in r.headers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        json_escape_append(k, &mut out);
        out.push_str("\":\"");
        json_escape_append(v, &mut out);
        out.push('"');
    }
    out.push('}');
    out
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_resp_header(id: i64, name: &str) -> String {
    let Ok(tbl) = http_client_resps().lock() else {
        return String::new();
    };
    let Some(r) = tbl.get(&id) else {
        return String::new();
    };
    let needle = name.trim().to_ascii_lowercase();
    for (k, v) in &r.headers {
        if *k == needle {
            return v.clone();
        }
    }
    String::new()
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_resp_body(id: i64) -> String {
    http_client_resps()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|r| r.body.clone()))
        .unwrap_or_default()
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_resp_free(id: i64) -> i64 {
    i64::from(
        http_client_resps()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[cfg(feature = "web")]
enum HttpStreamTransport {
    Plain(std::io::BufReader<TcpStream>),
    #[cfg(feature = "tls")]
    Tls(Box<std::io::BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>>),
}

#[cfg(feature = "web")]
impl HttpStreamTransport {
    fn read_line_bytes(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        use std::io::BufRead as _;
        out.clear();
        match self {
            Self::Plain(r) => r.read_until(b'\n', out),
            #[cfg(feature = "tls")]
            Self::Tls(r) => r.read_until(b'\n', out),
        }
    }

    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Plain(r) => r.read_exact(buf),
            #[cfg(feature = "tls")]
            Self::Tls(r) => r.read_exact(buf),
        }
    }
}

#[cfg(feature = "web")]
struct HttpStreamConn {
    status: i64,
    chunked: bool,
    eof: bool,
    chunk_buf: Vec<u8>,
    chunk_pos: usize,
    transport: HttpStreamTransport,
}

#[cfg(feature = "web")]
impl HttpStreamConn {
    /// Read next `\n`-terminated decoded body line (stripping trailing `\r\n`), returning `None` on EOF.
    fn next_body_line(&mut self) -> Option<String> {
        if self.eof {
            return None;
        }
        if !self.chunked {
            let mut raw: Vec<u8> = Vec::new();
            match self.transport.read_line_bytes(&mut raw) {
                Ok(0) | Err(_) => {
                    self.eof = true;
                    return None;
                }
                Ok(_) => {
                    while matches!(raw.last(), Some(b'\n' | b'\r')) {
                        raw.pop();
                    }
                    return Some(String::from_utf8_lossy(&raw).into_owned());
                }
            }
        }
        // Chunked transfer-encoding streaming line decoder
        loop {
            if let Some(nl_rel) = self.chunk_buf[self.chunk_pos..]
                .iter()
                .position(|&b| b == b'\n')
            {
                let start = self.chunk_pos;
                let end = start + nl_rel;
                self.chunk_pos = end + 1;
                let mut slice = &self.chunk_buf[start..end];
                if slice.ends_with(b"\r") {
                    slice = &slice[..slice.len() - 1];
                }
                let line = String::from_utf8_lossy(slice).into_owned();
                if self.chunk_pos >= self.chunk_buf.len() {
                    self.chunk_buf.clear();
                    self.chunk_pos = 0;
                } else if self.chunk_pos > 4096 {
                    self.chunk_buf.drain(..self.chunk_pos);
                    self.chunk_pos = 0;
                }
                return Some(line);
            }
            // Need another HTTP chunk
            let mut size_line = Vec::new();
            match self.transport.read_line_bytes(&mut size_line) {
                Ok(0) | Err(_) => {
                    self.eof = true;
                    if self.chunk_pos < self.chunk_buf.len() {
                        let rem = String::from_utf8_lossy(&self.chunk_buf[self.chunk_pos..])
                            .trim_end_matches(['\r', '\n'])
                            .to_string();
                        self.chunk_buf.clear();
                        self.chunk_pos = 0;
                        return Some(rem);
                    }
                    return None;
                }
                Ok(_) => {
                    let s = String::from_utf8_lossy(&size_line);
                    let hex = s.trim().split(';').next().unwrap_or("").trim();
                    if hex.is_empty() {
                        continue;
                    }
                    let Ok(sz) = usize::from_str_radix(hex, 16) else {
                        self.eof = true;
                        return None;
                    };
                    if sz == 0 {
                        self.eof = true;
                        if self.chunk_pos < self.chunk_buf.len() {
                            let rem = String::from_utf8_lossy(&self.chunk_buf[self.chunk_pos..])
                                .trim_end_matches(['\r', '\n'])
                                .to_string();
                            self.chunk_buf.clear();
                            self.chunk_pos = 0;
                            return Some(rem);
                        }
                        return None;
                    }
                    if sz > 16 * 1024 * 1024 {
                        self.eof = true;
                        return None;
                    }
                    let old_len = self.chunk_buf.len();
                    self.chunk_buf.resize(old_len + sz, 0);
                    if self
                        .transport
                        .read_exact_bytes(&mut self.chunk_buf[old_len..])
                        .is_err()
                    {
                        self.eof = true;
                        return None;
                    }
                    // Consume trailing CRLF after chunk payload
                    let mut crlf = [0u8; 2];
                    let _ = self.transport.read_exact_bytes(&mut crlf);
                }
            }
        }
    }
}

#[cfg(feature = "web")]
fn http_stream_table() -> &'static Mutex<HashMap<i64, HttpStreamConn>> {
    static TBL: OnceLock<Mutex<HashMap<i64, HttpStreamConn>>> = OnceLock::new();
    TBL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Open a streaming HTTP/1.1 or HTTPS request (for SSE LLM token streams like OpenAI/LiteLLM/llama-server).
/// Returns handle `> 0` on success (inspect `http_stream_status(h)`), or `-1` on transport/URL error.
#[cfg(feature = "web")]
#[must_use]
pub fn http_stream_open(
    method: &str,
    url: &str,
    extra_headers: &str,
    body: &str,
    timeout_ms: i64,
) -> i64 {
    let has_ctrl = |s: &str| s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
    if method.is_empty()
        || method.len() > 16
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || has_ctrl(url)
    {
        return -1;
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return -1;
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if host_port.is_empty() {
        return -1;
    }
    let host_only = host_port.split(':').next().unwrap_or(host_port);
    let default_port = if is_https { 443 } else { 80 };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{default_port}")
    };

    let mut hdr_block = String::new();
    for raw_line in extra_headers.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return -1;
        }
        let Some((k, v)) = line.split_once(':') else {
            return -1;
        };
        let k = k.trim();
        let v = v.trim();
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return -1;
        }
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        hdr_block.push_str(k);
        hdr_block.push_str(": ");
        hdr_block.push_str(v);
        hdr_block.push_str("\r\n");
    }
    let cl_hdr = if !body.is_empty()
        || matches!(
            method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        ) {
        format!("Content-Length: {}\r\n", body.len())
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: tektite-http/0.1\r\nAccept: text/event-stream, application/json, */*\r\n{cl_hdr}{hdr_block}Connection: close\r\n\r\n{body}"
    );
    let Ok(mut stream) = TcpStream::connect(&addr) else {
        return -1;
    };
    let t_ms = if timeout_ms <= 0 {
        60_000u64
    } else {
        (timeout_ms as u64).min(600_000)
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(t_ms)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(t_ms.min(30_000))));
    let _ = stream.set_nodelay(true);

    let mut transport = if is_https {
        #[cfg(feature = "tls")]
        {
            let Ok(cfg) = cached_http_tls_config() else {
                return -1;
            };
            let Ok(server_name) = rustls_pki_types::ServerName::try_from(host_only.to_string())
            else {
                return -1;
            };
            let Ok(conn) = rustls::ClientConnection::new(cfg, server_name) else {
                return -1;
            };
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            if tls_stream.write_all(req.as_bytes()).is_err() || tls_stream.flush().is_err() {
                return -1;
            }
            HttpStreamTransport::Tls(Box::new(std::io::BufReader::new(tls_stream)))
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (host_only, req);
            return -1;
        }
    } else {
        if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
            return -1;
        }
        HttpStreamTransport::Plain(std::io::BufReader::new(stream))
    };

    // Parse HTTP/1.1 status line and headers
    let mut line_buf = Vec::new();
    if transport.read_line_bytes(&mut line_buf).unwrap_or(0) == 0 {
        return -1;
    }
    let status_line = String::from_utf8_lossy(&line_buf);
    let status: i64 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut chunked = false;
    loop {
        match transport.read_line_bytes(&mut line_buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let s = String::from_utf8_lossy(&line_buf);
                let trimmed = s.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                let low = trimmed.to_ascii_lowercase();
                if low.starts_with("transfer-encoding:") && low.contains("chunked") {
                    chunked = true;
                }
            }
        }
    }
    let id = next_http_id();
    if let Ok(mut tbl) = http_stream_table().lock() {
        tbl.insert(
            id,
            HttpStreamConn {
                status,
                chunked,
                eof: false,
                chunk_buf: Vec::new(),
                chunk_pos: 0,
                transport,
            },
        );
    }
    id
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_stream_status(id: i64) -> i64 {
    http_stream_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|c| c.status))
        .unwrap_or(0)
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_stream_eof(id: i64) -> i64 {
    http_stream_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|c| i64::from(c.eof)))
        .unwrap_or(1)
}

/// Read the next SSE `data:` payload (joining multi-line `data:` blocks until the blank-line
/// event separator). Returns `"[DONE]"` or `""` when EOF is reached (`http_stream_eof(id) == 1`).
#[cfg(feature = "web")]
#[must_use]
pub fn http_stream_read_sse(id: i64) -> String {
    let Ok(mut tbl) = http_stream_table().lock() else {
        return String::new();
    };
    let Some(conn) = tbl.get_mut(&id) else {
        return String::new();
    };
    let mut data_lines: Vec<String> = Vec::new();
    loop {
        match conn.next_body_line() {
            None => {
                return data_lines.join("\n");
            }
            Some(line) => {
                if line.is_empty() {
                    if !data_lines.is_empty() {
                        let payload = data_lines.join("\n");
                        if payload.trim() == "[DONE]" {
                            conn.eof = true;
                        }
                        return payload;
                    }
                    continue;
                }
                if line.starts_with(':') {
                    continue; // SSE comment / keep-alive ping
                }
                if let Some(rest) = line.strip_prefix("data:") {
                    let payload = rest.strip_prefix(' ').unwrap_or(rest);
                    data_lines.push(payload.to_string());
                }
            }
        }
    }
}

#[cfg(feature = "web")]
#[must_use]
pub fn http_stream_close(id: i64) -> i64 {
    i64::from(
        http_stream_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[cfg(feature = "web")]
pub fn http_request(
    method: &str,
    url: &str,
    extra_headers: &str,
    body: &str,
) -> io::Result<(u16, String, String)> {
    let (st, fmt, _hdrs, b) = http_request_detailed(method, url, extra_headers, body)?;
    Ok((st, fmt, b))
}

/// Slim static HTTP/1.1 GET client supporting BOTH `http://` and (when compiled with
/// `--features tls`) pure-Rust `https://` via `rustls` + `ring` + `webpki-root-certs`.
/// Returns `(detected_format, body)` where `detected_format` is `"json"`, `"yaml"`, `"csv"`, or `""`.
#[cfg(feature = "web")]
pub fn http_fetch_plain(url: &str) -> io::Result<(String, String)> {
    let (_status, fmt, body) = http_request("GET", url, "", "")?;
    Ok((fmt, body))
}

#[cfg(feature = "web")]
fn decode_chunked_body(raw: &str) -> String {
    // Decode on raw UTF-8 bytes so multi-byte characters split across chunk boundaries never panic.
    let mut out = Vec::new();
    let mut rest = raw.as_bytes();
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let sz_line = &rest[..pos];
        let sz_str = std::str::from_utf8(sz_line)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(sz_str, 16).unwrap_or(0);
        let after = &rest[pos + 2..];
        if sz == 0 || sz > after.len() {
            break;
        }
        out.extend_from_slice(&after[..sz]);
        let rem = &after[sz..];
        rest = rem.strip_prefix(b"\r\n").unwrap_or(rem);
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ============================================================================
// 3. Zero-Dependency Nested JSON, YAML, and CSV Flattener (`data_flatten_metrics`)
// ============================================================================

/// Parse `content` as `"json"`, `"yaml"`/`"yml"`, or `"csv"`, recursively flatten objects
/// and arrays with `sep` (e.g. `"__"` -> `weather__0__temperature`), keep numeric values
/// (including numeric strings), and return sorted `key=value\n` lines!
#[must_use]
pub fn flatten_metrics(format: &str, content: &str, sep: &str) -> String {
    let fmt_lower = format.to_ascii_lowercase();
    let resolved = match fmt_lower.as_str() {
        "" | "auto" => {
            let trimmed = content.trim_start();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                "json"
            } else if trimmed
                .lines()
                .next()
                .is_some_and(|l| l.contains(',') && !l.contains(':'))
            {
                "csv"
            } else {
                "yaml"
            }
        }
        other => {
            if other == "yml" {
                "yaml"
            } else {
                other
            }
        }
    };
    let mut out = BTreeMap::new();
    match resolved {
        "json" => {
            if let Ok(val) = parse_json(content) {
                flatten_jval(&val, "", sep, &mut out);
            }
        }
        "yaml" => {
            let val = parse_yaml_subset(content);
            flatten_jval(&val, "", sep, &mut out);
        }
        "csv" => {
            flatten_csv(content, &mut out);
        }
        _ => {}
    }
    let mut lines = String::new();
    for (k, v) in out {
        lines.push_str(&format!("{k}={v}\n"));
    }
    lines
}

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool,
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

fn flatten_jval(val: &JVal, prefix: &str, sep: &str, out: &mut BTreeMap<String, String>) {
    match val {
        JVal::Obj(entries) => {
            for (k, v) in entries {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}{sep}{k}")
                };
                flatten_jval(v, &next, sep, out);
            }
        }
        JVal::Arr(items) => {
            for (idx, v) in items.iter().enumerate() {
                let next = if prefix.is_empty() {
                    idx.to_string()
                } else {
                    format!("{prefix}{sep}{idx}")
                };
                flatten_jval(v, &next, sep, out);
            }
        }
        JVal::Num(n) => {
            if !prefix.is_empty() && n.is_finite() {
                out.insert(prefix.to_string(), format_num(*n));
            }
        }
        JVal::Str(s) => {
            if !prefix.is_empty()
                && let Ok(n) = s.trim().parse::<f64>()
                && n.is_finite()
            {
                out.insert(prefix.to_string(), format_num(n));
            }
        }
        JVal::Null | JVal::Bool => {}
    }
}

fn format_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

// --- Zero-dep RFC 8259 JSON parser ---

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(src: &str) -> Result<JVal, ()> {
    let mut p = JsonParser {
        bytes: src.as_bytes(),
        pos: 0,
    };
    p.parse_value()
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JVal, ()> {
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JVal::Str),
            b't' => self.expect_lit(b"true").map(|()| JVal::Bool),
            b'f' => self.expect_lit(b"false").map(|()| JVal::Bool),
            b'n' => self.expect_lit(b"null").map(|()| JVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), ()> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos).ok_or(())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(esc as char),
                }
            } else {
                out.push(b as char);
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<JVal, ()> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
        s.parse::<f64>().map(JVal::Num).map_err(|_| ())
    }

    fn parse_array(&mut self) -> Result<JVal, ()> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JVal::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JVal, ()> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let v = self.parse_value()?;
            entries.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Obj(entries));
                }
                _ => return Err(()),
            }
        }
    }
}

// --- Zero-dep indentation-aware YAML mapping/sequence parser ---

fn parse_yaml_subset(src: &str) -> JVal {
    // Handles nested YAML mappings & block sequences cleanly (plus JSON-subset YAML!).
    if (src.trim_start().starts_with('{') || src.trim_start().starts_with('['))
        && let Ok(v) = parse_json(src)
    {
        return v;
    }
    let lines: Vec<(usize, String)> = src
        .lines()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed == "---"
                || trimmed == "..."
            {
                return None;
            }
            let indent = raw.len() - raw.trim_start_matches(' ').len();
            Some((indent, trimmed.to_string()))
        })
        .collect();
    let mut idx = 0usize;
    parse_yaml_block(&lines, &mut idx, 0)
}

fn parse_yaml_block(lines: &[(usize, String)], idx: &mut usize, min_indent: usize) -> JVal {
    if *idx >= lines.len() || lines[*idx].0 < min_indent {
        return JVal::Null;
    }
    let base_indent = lines[*idx].0;
    if lines[*idx].1.starts_with("- ") || lines[*idx].1 == "-" {
        let mut items = Vec::new();
        while *idx < lines.len() && lines[*idx].0 == base_indent {
            let line = &lines[*idx].1;
            let Some(rest) = line.strip_prefix('-') else {
                break;
            };
            let rest = rest.trim();
            *idx += 1;
            if rest.is_empty() {
                items.push(parse_yaml_block(lines, idx, base_indent + 1));
            } else if let Some((k, v)) = split_yaml_kv(rest) {
                let mut obj = vec![(k, parse_yaml_scalar(v))];
                while *idx < lines.len() && lines[*idx].0 > base_indent {
                    let sub_indent = lines[*idx].0;
                    if let Some((sk, sv)) = split_yaml_kv(&lines[*idx].1) {
                        *idx += 1;
                        let sval = if sv.is_empty() {
                            parse_yaml_block(lines, idx, sub_indent + 1)
                        } else {
                            parse_yaml_scalar(sv)
                        };
                        obj.push((sk, sval));
                    } else {
                        break;
                    }
                }
                items.push(JVal::Obj(obj));
            } else {
                items.push(parse_yaml_scalar(rest));
            }
        }
        return JVal::Arr(items);
    }

    let mut entries = Vec::new();
    while *idx < lines.len() && lines[*idx].0 == base_indent {
        let line = &lines[*idx].1;
        if let Some((k, v)) = split_yaml_kv(line) {
            *idx += 1;
            let val = if v.is_empty() {
                parse_yaml_block(lines, idx, base_indent + 1)
            } else {
                parse_yaml_scalar(v)
            };
            entries.push((k, val));
        } else {
            *idx += 1;
        }
    }
    JVal::Obj(entries)
}

fn split_yaml_kv(line: &str) -> Option<(String, &str)> {
    let (k, v) = line.split_once(':')?;
    let key = k.trim().trim_matches(&['\'', '"'][..]).to_string();
    if key.is_empty() {
        return None;
    }
    Some((key, v.trim()))
}

fn parse_yaml_scalar(s: &str) -> JVal {
    let stripped = s.trim();
    if (stripped.starts_with('\'') && stripped.ends_with('\'') && stripped.len() >= 2)
        || (stripped.starts_with('"') && stripped.ends_with('"') && stripped.len() >= 2)
    {
        return JVal::Str(stripped[1..stripped.len() - 1].to_string());
    }
    if let Ok(n) = stripped.parse::<f64>() {
        return JVal::Num(n);
    }
    match stripped {
        "true" | "True" | "false" | "False" => JVal::Bool,
        "null" | "~" => JVal::Null,
        _ => JVal::Str(stripped.to_string()),
    }
}

// --- Zero-dep RFC 4180 CSV header + first-row flattener ---

fn flatten_csv(src: &str, out: &mut BTreeMap<String, String>) {
    let mut lines = src.lines().filter(|l| !l.trim().is_empty());
    let (Some(hdr_line), Some(row_line)) = (lines.next(), lines.next()) else {
        return;
    };
    let headers = parse_csv_row(hdr_line);
    let values = parse_csv_row(row_line);
    for (h, v) in headers.into_iter().zip(values) {
        let key = h.trim();
        if !key.is_empty()
            && let Ok(n) = v.trim().parse::<f64>()
            && n.is_finite()
        {
            out.insert(key.to_string(), format_num(n));
        }
    }
}

fn parse_csv_row(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            cols.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    cols.push(cur);
    cols
}

// ---------- Ergonomic Zero-Dep JSON Object Field Accessors ----------

fn skip_ws_bytes(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_json_string_token(b: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= b.len() || b[start] != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    let mut chunk_start = i;
    while i < b.len() {
        match b[i] {
            b'"' => {
                out.push_str(std::str::from_utf8(&b[chunk_start..i]).ok()?);
                return Some((out, i + 1));
            }
            b'\\' => {
                out.push_str(std::str::from_utf8(&b[chunk_start..i]).ok()?);
                i += 1;
                if i >= b.len() {
                    return None;
                }
                match b[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' if i + 4 < b.len() => {
                        let hex = std::str::from_utf8(&b[i + 1..i + 5]).ok()?;
                        if let Ok(cp) = u32::from_str_radix(hex, 16)
                            && let Some(ch) = char::from_u32(cp)
                        {
                            out.push(ch);
                        }
                        i += 4;
                    }
                    other => out.push(other as char),
                }
                i += 1;
                chunk_start = i;
            }
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value_token(b: &[u8], start: usize) -> Option<usize> {
    let i = skip_ws_bytes(b, start);
    if i >= b.len() {
        return None;
    }
    match b[i] {
        b'"' => {
            let mut j = i + 1;
            while j < b.len() {
                if b[j] == b'\\' {
                    j += 2;
                } else if b[j] == b'"' {
                    return Some(j + 1);
                } else {
                    j += 1;
                }
            }
            None
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            let mut in_str = false;
            while j < b.len() {
                if in_str {
                    if b[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if b[j] == b'"' {
                        in_str = false;
                    }
                } else {
                    match b[j] {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(j + 1);
                            }
                        }
                        _ => {}
                    }
                }
                j += 1;
            }
            None
        }
        _ => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                j += 1;
            }
            if j > i { Some(j) } else { None }
        }
    }
}

/// Find a top-level field's raw byte slice in a JSON object.
fn json_find_top_level_field<'a>(raw_json: &'a str, key: &str) -> Option<&'a str> {
    let b = raw_json.as_bytes();
    let mut i = skip_ws_bytes(b, 0);
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    i = skip_ws_bytes(b, i + 1);
    if i < b.len() && b[i] == b'}' {
        return None;
    }
    while i < b.len() {
        let (k, next) = parse_json_string_token(b, i)?;
        i = skip_ws_bytes(b, next);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        let val_start = skip_ws_bytes(b, i + 1);
        let val_end = skip_json_value_token(b, val_start)?;
        if k == key {
            return std::str::from_utf8(&b[val_start..val_end]).ok();
        }
        i = skip_ws_bytes(b, val_end);
        if i < b.len() && b[i] == b',' {
            i = skip_ws_bytes(b, i + 1);
        } else {
            break;
        }
    }
    None
}

/// Returns `1` if top-level `key` exists in JSON object `raw_json`, `0` otherwise.
#[must_use]
pub fn json_has_key(raw_json: &str, key: &str) -> i64 {
    i64::from(json_find_top_level_field(raw_json, key).is_some())
}

/// Extracts top-level `key` as a string: unquotes JSON strings, formats numbers/booleans as raw text,
/// returns `""` for `null` or absent keys.
#[must_use]
pub fn json_get_raw_value(raw_json: &str, key: &str) -> String {
    let Some(tok) = json_find_top_level_field(raw_json, key) else {
        return String::new();
    };
    if tok == "null" {
        return String::new();
    }
    if tok.starts_with('"') {
        return parse_json_string_token(tok.as_bytes(), 0)
            .map(|(s, _)| s)
            .unwrap_or_default();
    }
    tok.to_string()
}

/// Returns the number of elements in a top-level JSON array, or `0` if not a valid array.
#[must_use]
pub fn json_arr_len(raw_json: &str) -> i64 {
    let b = raw_json.as_bytes();
    let mut i = skip_ws_bytes(b, 0);
    if i >= b.len() || b[i] != b'[' {
        return 0;
    }
    i = skip_ws_bytes(b, i + 1);
    if i < b.len() && b[i] == b']' {
        return 0;
    }
    let mut count = 0i64;
    while i < b.len() {
        let Some(end) = skip_json_value_token(b, i) else {
            return count;
        };
        count += 1;
        i = skip_ws_bytes(b, end);
        if i < b.len() && b[i] == b',' {
            i = skip_ws_bytes(b, i + 1);
        } else {
            break;
        }
    }
    count
}

/// Returns element `idx` of a top-level JSON array (unquoting JSON strings, raw JSON for
/// objects/arrays/numbers/booleans, `""` for `null` or out-of-bounds).
#[must_use]
pub fn json_arr_get(raw_json: &str, idx: i64) -> String {
    if idx < 0 {
        return String::new();
    }
    let b = raw_json.as_bytes();
    let mut i = skip_ws_bytes(b, 0);
    if i >= b.len() || b[i] != b'[' {
        return String::new();
    }
    i = skip_ws_bytes(b, i + 1);
    if i < b.len() && b[i] == b']' {
        return String::new();
    }
    let mut cur = 0i64;
    while i < b.len() {
        let Some(end) = skip_json_value_token(b, i) else {
            return String::new();
        };
        if cur == idx {
            let tok = std::str::from_utf8(&b[i..end]).unwrap_or("");
            if tok == "null" {
                return String::new();
            }
            if tok.starts_with('"') {
                return parse_json_string_token(tok.as_bytes(), 0)
                    .map(|(s, _)| s)
                    .unwrap_or_default();
            }
            return tok.to_string();
        }
        cur += 1;
        i = skip_ws_bytes(b, end);
        if i < b.len() && b[i] == b',' {
            i = skip_ws_bytes(b, i + 1);
        } else {
            break;
        }
    }
    String::new()
}

/// Extracts top-level `key` as `i64` (coercing booleans `true`/`false` -> `1`/`0`, truncating floats,
/// or parsing numeric strings), returning `default_val` if absent or unparseable.
#[must_use]
pub fn json_get_i64_or(raw_json: &str, key: &str, default_val: i64) -> i64 {
    let Some(tok) = json_find_top_level_field(raw_json, key) else {
        return default_val;
    };
    if tok == "true" {
        return 1;
    }
    if tok == "false" {
        return 0;
    }
    if tok == "null" {
        return default_val;
    }
    if tok.starts_with('"') {
        let s = parse_json_string_token(tok.as_bytes(), 0)
            .map(|(s, _)| s)
            .unwrap_or_default();
        return s.trim().parse::<i64>().unwrap_or(default_val);
    }
    if let Ok(v) = tok.parse::<i64>() {
        return v;
    }
    if let Ok(f) = tok.parse::<f64>()
        && f.is_finite()
    {
        return f as i64;
    }
    default_val
}

/// Extracts top-level `key` as `f64` IEEE-754 bits (coercing ints/bools/numeric strings),
/// returning `default_bits` if absent or unparseable.
#[must_use]
pub fn json_get_f64_bits(raw_json: &str, key: &str, default_bits: i64) -> i64 {
    let Some(tok) = json_find_top_level_field(raw_json, key) else {
        return default_bits;
    };
    if tok == "true" {
        return 1.0f64.to_bits() as i64;
    }
    if tok == "false" {
        return 0.0f64.to_bits() as i64;
    }
    if tok == "null" {
        return default_bits;
    }
    if tok.starts_with('"') {
        let s = parse_json_string_token(tok.as_bytes(), 0)
            .map(|(s, _)| s)
            .unwrap_or_default();
        return s
            .trim()
            .parse::<f64>()
            .map_or(default_bits, |f| f.to_bits() as i64);
    }
    tok.parse::<f64>()
        .map_or(default_bits, |f| f.to_bits() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_nested_json_yaml_and_csv_matches_epimetheus() {
        let nested_json = r#"{
            "weather": [
                { "location": "indianapolis", "temperature": 80.5, "aqi": 69 },
                { "location": "carmel", "temperature": 82.5, "aqi": 70 }
            ]
        }"#;
        let flat_j = flatten_metrics("json", nested_json, "__");
        assert!(
            flat_j.contains("weather__0__temperature=80.5\n"),
            "{flat_j}"
        );
        assert!(flat_j.contains("weather__0__aqi=69\n"), "{flat_j}");
        assert!(
            flat_j.contains("weather__1__temperature=82.5\n"),
            "{flat_j}"
        );
        assert!(flat_j.contains("weather__1__aqi=70\n"), "{flat_j}");
        assert!(!flat_j.contains("location"));

        let nested_yaml = "weather:\n  category: 'cloudy'\n  temperature: 80.5\n  aqi: 69\n";
        let flat_y = flatten_metrics("yaml", nested_yaml, "__");
        assert!(flat_y.contains("weather__temperature=80.5\n"), "{flat_y}");
        assert!(flat_y.contains("weather__aqi=69\n"), "{flat_y}");
        assert!(!flat_y.contains("category"));

        let basic_csv =
            "value_csv_0,value_csv_1,value_csv_2,value_csv_3\n69,420,0.1234,\"value!\"\n";
        let flat_c = flatten_metrics("csv", basic_csv, "__");
        assert!(flat_c.contains("value_csv_0=69\n"), "{flat_c}");
        assert!(flat_c.contains("value_csv_1=420\n"), "{flat_c}");
        assert!(flat_c.contains("value_csv_2=0.1234\n"), "{flat_c}");
        assert!(!flat_c.contains("value_csv_3"));
    }

    #[cfg(feature = "web")]
    #[test]
    fn zero_dep_http_server_and_client_roundtrip_and_utc_timestamp() {
        let ts = utc_rfc3339_now();
        assert!(
            ts.ends_with('Z') && ts.contains('T') && ts.len() == 24,
            "{ts}"
        );

        let srv = http_listen("127.0.0.1", 0).expect("listen");
        let port = http_port(srv);
        assert!(port > 0);
        let bg = std::thread::spawn(move || {
            let rid = http_accept(srv).expect("accept");
            assert_eq!(http_req_field(rid, "method"), "GET");
            assert_eq!(http_req_field(rid, "uri"), "/metrics");
            http_respond(rid, 200, "application/json", "X-Argus: ok", "{\"temp\":42}")
                .expect("respond");
            let _ = http_close(srv);
        });
        let (fmt, body) =
            http_fetch_plain(&format!("http://127.0.0.1:{port}/metrics")).expect("get");
        let _ = bg.join();
        assert_eq!(fmt, "json");
        assert_eq!(body, "{\"temp\":42}");

        // Full POST with custom Authorization header + body + CRLF injection rejection
        let srv2 = http_listen("127.0.0.1", 0).expect("listen2");
        let port2 = http_port(srv2);
        let bg2 = std::thread::spawn(move || {
            let rid = http_accept(srv2).expect("accept2");
            assert_eq!(http_req_field(rid, "method"), "POST");
            assert_eq!(http_req_field(rid, "uri"), "/v1/items");
            assert!(http_req_field(rid, "headers").contains("Bearer secret"));
            assert_eq!(http_req_field(rid, "body"), "{\"name\":\"tektite\"}");
            http_respond(rid, 201, "application/json", "", "{\"created\":true}").expect("respond2");
            let _ = http_close(srv2);
        });
        let (st, fmt2, body2) = http_request(
            "POST",
            &format!("http://127.0.0.1:{port2}/v1/items"),
            "Authorization: Bearer secret\r\nContent-Type: application/json\r\n",
            "{\"name\":\"tektite\"}",
        )
        .expect("post");
        let _ = bg2.join();
        assert_eq!(st, 201);
        assert_eq!(fmt2, "json");
        assert_eq!(body2, "{\"created\":true}");
        // CRLF injection in URL or header must be rejected
        assert!(http_request("GET", "http://127.0.0.1/\r\nEvil: 1", "", "").is_err());
        assert!(http_request("GET", "http://127.0.0.1/", "Bad Header: x", "").is_err());
    }
}
