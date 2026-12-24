//! Structured concurrency channels (`std::chan`) and `back9-mux` multiplexed framing engine.
//!
//! `back9-mux` multiplexes Stream 0 (Control: Handshake, Resize/SIGWINCH, Signal, ExitCode,
//! WindowUpdate) alongside Streams 1..N (`ChannelKind::NineP`, `Stdio`, `NetL3`) over a single
//! stream with per-stream credit-based flow control (zero head-of-line blocking).

use crate::composite::{get_bytes_cloned, insert_bytes};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

static NEXT_MUX_ID: AtomicI64 = AtomicI64::new(1);

fn alloc_id() -> i64 {
    NEXT_MUX_ID.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// Part A: Bounded MPMC Channels + `select` (`std::chan`)
// ============================================================================

struct BoundedChan {
    cap: usize,
    inner: Mutex<ChanState>,
    not_empty: Condvar,
    not_full: Condvar,
}

struct ChanState {
    buf: VecDeque<i64>,
    closed: bool,
}

static CHAN_TABLE: OnceLock<Mutex<HashMap<i64, std::sync::Arc<BoundedChan>>>> = OnceLock::new();

fn chan_table() -> &'static Mutex<HashMap<i64, std::sync::Arc<BoundedChan>>> {
    CHAN_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_chan(id: i64) -> Option<std::sync::Arc<BoundedChan>> {
    chan_table().lock().ok()?.get(&id).cloned()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_new(cap: i64) -> i64 {
    let cap = cap.clamp(1, 65_536) as usize;
    let id = alloc_id();
    let ch = std::sync::Arc::new(BoundedChan {
        cap,
        inner: Mutex::new(ChanState {
            buf: VecDeque::with_capacity(cap.min(256)),
            closed: false,
        }),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
    });
    if let Ok(mut t) = chan_table().lock() {
        t.insert(id, ch);
    }
    id
}

/// Blocking send (`0` = ok, `-1` = closed or invalid).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_send(id: i64, val: i64) -> i64 {
    let Some(ch) = get_chan(id) else {
        return -1;
    };
    let Ok(mut st) = ch.inner.lock() else {
        return -1;
    };
    while !st.closed && st.buf.len() >= ch.cap {
        let Ok(next) = ch.not_full.wait(st) else {
            return -1;
        };
        st = next;
    }
    if st.closed {
        return -1;
    }
    st.buf.push_back(val);
    ch.not_empty.notify_one();
    0
}

/// Non-blocking try_send (`0` = ok, `1` = full, `-1` = closed/invalid).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_try_send(id: i64, val: i64) -> i64 {
    let Some(ch) = get_chan(id) else {
        return -1;
    };
    let Ok(mut st) = ch.inner.lock() else {
        return -1;
    };
    if st.closed {
        return -1;
    }
    if st.buf.len() >= ch.cap {
        return 1;
    }
    st.buf.push_back(val);
    ch.not_empty.notify_one();
    0
}

/// Blocking recv (returns item, or `i64::MIN` if closed & empty).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_recv(id: i64) -> i64 {
    let Some(ch) = get_chan(id) else {
        return i64::MIN;
    };
    let Ok(mut st) = ch.inner.lock() else {
        return i64::MIN;
    };
    while st.buf.is_empty() && !st.closed {
        let Ok(next) = ch.not_empty.wait(st) else {
            return i64::MIN;
        };
        st = next;
    }
    if let Some(v) = st.buf.pop_front() {
        ch.not_full.notify_one();
        v
    } else {
        i64::MIN
    }
}

/// Non-blocking recv (returns value or `i64::MIN` when empty/closed).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_try_recv(id: i64) -> i64 {
    let Some(ch) = get_chan(id) else {
        return i64::MIN;
    };
    let Ok(mut st) = ch.inner.lock() else {
        return i64::MIN;
    };
    if let Some(v) = st.buf.pop_front() {
        ch.not_full.notify_one();
        v
    } else {
        i64::MIN
    }
}

/// Non-blocking `select` across two channels: returns `1` if `c1` is ready, `2` if `c2` is ready, `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_select2(c1: i64, c2: i64) -> i64 {
    if let Some(ch1) = get_chan(c1)
        && let Ok(st1) = ch1.inner.lock()
        && !st1.buf.is_empty()
    {
        return 1;
    }
    if let Some(ch2) = get_chan(c2)
        && let Ok(st2) = ch2.inner.lock()
        && !st2.buf.is_empty()
    {
        return 2;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_len(id: i64) -> i64 {
    get_chan(id)
        .and_then(|ch| ch.inner.lock().ok().map(|s| s.buf.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_close(id: i64) -> i64 {
    let Some(ch) = get_chan(id) else {
        return -1;
    };
    if let Ok(mut st) = ch.inner.lock() {
        st.closed = true;
        ch.not_empty.notify_all();
        ch.not_full.notify_all();
        return 0;
    }
    -1
}

// ============================================================================
// Part B: `back9-mux` Wire Protocol & Credit-Based Flow Control Engine
// ============================================================================

pub const MUX_HEADER_LEN: usize = 12;
pub const MUX_PROTOCOL_VERSION: u16 = 1;
pub const DEFAULT_STREAM_WINDOW: u32 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelKind {
    Control = 0,
    NineP = 1,
    Stdio = 2,
    NetL3 = 3,
}

impl ChannelKind {
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Control),
            1 => Some(Self::NineP),
            2 => Some(Self::Stdio),
            3 => Some(Self::NetL3),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlOp {
    Handshake = 1,
    Resize = 2,
    Signal = 3,
    ExitCode = 4,
    WindowUpdate = 5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub stream_id: u32,
    pub kind: ChannelKind,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl MuxFrame {
    /// Encode into 12-byte little-endian header + payload.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MUX_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.push(self.kind as u8);
        out.push(self.flags);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a single frame from `buf`, returning `(frame, bytes_consumed)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), String> {
        if buf.len() < MUX_HEADER_LEN {
            return Err("truncated mux header".to_string());
        }
        let len = u32::from_le_bytes(buf[0..4].try_into().unwrap_or([0; 4])) as usize;
        let stream_id = u32::from_le_bytes(buf[4..8].try_into().unwrap_or([0; 4]));
        let kind = ChannelKind::from_u8(buf[8])
            .ok_or_else(|| format!("unknown mux channel kind {}", buf[8]))?;
        const MAX_MUX_FRAME_BYTES: usize = 16 * 1024 * 1024;
        if len > MAX_MUX_FRAME_BYTES {
            return Err("mux payload exceeds 16 MiB cap".to_string());
        }
        let flags = buf[9];
        let total = MUX_HEADER_LEN
            .checked_add(len)
            .ok_or_else(|| "mux payload length overflow".to_string())?;
        if buf.len() < total {
            return Err("truncated mux payload".to_string());
        }
        Ok((
            Self {
                stream_id,
                kind,
                flags,
                payload: buf[MUX_HEADER_LEN..total].to_vec(),
            },
            total,
        ))
    }
}

#[derive(Debug)]
struct StreamState {
    kind: ChannelKind,
    send_credit: u32,
    max_window: u32,
    closed: bool,
    inbox: VecDeque<Vec<u8>>,
}

#[derive(Debug)]
pub struct MuxSession {
    next_stream_id: u32,
    streams: BTreeMap<u32, StreamState>,
    /// Priority queue for Stream 0 control events (never starved by data channels).
    control_inbox: VecDeque<Vec<u8>>,
    wire_bytes_sent: u64,
}

impl MuxSession {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_stream_id: 1,
            streams: BTreeMap::new(),
            control_inbox: VecDeque::new(),
            wire_bytes_sent: 0,
        }
    }

    pub fn open_stream(&mut self, kind: ChannelKind, window: u32) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id += 1;
        let max_window = window.max(1);
        self.streams.insert(
            id,
            StreamState {
                kind,
                send_credit: max_window,
                max_window,
                closed: false,
                inbox: VecDeque::new(),
            },
        );
        id
    }

    /// Priority Stream 0 control send — bypasses data credit windows.
    pub fn send_control(&mut self, op: ControlOp, args: &[u32]) -> usize {
        let mut payload = Vec::with_capacity(1 + args.len() * 4);
        payload.push(op as u8);
        for &a in args {
            payload.extend_from_slice(&a.to_le_bytes());
        }
        let frame = MuxFrame {
            stream_id: 0,
            kind: ChannelKind::Control,
            flags: 0,
            payload,
        };
        let wire = frame.encode();
        let n = wire.len();
        self.wire_bytes_sent += n as u64;
        if let Ok((decoded, _)) = MuxFrame::decode(&wire) {
            self.control_inbox.push_back(decoded.payload);
        }
        n
    }

    pub fn pop_control(&mut self) -> Option<Vec<u8>> {
        self.control_inbox.pop_front()
    }

    /// Credit-checked data send over wire framing (`MuxFrame::encode` -> `MuxFrame::decode`).
    pub fn send_data(&mut self, stream_id: u32, payload: &[u8]) -> Result<usize, String> {
        let st = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| format!("unknown stream {stream_id}"))?;
        if st.closed {
            return Err(format!("stream {stream_id} is closed"));
        }
        let need = payload.len() as u32;
        if need > st.send_credit {
            return Err(format!(
                "stream {stream_id} flow-control window exhausted (need {need}, credit {})",
                st.send_credit
            ));
        }
        st.send_credit -= need;
        let frame = MuxFrame {
            stream_id,
            kind: st.kind,
            flags: 0,
            payload: payload.to_vec(),
        };
        let wire = frame.encode();
        self.wire_bytes_sent += wire.len() as u64;
        let (decoded, _) = MuxFrame::decode(&wire)?;
        st.inbox.push_back(decoded.payload);
        Ok(payload.len())
    }

    pub fn recv_data(&mut self, stream_id: u32) -> Option<Vec<u8>> {
        let st = self.streams.get_mut(&stream_id)?;
        st.inbox.pop_front()
    }

    pub fn replenish(&mut self, stream_id: u32, credit: u32) -> Result<u32, String> {
        let st = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| format!("unknown stream {stream_id}"))?;
        if st.closed {
            return Err(format!("stream {stream_id} is closed"));
        }
        let next = st.send_credit.saturating_add(credit).min(st.max_window);
        st.send_credit = next;
        Ok(next)
    }

    pub fn close_stream(&mut self, stream_id: u32) -> bool {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            st.closed = true;
            st.inbox.clear();
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn credit(&self, stream_id: u32) -> i64 {
        self.streams
            .get(&stream_id)
            .map_or(-1, |s| i64::from(s.send_credit))
    }
}

impl Default for MuxSession {
    fn default() -> Self {
        Self::new()
    }
}

static MUX_TABLE: OnceLock<Mutex<HashMap<i64, MuxSession>>> = OnceLock::new();

fn mux_table() -> &'static Mutex<HashMap<i64, MuxSession>> {
    MUX_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_new() -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = mux_table().lock() {
        t.insert(id, MuxSession::new());
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_open(mux_id: i64, kind: i64, window: i64) -> i64 {
    let k = ChannelKind::from_u8(kind as u8).unwrap_or(ChannelKind::Stdio);
    let w = window.clamp(1, 16 * 1024 * 1024) as u32;
    let Ok(mut t) = mux_table().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return -2;
    };
    i64::from(m.open_stream(k, w))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_send_bytes(mux_id: i64, stream_id: i64, bytes_id: i64) -> i64 {
    let Some(payload) = get_bytes_cloned(bytes_id) else {
        return -1;
    };
    let Ok(mut t) = mux_table().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return -2;
    };
    m.send_data(stream_id as u32, &payload)
        .map_or(-3, |n| n as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_recv_bytes(mux_id: i64, stream_id: i64) -> i64 {
    let Ok(mut t) = mux_table().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return -2;
    };
    match m.recv_data(stream_id as u32) {
        Some(data) => insert_bytes(data),
        None => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_send_control(mux_id: i64, op: i64, a0: i64, a1: i64) -> i64 {
    let cop = match op {
        1 => ControlOp::Handshake,
        2 => ControlOp::Resize,
        3 => ControlOp::Signal,
        4 => ControlOp::ExitCode,
        _ => ControlOp::WindowUpdate,
    };
    let Ok(mut t) = mux_table().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return -2;
    };
    m.send_control(cop, &[a0 as u32, a1 as u32]) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_poll_control(mux_id: i64) -> i64 {
    let Ok(mut t) = mux_table().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return -2;
    };
    match m.pop_control() {
        Some(data) => insert_bytes(data),
        None => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_credit(mux_id: i64, stream_id: i64) -> i64 {
    mux_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&mux_id).map(|m| m.credit(stream_id as u32)))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_replenish(mux_id: i64, stream_id: i64, credit: i64) -> i64 {
    let Ok(mut t) = mux_table().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return -2;
    };
    m.replenish(stream_id as u32, credit.max(0) as u32)
        .map_or(-3, i64::from)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_close_stream(mux_id: i64, stream_id: i64) -> i64 {
    let Ok(mut t) = mux_table().lock() else {
        return 0;
    };
    let Some(m) = t.get_mut(&mux_id) else {
        return 0;
    };
    i64::from(m.close_stream(stream_id as u32))
}

// ---------- Live TCP MuxFrame Wire Server & Client (real socket transport for back9) ----------

struct LiveMuxTcpServer {
    port: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

static MUX_TCP_TABLE: OnceLock<Mutex<BTreeMap<i64, LiveMuxTcpServer>>> = OnceLock::new();
static NEXT_MUX_TCP_ID: AtomicI64 = AtomicI64::new(1);

fn mux_tcp_table() -> &'static Mutex<BTreeMap<i64, LiveMuxTcpServer>> {
    MUX_TCP_TABLE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Start a live loopback TCP `back9-mux` wire server that decodes real `MuxFrame` packets
/// and replies with a framed ACK carrying the echoed stream/kind/payload (used by `back9-stub`).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_serve_tcp(bind_port: i64) -> i64 {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let port = bind_port.clamp(0, 65535) as u16;
    let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) else {
        return -1;
    };
    let actual_port = listener.local_addr().map_or(0, |a| a.port());
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    crate::stdlib_abi::mark_multithreaded();

    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut hdr = [0u8; MUX_HEADER_LEN];
                    while stream.read_exact(&mut hdr).is_ok() {
                        let plen = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                        if plen > 4 * 1024 * 1024 {
                            break;
                        }
                        let mut full = Vec::with_capacity(MUX_HEADER_LEN + plen);
                        full.extend_from_slice(&hdr);
                        full.resize(MUX_HEADER_LEN + plen, 0);
                        if stream.read_exact(&mut full[MUX_HEADER_LEN..]).is_err() {
                            break;
                        }
                        if let Ok((frame, _)) = MuxFrame::decode(&full) {
                            let reply = MuxFrame {
                                stream_id: frame.stream_id,
                                kind: frame.kind,
                                flags: frame.flags | 0x80, // ACK flag
                                payload: frame.payload,
                            };
                            if stream.write_all(&reply.encode()).is_err() {
                                break;
                            }
                            let _ = stream.flush();
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let id = NEXT_MUX_TCP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut tbl) = mux_tcp_table().lock() {
        tbl.insert(
            id,
            LiveMuxTcpServer {
                port: actual_port,
                stop,
                handle: Some(handle),
            },
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_tcp_port(srv_id: i64) -> i64 {
    mux_tcp_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv_id).map(|s| i64::from(s.port)))
        .unwrap_or(-1)
}

/// Connect over real TCP to `127.0.0.1:<port>`, send one `MuxFrame`, read the framed reply,
/// and return the reply payload as a `Bytes` handle.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_tcp_roundtrip(
    port: i64,
    stream_id: i64,
    kind_id: i64,
    bytes_id: i64,
) -> i64 {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let Some(payload) = get_bytes_cloned(bytes_id) else {
        return -1;
    };
    let kind = ChannelKind::from_u8(kind_id as u8).unwrap_or(ChannelKind::Stdio);
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port.clamp(1, 65535) as u16)) else {
        return -2;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let frame = MuxFrame {
        stream_id: stream_id.max(0) as u32,
        kind,
        flags: 0,
        payload,
    };
    if stream.write_all(&frame.encode()).is_err() {
        return -3;
    }
    let _ = stream.flush();
    let mut hdr = [0u8; MUX_HEADER_LEN];
    if stream.read_exact(&mut hdr).is_err() {
        return -4;
    }
    let plen = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if plen > 4 * 1024 * 1024 {
        return -5;
    }
    let mut full = Vec::with_capacity(MUX_HEADER_LEN + plen);
    full.extend_from_slice(&hdr);
    full.resize(MUX_HEADER_LEN + plen, 0);
    if stream.read_exact(&mut full[MUX_HEADER_LEN..]).is_err() {
        return -6;
    }
    match MuxFrame::decode(&full) {
        Ok((resp, _)) => insert_bytes(resp.payload),
        Err(_) => -7,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_tcp_stop(srv_id: i64) -> i64 {
    let srv = mux_tcp_table()
        .lock()
        .ok()
        .and_then(|mut t| t.remove(&srv_id));
    if let Some(mut s) = srv {
        s.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = s.handle.take() {
            let _ = h.join();
        }
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_select_and_mux_flow_control_work() {
        let c1 = tk_rt_chan_new(4);
        let c2 = tk_rt_chan_new(4);
        assert_eq!(tk_rt_chan_select2(c1, c2), 0);
        assert_eq!(tk_rt_chan_send(c2, 99), 0);
        assert_eq!(tk_rt_chan_select2(c1, c2), 2);
        assert_eq!(tk_rt_chan_recv(c2), 99);
        assert_eq!(tk_rt_chan_close(c1), 0);
        assert_eq!(tk_rt_chan_send(c1, 1), -1);

        let mut mux = MuxSession::new();
        let s9p = mux.open_stream(ChannelKind::NineP, 16);
        assert!(mux.send_data(s9p, b"0123456789abcdef").is_ok());
        // Saturated data window rejects further sends...
        assert!(mux.send_data(s9p, b"x").is_err());
        // ...yet Stream 0 control (SIGWINCH / SIGINT) ALWAYS bypasses saturation!
        assert!(mux.send_control(ControlOp::Resize, &[40, 120]) > 0);
        assert!(mux.pop_control().is_some());
        // Replenishing credit unblocks data stream cleanly.
        assert_eq!(mux.replenish(s9p, 16).unwrap(), 16);
        assert!(mux.send_data(s9p, b"ok").is_ok());
    }
}
