//! Zero-dependency `back9-mux` wire codec, bounded MPMC channels, TCP transport,
//! AND real `stdin`/`stdout` binary pipe framing (for `ssh -T` & K8s `/exec` streams).

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const MUX_HEADER_LEN: usize = 10;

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

/// Wire frame: `[len: u32 LE][stream_id: u32 LE][kind: u8][flags: u8][payload...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub stream_id: u32,
    pub kind: ChannelKind,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl MuxFrame {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MUX_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.push(self.kind as u8);
        out.push(self.flags);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.encode())?;
        w.flush()
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut hdr = [0u8; MUX_HEADER_LEN];
        r.read_exact(&mut hdr)?;
        let plen = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if plen > 4 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mux frame exceeds 4 MiB limit",
            ));
        }
        let stream_id = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let kind = ChannelKind::from_u8(hdr[8]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown mux channel kind {}", hdr[8]),
            )
        })?;
        let flags = hdr[9];
        let mut payload = vec![0u8; plen];
        r.read_exact(&mut payload)?;
        Ok(Self {
            stream_id,
            kind,
            flags,
            payload,
        })
    }
}

/// Serve `back9-mux` binary frames directly over `stdin`/`stdout` (used by `back9-stub --stdio`
/// over an `ssh -T` or Kubernetes `/exec` stream!). Replies to every frame with `flags |= 0x80`
/// (ACK) until EOF or a `ControlOp::ExitCode` shutdown frame.
pub fn serve_mux_stdio() -> io::Result<usize> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut count = 0usize;
    while let Ok(frame) = MuxFrame::read_from(&mut reader) {
        count += 1;
        let is_exit = frame.kind == ChannelKind::Control
            && frame.payload.first().copied() == Some(ControlOp::ExitCode as u8);
        let reply = MuxFrame {
            stream_id: frame.stream_id,
            kind: frame.kind,
            flags: frame.flags | 0x80,
            payload: frame.payload,
        };
        reply.write_to(&mut writer)?;
        if is_exit {
            break;
        }
    }
    Ok(count)
}

/// Spawn any command (`back9-stub --stdio`, or `ssh -T host /tmp/back9-stub --stdio`),
/// transmit a binary `MuxFrame` over its piped `stdin`, read the binary `MuxFrame` reply
/// from its `stdout`, wait cleanly, and return the decoded reply payload!
pub fn mux_stdio_roundtrip_proc(
    cmd: &str,
    args: &[String],
    stream_id: u32,
    kind: ChannelKind,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let mut cin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "failed to open child stdin"))?;
    let mut cout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "failed to open child stdout"))?;

    let frame = MuxFrame {
        stream_id,
        kind,
        flags: 0,
        payload: payload.to_vec(),
    };
    frame.write_to(&mut cin)?;
    let reply = MuxFrame::read_from(&mut cout)?;
    drop(cin);
    let _ = child.wait();
    Ok(reply.payload)
}

// ---------- Bounded Channel & Credit-Based MuxSession ----------

struct ChanInner {
    cap: usize,
    closed: bool,
    buf: VecDeque<i64>,
}

pub struct BoundedChannel {
    inner: Mutex<ChanInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl BoundedChannel {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Mutex::new(ChanInner {
                cap: cap.max(1),
                closed: false,
                buf: VecDeque::with_capacity(cap.max(1)),
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    pub fn send(&self, val: i64) -> Result<(), &'static str> {
        let mut g = self.inner.lock().map_err(|_| "lock poisoned")?;
        while g.buf.len() >= g.cap && !g.closed {
            g = self.not_full.wait(g).map_err(|_| "lock poisoned")?;
        }
        if g.closed {
            return Err("channel closed");
        }
        g.buf.push_back(val);
        self.not_empty.notify_one();
        Ok(())
    }

    pub fn try_send(&self, val: i64) -> i64 {
        let Ok(mut g) = self.inner.lock() else {
            return -1;
        };
        if g.closed {
            return -1;
        }
        if g.buf.len() >= g.cap {
            return 0;
        }
        g.buf.push_back(val);
        self.not_empty.notify_one();
        1
    }

    pub fn recv(&self) -> Option<i64> {
        let mut g = self.inner.lock().ok()?;
        while g.buf.is_empty() && !g.closed {
            g = self.not_empty.wait(g).ok()?;
        }
        let v = g.buf.pop_front();
        if v.is_some() {
            self.not_full.notify_one();
        }
        v
    }

    pub fn try_recv(&self) -> Option<i64> {
        let mut g = self.inner.lock().ok()?;
        let v = g.buf.pop_front();
        if v.is_some() {
            self.not_full.notify_one();
        }
        v
    }

    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.inner.lock().ok().is_some_and(|g| !g.buf.is_empty())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().ok().map_or(0, |g| g.buf.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
            self.not_empty.notify_all();
            self.not_full.notify_all();
        }
    }
}

struct StreamState {
    send_credit: u32,
    max_window: u32,
    closed: bool,
    inbox: VecDeque<Vec<u8>>,
}

pub struct MuxSession {
    next_stream_id: u32,
    streams: BTreeMap<u32, StreamState>,
    control_inbox: VecDeque<Vec<u8>>,
}

impl Default for MuxSession {
    fn default() -> Self {
        Self::new()
    }
}

impl MuxSession {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_stream_id: 1,
            streams: BTreeMap::new(),
            control_inbox: VecDeque::new(),
        }
    }

    pub fn open_stream(&mut self, window: u32) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id += 1;
        let w = window.max(1);
        self.streams.insert(
            id,
            StreamState {
                send_credit: w,
                max_window: w,
                closed: false,
                inbox: VecDeque::new(),
            },
        );
        id
    }

    pub fn send_data(&mut self, stream_id: u32, payload: &[u8]) -> Result<usize, &'static str> {
        let st = self.streams.get_mut(&stream_id).ok_or("unknown stream")?;
        let n = payload.len() as u32;
        if st.closed || st.send_credit < n {
            return Err("stream closed or insufficient credit");
        }
        st.send_credit -= n;
        st.inbox.push_back(payload.to_vec());
        Ok(payload.len())
    }

    pub fn recv_data(&mut self, stream_id: u32) -> Option<Vec<u8>> {
        self.streams.get_mut(&stream_id)?.inbox.pop_front()
    }

    pub fn send_control(&mut self, op: ControlOp, args: &[u32]) -> usize {
        let mut payload = Vec::with_capacity(1 + args.len() * 4);
        payload.push(op as u8);
        for &a in args {
            payload.extend_from_slice(&a.to_le_bytes());
        }
        let len = MUX_HEADER_LEN + payload.len();
        self.control_inbox.push_back(payload);
        len
    }

    pub fn pop_control(&mut self) -> Option<Vec<u8>> {
        self.control_inbox.pop_front()
    }

    #[must_use]
    pub fn credit(&self, stream_id: u32) -> i64 {
        self.streams
            .get(&stream_id)
            .map_or(-1, |s| i64::from(s.send_credit))
    }

    pub fn replenish(&mut self, stream_id: u32, delta: u32) -> Result<u32, &'static str> {
        let st = self.streams.get_mut(&stream_id).ok_or("unknown stream")?;
        st.send_credit = st.send_credit.saturating_add(delta).min(st.max_window);
        Ok(st.send_credit)
    }

    pub fn close_stream(&mut self, stream_id: u32) -> bool {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            st.closed = true;
            true
        } else {
            false
        }
    }
}

// ---------- Live Loopback TCP Mux Server ----------

pub struct LiveMuxTcpServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LiveMuxTcpServer {
    pub fn start(bind_port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", bind_port))?;
        let actual_port = listener.local_addr()?.port();
        let _ = listener.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        while let Ok(frame) = MuxFrame::read_from(&mut stream) {
                            let reply = MuxFrame {
                                stream_id: frame.stream_id,
                                kind: frame.kind,
                                flags: frame.flags | 0x80,
                                payload: frame.payload,
                            };
                            if reply.write_to(&mut stream).is_err() {
                                break;
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            port: actual_port,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn mux_tcp_roundtrip(
    port: u16,
    stream_id: u32,
    kind: ChannelKind,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let frame = MuxFrame {
        stream_id,
        kind,
        flags: 0,
        payload: payload.to_vec(),
    };
    frame.write_to(&mut stream)?;
    let resp = MuxFrame::read_from(&mut stream)?;
    Ok(resp.payload)
}
