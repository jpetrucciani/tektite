#![forbid(unsafe_code)]

//! Plan 9 dial-string networking (`"tcp!host!port"`, `"udp!host!port"`, `"unix!/path"`, `"9p!..."`),
//! unified `CtlDataConn` sockets, live TCP/Unix 9P2000 client/server transport, and
//! a linear-time DFA Plan 9 `Plumber` message router (`std::net`, `std::ninep`, `std::plumber`).

use crate::bytes_search::DfaRegexSet;
use crate::plan9::{Namespace, NinePMessage, NinePServer, NinePStat};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DialError {
    #[error("invalid Plan 9 dial string `{0}` (expected `net!addr!service` or `unix!/path`)")]
    InvalidDialString(String),
    #[error("unknown service port `{0}`")]
    UnknownService(String),
    #[error("unsupported transport `{0}`")]
    UnsupportedTransport(String),
    #[error("invalid ctl command `{0}`")]
    InvalidCtl(String),
    #[error("9P wire error: {0}")]
    NineP(String),
    #[error("plumber regex error: {0}")]
    Plumber(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

// ---------- Zero-Allocation Plan 9 Dial String Parser ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialProto {
    Tcp,
    Udp,
    Tls,
    Unix,
    NineP,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialAddr<'a> {
    pub proto: DialProto,
    pub host: &'a str,
    pub port: Option<u16>,
}

impl<'a> DialAddr<'a> {
    /// Parse Plan 9 `net!addr!service` dial strings with zero heap allocation.
    ///
    /// Examples:
    /// - `"tcp!127.0.0.1!8080"`
    /// - `"tcp!localhost!http"`
    /// - `"tls!api.github.com!https"`
    /// - `"udp!0.0.0.0!5353"`
    /// - `"9p!127.0.0.1!9fs"`
    /// - `"unix!/tmp/tektite.sock"`
    pub fn parse(spec: &'a str) -> Result<Self, DialError> {
        let mut parts = spec.split('!');
        let proto_s = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DialError::InvalidDialString(spec.to_string()))?;

        let proto = match proto_s {
            "tcp" => DialProto::Tcp,
            "udp" => DialProto::Udp,
            "tls" => DialProto::Tls,
            "unix" => DialProto::Unix,
            "9p" | "9p2000" => DialProto::NineP,
            other => return Err(DialError::UnsupportedTransport(other.to_string())),
        };

        if proto == DialProto::Unix {
            let path = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| DialError::InvalidDialString(spec.to_string()))?;
            return Ok(Self {
                proto,
                host: path,
                port: None,
            });
        }

        let host = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DialError::InvalidDialString(spec.to_string()))?;
        let svc = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DialError::InvalidDialString(spec.to_string()))?;
        if parts.next().is_some() {
            return Err(DialError::InvalidDialString(spec.to_string()));
        }
        let port = resolve_service_port(svc)?;
        Ok(Self {
            proto,
            host,
            port: Some(port),
        })
    }

    #[must_use]
    pub fn socket_addr_string(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.to_string(),
        }
    }
}

/// Resolve numeric port or well-known Plan 9 / IANA service name.
pub fn resolve_service_port(svc: &str) -> Result<u16, DialError> {
    if let Ok(p) = svc.parse::<u16>() {
        return Ok(p);
    }
    match svc {
        "ssh" => Ok(22),
        "dns" | "domain" => Ok(53),
        "http" => Ok(80),
        "https" => Ok(443),
        "9fs" | "9p" => Ok(564),
        "mqtt" => Ok(1883),
        "redis" => Ok(6379),
        other => Err(DialError::UnknownService(other.to_string())),
    }
}

// ---------- Plan 9 `CtlDataConn` Unified Socket (TCP + Unix) ----------

enum InnerStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

/// Unified Plan 9 connection exposing both plain-text `ctl` commands and raw `Read`/`Write` data.
pub struct CtlDataConn {
    inner: InnerStream,
    proto: DialProto,
    nodelay: bool,
    timeout_ms: Option<u64>,
}

impl CtlDataConn {
    /// Dial a Plan 9 dial string (`"tcp!host!port"`, `"9p!host!port"`, or `"unix!/path"`).
    pub fn dial(spec: &str) -> Result<Self, DialError> {
        let addr = DialAddr::parse(spec)?;
        match addr.proto {
            DialProto::Tcp | DialProto::NineP => {
                let s = TcpStream::connect(addr.socket_addr_string())?;
                let _ = s.set_nodelay(true);
                Ok(Self {
                    inner: InnerStream::Tcp(s),
                    proto: addr.proto,
                    nodelay: true,
                    timeout_ms: None,
                })
            }
            #[cfg(unix)]
            DialProto::Unix => {
                let s = UnixStream::connect(addr.host)?;
                Ok(Self {
                    inner: InnerStream::Unix(s),
                    proto: DialProto::Unix,
                    nodelay: false,
                    timeout_ms: None,
                })
            }
            #[cfg(not(unix))]
            DialProto::Unix => Err(DialError::UnsupportedTransport("unix".into())),
            DialProto::Udp | DialProto::Tls => Err(DialError::UnsupportedTransport(format!(
                "{:?} requires dedicated UDP/TLS helper",
                addr.proto
            ))),
        }
    }

    /// Execute a Plan 9 plain-text control command (`nodelay on|off`, `timeout <ms>ms`, `hangup`).
    pub fn write_ctl(&mut self, cmd: &str) -> Result<(), DialError> {
        let trimmed = cmd.trim();
        match trimmed {
            "nodelay on" => match &self.inner {
                InnerStream::Tcp(s) => {
                    s.set_nodelay(true)?;
                    self.nodelay = true;
                }
                #[cfg(unix)]
                InnerStream::Unix(_) => {}
            },
            "nodelay off" => match &self.inner {
                InnerStream::Tcp(s) => {
                    s.set_nodelay(false)?;
                    self.nodelay = false;
                }
                #[cfg(unix)]
                InnerStream::Unix(_) => {}
            },
            "hangup" => match &self.inner {
                InnerStream::Tcp(s) => s.shutdown(Shutdown::Both)?,
                #[cfg(unix)]
                InnerStream::Unix(s) => s.shutdown(Shutdown::Both)?,
            },
            other if other.starts_with("timeout ") => {
                let raw = other
                    .trim_start_matches("timeout ")
                    .trim()
                    .trim_end_matches("ms");
                let ms: u64 = raw
                    .parse()
                    .map_err(|_| DialError::InvalidCtl(other.to_string()))?;
                let dur = if ms == 0 {
                    None
                } else {
                    Some(Duration::from_millis(ms))
                };
                match &self.inner {
                    InnerStream::Tcp(s) => {
                        s.set_read_timeout(dur)?;
                        s.set_write_timeout(dur)?;
                    }
                    #[cfg(unix)]
                    InnerStream::Unix(s) => {
                        s.set_read_timeout(dur)?;
                        s.set_write_timeout(dur)?;
                    }
                }
                self.timeout_ms = if ms == 0 { None } else { Some(ms) };
            }
            other => return Err(DialError::InvalidCtl(other.to_string())),
        }
        Ok(())
    }

    #[must_use]
    pub fn read_ctl_status(&self) -> String {
        let peer = match &self.inner {
            InnerStream::Tcp(s) => s
                .peer_addr()
                .map_or_else(|_| "unknown".to_string(), |a| a.to_string()),
            #[cfg(unix)]
            InnerStream::Unix(_) => "unix-peer".to_string(),
        };
        format!(
            "proto={:?}\npeer={peer}\nnodelay={}\ntimeout_ms={}\n",
            self.proto,
            self.nodelay,
            self.timeout_ms.unwrap_or(0),
        )
    }
}

impl Read for CtlDataConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.inner {
            InnerStream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            InnerStream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for CtlDataConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut self.inner {
            InnerStream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            InnerStream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            InnerStream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            InnerStream::Unix(s) => s.flush(),
        }
    }
}

// ---------- Live 9P2000 Transport Over TCP & Unix Sockets ----------

/// Running background 9P2000 server serving a `Namespace` over a live TCP or Unix socket.
pub struct LiveNinePServer {
    pub dial_string: String,
    stop_flag: Arc<AtomicBool>,
    unix_cleanup: Option<PathBuf>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LiveNinePServer {
    /// Announce a live 9P2000 server on `"tcp!127.0.0.1!0"`, `"9p!127.0.0.1!0"`, or `"unix!/path"`.
    pub fn announce(spec: &str, ns: Namespace) -> Result<Self, DialError> {
        let addr = DialAddr::parse(spec)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let shared_ns = Arc::new(Mutex::new(ns));

        match addr.proto {
            DialProto::Tcp | DialProto::NineP => {
                let listener = TcpListener::bind(addr.socket_addr_string())?;
                listener.set_nonblocking(true)?;
                let local = listener.local_addr()?;
                let dial_string = format!("9p!{}!{}", local.ip(), local.port());
                let handle = thread::spawn(move || {
                    while !stop_bg.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_nodelay(true);
                                let ns_clone =
                                    shared_ns.lock().map(|g| g.clone()).unwrap_or_default();
                                thread::spawn(move || serve_9p_stream(&mut stream, ns_clone));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(2));
                            }
                            Err(_) => break,
                        }
                    }
                });
                Ok(Self {
                    dial_string,
                    stop_flag,
                    unix_cleanup: None,
                    handle: Some(handle),
                })
            }
            #[cfg(unix)]
            DialProto::Unix => {
                let sock_path = PathBuf::from(addr.host);
                let _ = std::fs::remove_file(&sock_path);
                let listener = UnixListener::bind(&sock_path)?;
                listener.set_nonblocking(true)?;
                let dial_string = format!("unix!{}", sock_path.display());
                let handle = thread::spawn(move || {
                    while !stop_bg.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                let ns_clone =
                                    shared_ns.lock().map(|g| g.clone()).unwrap_or_default();
                                thread::spawn(move || serve_9p_stream(&mut stream, ns_clone));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(2));
                            }
                            Err(_) => break,
                        }
                    }
                });
                Ok(Self {
                    dial_string,
                    stop_flag,
                    unix_cleanup: Some(sock_path),
                    handle: Some(handle),
                })
            }
            #[cfg(not(unix))]
            DialProto::Unix => Err(DialError::UnsupportedTransport("unix".into())),
            other => Err(DialError::UnsupportedTransport(format!("{other:?}"))),
        }
    }

    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Some(p) = self.unix_cleanup.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for LiveNinePServer {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(p) = self.unix_cleanup.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn serve_9p_stream<S: Read + Write>(stream: &mut S, ns: Namespace) {
    let mut srv = NinePServer::new(ns);
    let mut len_buf = [0u8; 4];
    let mut frame_buf = Vec::with_capacity(4096);
    while stream.read_exact(&mut len_buf).is_ok() {
        let size = u32::from_le_bytes(len_buf) as usize;
        if !(7..=1_048_576).contains(&size) {
            break;
        }
        frame_buf.resize(size, 0);
        frame_buf[0..4].copy_from_slice(&len_buf);
        if stream.read_exact(&mut frame_buf[4..size]).is_err() {
            break;
        }
        let reply = srv.handle_frame(&frame_buf);
        if stream.write_all(&reply).is_err() {
            break;
        }
    }
}

/// Live 9P2000 client speaking directly over a `CtlDataConn` (TCP or Unix domain socket).
pub struct NinePClient {
    conn: CtlDataConn,
    next_tag: u16,
    next_fid: u32,
}

impl NinePClient {
    pub fn dial(spec: &str) -> Result<Self, DialError> {
        let conn = CtlDataConn::dial(spec)?;
        let mut client = Self {
            conn,
            next_tag: 1,
            next_fid: 2,
        };
        let tag1 = client.alloc_tag();
        let _ = client.rpc(NinePMessage::Tversion {
            tag: tag1,
            msize: 65_536,
            version: "9P2000.L".into(),
        })?;
        let tag2 = client.alloc_tag();
        let _ = client.rpc(NinePMessage::Tattach {
            tag: tag2,
            fid: 1,
            aname: "/".into(),
        })?;
        Ok(client)
    }

    fn alloc_tag(&mut self) -> u16 {
        let t = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        t
    }

    fn alloc_fid(&mut self) -> u32 {
        let f = self.next_fid;
        self.next_fid = self.next_fid.wrapping_add(1).max(2);
        f
    }

    fn rpc(&mut self, req: NinePMessage) -> Result<NinePMessage, DialError> {
        let frame = req.encode();
        self.conn.write_all(&frame)?;
        let mut len_buf = [0u8; 4];
        self.conn.read_exact(&mut len_buf)?;
        let size = u32::from_le_bytes(len_buf) as usize;
        if !(7..=1_048_576).contains(&size) {
            return Err(DialError::NineP(format!("invalid reply frame size {size}")));
        }
        let mut buf = vec![0u8; size];
        buf[0..4].copy_from_slice(&len_buf);
        self.conn.read_exact(&mut buf[4..])?;
        let reply = NinePMessage::decode(&buf).map_err(|e| DialError::NineP(e.to_string()))?;
        if let NinePMessage::Rerror { ename, .. } = reply {
            return Err(DialError::NineP(ename));
        }
        Ok(reply)
    }

    fn walk_to(&mut self, path: &str) -> Result<u32, DialError> {
        let fid = self.alloc_fid();
        let tag = self.alloc_tag();
        let names: Vec<String> = path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let _ = self.rpc(NinePMessage::Twalk {
            tag,
            fid: 1,
            newfid: fid,
            names,
        })?;
        Ok(fid)
    }

    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, DialError> {
        let fid = self.walk_to(path)?;
        let read_tag = self.alloc_tag();
        let rep = self.rpc(NinePMessage::Tread {
            tag: read_tag,
            fid,
            offset: 0,
            count: 65_536,
        })?;
        let clunk_tag = self.alloc_tag();
        let _ = self.rpc(NinePMessage::Tclunk {
            tag: clunk_tag,
            fid,
        });
        match rep {
            NinePMessage::Rread { data, .. } => Ok(data),
            other => Err(DialError::NineP(format!("expected Rread, got {other:?}"))),
        }
    }

    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, DialError> {
        let fid = self.walk_to(path)?;
        let write_tag = self.alloc_tag();
        let rep = self.rpc(NinePMessage::Twrite {
            tag: write_tag,
            fid,
            offset: 0,
            data: data.to_vec(),
        })?;
        let clunk_tag = self.alloc_tag();
        let _ = self.rpc(NinePMessage::Tclunk {
            tag: clunk_tag,
            fid,
        });
        match rep {
            NinePMessage::Rwrite { count, .. } => Ok(count),
            other => Err(DialError::NineP(format!("expected Rwrite, got {other:?}"))),
        }
    }

    /// Query 9P2000 `Tstat` metadata for `path`.
    pub fn stat(&mut self, path: &str) -> Result<NinePStat, DialError> {
        let fid = self.walk_to(path)?;
        let tag = self.alloc_tag();
        let rep = self.rpc(NinePMessage::Tstat { tag, fid })?;
        let clunk_tag = self.alloc_tag();
        let _ = self.rpc(NinePMessage::Tclunk {
            tag: clunk_tag,
            fid,
        });
        match rep {
            NinePMessage::Rstat { stat, .. } => Ok(stat),
            other => Err(DialError::NineP(format!("expected Rstat, got {other:?}"))),
        }
    }

    /// Read a 9P2000 directory (`Tread` returning packed `NinePStat` records).
    pub fn list_dir(&mut self, path: &str) -> Result<Vec<NinePStat>, DialError> {
        let raw = self.read_file(path)?;
        NinePStat::decode_dir_entries(&raw).map_err(|e| DialError::NineP(e.to_string()))
    }
}

// ---------- Plan 9 `Plumber` Typed Message Router (`std::plumber`) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlumbMessage {
    pub src: String,
    pub dst: Option<String>,
    pub wdir: String,
    pub kind: String,
    pub attrs: BTreeMap<String, String>,
    pub data: Vec<u8>,
}

impl PlumbMessage {
    #[must_use]
    pub fn text(src: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            src: src.into(),
            dst: None,
            wdir: "/".to_string(),
            kind: "text".to_string(),
            attrs: BTreeMap::new(),
            data: data.into().into_bytes(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PlumbRule {
    pub port: String,
    pub pattern: String,
}

/// Linear-time DFA Plan 9 `Plumber`: routes typed messages to destination ports in O(n) time.
pub struct PlumbRouter {
    rules: Vec<PlumbRule>,
    dfa: DfaRegexSet,
    queues: BTreeMap<String, Vec<PlumbMessage>>,
}

impl PlumbRouter {
    pub fn compile(rules: Vec<PlumbRule>) -> Result<Self, DialError> {
        let patterns: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
        let dfa = DfaRegexSet::compile(patterns).map_err(|e| DialError::Plumber(e.to_string()))?;
        Ok(Self {
            rules,
            dfa,
            queues: BTreeMap::new(),
        })
    }

    /// Route a message to its explicit `dst` or the first matching DFA plumbing rule.
    pub fn plumb(&mut self, msg: PlumbMessage) -> Option<String> {
        let port = if let Some(explicit) = &msg.dst {
            explicit.clone()
        } else {
            let ids = self.dfa.matching_ids(&msg.data);
            let first = *ids.first()?;
            self.rules[first].port.clone()
        };
        self.queues.entry(port.clone()).or_default().push(msg);
        Some(port)
    }

    pub fn drain_port(&mut self, port: &str) -> Vec<PlumbMessage> {
        self.queues.remove(port).unwrap_or_default()
    }

    #[must_use]
    pub fn port_len(&self, port: &str) -> usize {
        self.queues.get(port).map_or(0, Vec::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan9::{BindMode, CtlStatusFs, MemTreeFs};

    #[test]
    fn dial_string_parser_handles_all_plan9_forms() {
        let tcp = DialAddr::parse("tcp!127.0.0.1!http").expect("tcp");
        assert_eq!(tcp.proto, DialProto::Tcp);
        assert_eq!(tcp.host, "127.0.0.1");
        assert_eq!(tcp.port, Some(80));

        let tls = DialAddr::parse("tls!api.github.com!https").expect("tls");
        assert_eq!(tls.proto, DialProto::Tls);
        assert_eq!(tls.port, Some(443));

        let p9 = DialAddr::parse("9p!localhost!9fs").expect("9p");
        assert_eq!(p9.proto, DialProto::NineP);
        assert_eq!(p9.port, Some(564));

        let unix = DialAddr::parse("unix!/tmp/tektite.sock").expect("unix");
        assert_eq!(unix.proto, DialProto::Unix);
        assert_eq!(unix.host, "/tmp/tektite.sock");
        assert_eq!(unix.port, None);
    }

    #[test]
    fn live_ninep_over_tcp_and_unix_sockets() {
        let mut ns = Namespace::new();
        ns.mount(
            "/",
            Arc::new(CtlStatusFs::new("live-9p")),
            BindMode::Replace,
        );
        let kv = Arc::new(MemTreeFs::new());
        kv.insert("hello", b"world");
        ns.mount("/kv", kv, BindMode::Replace);

        // 1. Live TCP 9P2000 session
        let tcp_srv = LiveNinePServer::announce("9p!127.0.0.1!0", ns.clone()).expect("tcp 9p");
        let mut cli = NinePClient::dial(&tcp_srv.dial_string).expect("dial tcp 9p");
        assert_eq!(cli.write_file("/ctl", b"trace on").expect("ctl"), 8);
        let status = String::from_utf8(cli.read_file("/status").expect("status")).expect("utf8");
        assert!(status.contains("service=live-9p"));
        assert!(status.contains("trace=on"));
        assert_eq!(cli.read_file("/kv/hello").expect("kv"), b"world");
        tcp_srv.stop();

        // 2. Live Unix Domain Socket 9P2000 session
        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().expect("tmp");
            let sock = tmp.path().join("svc.9p");
            let spec = format!("unix!{}", sock.display());
            let unix_srv = LiveNinePServer::announce(&spec, ns).expect("unix 9p");
            let mut ucli = NinePClient::dial(&unix_srv.dial_string).expect("dial unix 9p");
            assert_eq!(ucli.read_file("/kv/hello").expect("ukv"), b"world");
            unix_srv.stop();
        }
    }

    #[test]
    fn plan9_plumber_routes_typed_messages_via_dfa() {
        let mut router = PlumbRouter::compile(vec![
            PlumbRule {
                port: "edit".into(),
                pattern: r"^[a-zA-Z0-9_./-]+\.tek:[0-9]+$".into(),
            },
            PlumbRule {
                port: "alert".into(),
                pattern: r"^CRITICAL:".into(),
            },
            PlumbRule {
                port: "web".into(),
                pattern: r"^https?://".into(),
            },
        ])
        .expect("plumber");

        assert_eq!(
            router.plumb(PlumbMessage::text(
                "compiler",
                "examples/24_plan9_namespace_9p.tek:18"
            )),
            Some("edit".into())
        );
        assert_eq!(
            router.plumb(PlumbMessage::text("monitor", "CRITICAL: disk 99%")),
            Some("alert".into())
        );
        assert_eq!(
            router.plumb(PlumbMessage::text("cli", "https://tektite.dev/docs")),
            Some("web".into())
        );
        assert_eq!(router.drain_port("edit").len(), 1);
        assert_eq!(router.drain_port("alert").len(), 1);
        assert_eq!(router.drain_port("web").len(), 1);
    }
}
