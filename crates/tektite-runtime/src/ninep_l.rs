//! 9P2000.L (Linux `v9fs` dialect) protocol codec, TCP/Unix server, client, and providers:
//! - `LocalFsProvider` (for `fore`): confined to root via `resolve_beneath`
//! - `NixStoreProvider` (for `wedge`): read-only virtual `/nix/store` serving an explicit closure

use crate::stdlib_abi::{get_str_cloned, insert_str};
use crate::sys_raw::resolve_beneath;
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

// 9P2000.L message type constants (Linux `include/net/9p/9p.h`)
pub const TLERROR: u8 = 6;
pub const RLERROR: u8 = 7;
pub const TLOPEN: u8 = 12;
pub const RLOPEN: u8 = 13;
pub const TREADLINK: u8 = 22;
pub const RREADLINK: u8 = 23;
pub const TGETATTR: u8 = 24;
pub const RGETATTR: u8 = 25;
pub const TREADDIR: u8 = 40;
pub const RREADDIR: u8 = 41;
pub const TVERSION: u8 = 100;
pub const RVERSION: u8 = 101;
pub const TATTACH: u8 = 104;
pub const RATTACH: u8 = 105;
pub const TWALK: u8 = 110;
pub const RWALK: u8 = 111;
pub const TREAD: u8 = 116;
pub const RREAD: u8 = 117;
pub const TWRITE: u8 = 118;
pub const RWRITE: u8 = 119;
pub const TCLUNK: u8 = 120;
pub const RCLUNK: u8 = 121;

pub const ENOENT: u32 = 2;
pub const EIO: u32 = 5;
pub const EACCES: u32 = 13;
pub const EROFS: u32 = 30;
pub const EINVAL: u32 = 22;

#[derive(Debug, Clone)]
pub struct NinePLAttr {
    pub mode: u32,
    pub size: u64,
    pub is_dir: bool,
}

pub trait NinePLProvider: Send + Sync {
    fn getattr(&self, rel_path: &str) -> Result<NinePLAttr, u32>;
    fn read_file(&self, rel_path: &str, offset: u64, count: u32) -> Result<Vec<u8>, u32>;
    fn write_file(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<u32, u32>;
    fn readdir(&self, rel_path: &str) -> Result<Vec<String>, u32>;
    fn readlink(&self, rel_path: &str) -> Result<String, u32>;
}

/// Confined local directory provider for `fore` (rejects `..` and symlink escapes).
pub struct LocalFsProvider {
    root: PathBuf,
}

impl LocalFsProvider {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf, u32> {
        let trimmed = rel.trim_start_matches('/');
        if trimmed.is_empty() {
            return std::fs::canonicalize(&self.root).map_err(|_| ENOENT);
        }
        resolve_beneath(&self.root, Path::new(trimmed)).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                EACCES
            } else {
                ENOENT
            }
        })
    }
}

impl NinePLProvider for LocalFsProvider {
    fn getattr(&self, rel_path: &str) -> Result<NinePLAttr, u32> {
        let p = self.resolve(rel_path)?;
        let meta = std::fs::metadata(&p).map_err(|_| ENOENT)?;
        let is_dir = meta.is_dir();
        let mode = if is_dir { 0o040_755 } else { 0o100_644 };
        Ok(NinePLAttr {
            mode,
            size: meta.len(),
            is_dir,
        })
    }

    fn read_file(&self, rel_path: &str, offset: u64, count: u32) -> Result<Vec<u8>, u32> {
        use std::io::{Read, Seek, SeekFrom};
        let p = self.resolve(rel_path)?;
        let mut f = std::fs::File::open(&p).map_err(|_| ENOENT)?;
        let meta = f.metadata().map_err(|_| ENOENT)?;
        if !meta.file_type().is_file() {
            return Err(EACCES);
        }
        let max_read = (count as usize).min(16 * 1024 * 1024);
        if offset >= meta.len() || max_read == 0 {
            return Ok(Vec::new());
        }
        f.seek(SeekFrom::Start(offset)).map_err(|_| EINVAL)?;
        let mut out = Vec::with_capacity(max_read.min(65536));
        f.take(max_read as u64)
            .read_to_end(&mut out)
            .map_err(|_| EIO)?;
        Ok(out)
    }

    fn write_file(&self, rel_path: &str, offset: u64, data: &[u8]) -> Result<u32, u32> {
        use std::io::{Seek, SeekFrom, Write};
        const MAX_WRITE_OFFSET: u64 = 64 * 1024 * 1024;
        if offset > MAX_WRITE_OFFSET || data.len() > 16 * 1024 * 1024 {
            return Err(EINVAL);
        }
        let p = self.resolve(rel_path)?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&p)
            .map_err(|_| EACCES)?;
        if let Ok(meta) = f.metadata()
            && !meta.file_type().is_file()
        {
            return Err(EACCES);
        }
        f.seek(SeekFrom::Start(offset)).map_err(|_| EINVAL)?;
        f.write_all(data).map_err(|_| EIO)?;
        Ok(data.len() as u32)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<String>, u32> {
        let p = self.resolve(rel_path)?;
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&p).map_err(|_| ENOENT)?.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                out.push(name.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    fn readlink(&self, rel_path: &str) -> Result<String, u32> {
        let p = self.resolve(rel_path)?;
        std::fs::read_link(&p)
            .map(|t| t.to_string_lossy().into_owned())
            .map_err(|_| EINVAL)
    }
}

/// Read-only virtual `/nix/store` closure provider for `wedge` (only exposes allowed store entries).
pub struct NixStoreProvider {
    store_root: PathBuf,
    allowed_entries: BTreeSet<String>,
}

impl NixStoreProvider {
    #[must_use]
    pub fn new(store_root: PathBuf, allowed_entries: BTreeSet<String>) -> Self {
        Self {
            store_root,
            allowed_entries,
        }
    }

    fn resolve_allowed(&self, rel: &str) -> Result<PathBuf, u32> {
        let trimmed = rel.trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(self.store_root.clone());
        }
        let top = trimmed.split('/').next().unwrap_or("");
        if !self.allowed_entries.contains(top) {
            return Err(ENOENT);
        }
        resolve_beneath(&self.store_root, Path::new(trimmed)).map_err(|_| ENOENT)
    }
}

impl NinePLProvider for NixStoreProvider {
    fn getattr(&self, rel_path: &str) -> Result<NinePLAttr, u32> {
        let trimmed = rel_path.trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(NinePLAttr {
                mode: 0o040_555,
                size: self.allowed_entries.len() as u64,
                is_dir: true,
            });
        }
        let p = self.resolve_allowed(rel_path)?;
        let meta = std::fs::metadata(&p).map_err(|_| ENOENT)?;
        Ok(NinePLAttr {
            mode: if meta.is_dir() { 0o040_555 } else { 0o100_555 },
            size: meta.len(),
            is_dir: meta.is_dir(),
        })
    }

    fn read_file(&self, rel_path: &str, offset: u64, count: u32) -> Result<Vec<u8>, u32> {
        use std::io::Seek as _;
        let p = self.resolve_allowed(rel_path)?;
        let mut f = std::fs::File::open(&p).map_err(|_| ENOENT)?;
        let flen = f.metadata().map_err(|_| EIO)?.len();
        if offset >= flen || count == 0 {
            return Ok(Vec::new());
        }
        f.seek(io::SeekFrom::Start(offset)).map_err(|_| EIO)?;
        let want = u64::from(count).min(16 * 1024 * 1024).min(flen - offset);
        let mut buf = Vec::with_capacity((want as usize).min(65_536));
        f.take(want).read_to_end(&mut buf).map_err(|_| EIO)?;
        Ok(buf)
    }

    fn write_file(&self, _rel_path: &str, _offset: u64, _data: &[u8]) -> Result<u32, u32> {
        Err(EROFS)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<String>, u32> {
        let trimmed = rel_path.trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(self.allowed_entries.iter().cloned().collect());
        }
        let p = self.resolve_allowed(rel_path)?;
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&p).map_err(|_| ENOENT)?.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                out.push(name.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    fn readlink(&self, rel_path: &str) -> Result<String, u32> {
        let p = self.resolve_allowed(rel_path)?;
        std::fs::read_link(&p)
            .map(|t| t.to_string_lossy().into_owned())
            .map_err(|_| EINVAL)
    }
}

// ---------- Wire framing helpers (9P2000.L little-endian) ----------

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_str(b: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let n = bytes.len().min(u16::MAX as usize);
    put_u16(b, n as u16);
    b.extend_from_slice(&bytes[..n]);
}
fn put_qid(b: &mut Vec<u8>, is_dir: bool, path_hash: u64) {
    b.push(if is_dir { 0x80 } else { 0x00 });
    put_u32(b, 0);
    put_u64(b, path_hash);
}
fn wrap_9p(msg_type: u8, tag: u16, body: &[u8]) -> Vec<u8> {
    let total = (7 + body.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    put_u32(&mut out, total);
    out.push(msg_type);
    put_u16(&mut out, tag);
    out.extend_from_slice(body);
    out
}

fn read_9p_frame<R: Read>(r: &mut R) -> io::Result<(u8, u16, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    r.read_exact(&mut hdr)?;
    let total = u32::from_le_bytes(hdr[0..4].try_into().unwrap_or([0; 4])) as usize;
    if !(7..=16 * 1024 * 1024).contains(&total) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad 9P.L size"));
    }
    let mut body = vec![0u8; total - 7];
    r.read_exact(&mut body)?;
    let tag = u16::from_le_bytes([hdr[5], hdr[6]]);
    Ok((hdr[4], tag, body))
}

fn get_u16(b: &[u8], off: &mut usize) -> Result<u16, u32> {
    let s: [u8; 2] = b
        .get(*off..*off + 2)
        .ok_or(EINVAL)?
        .try_into()
        .map_err(|_| EINVAL)?;
    *off += 2;
    Ok(u16::from_le_bytes(s))
}
fn get_u32(b: &[u8], off: &mut usize) -> Result<u32, u32> {
    let s: [u8; 4] = b
        .get(*off..*off + 4)
        .ok_or(EINVAL)?
        .try_into()
        .map_err(|_| EINVAL)?;
    *off += 4;
    Ok(u32::from_le_bytes(s))
}
fn get_u64(b: &[u8], off: &mut usize) -> Result<u64, u32> {
    let s: [u8; 8] = b
        .get(*off..*off + 8)
        .ok_or(EINVAL)?
        .try_into()
        .map_err(|_| EINVAL)?;
    *off += 8;
    Ok(u64::from_le_bytes(s))
}
fn get_str(b: &[u8], off: &mut usize) -> Result<String, u32> {
    let len = get_u16(b, off)? as usize;
    let slice = b.get(*off..*off + len).ok_or(EINVAL)?;
    *off += len;
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn hash_path(p: &str) -> u64 {
    let h = blake3::hash(p.as_bytes());
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap_or([0; 8]))
}

fn handle_9pl_conn(mut stream: TcpStream, provider: Arc<dyn NinePLProvider>) {
    const MAX_FIDS: usize = 4096;
    const MAX_NWNAME: usize = 16;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let mut fids: HashMap<u32, String> = HashMap::new();
    while let Ok((mtype, tag, body)) = read_9p_frame(&mut stream) {
        let mut off = 0usize;
        let resp = match mtype {
            TVERSION => {
                let msize = get_u32(&body, &mut off).unwrap_or(65_536);
                let _ver = get_str(&body, &mut off).unwrap_or_default();
                let mut r = Vec::new();
                put_u32(&mut r, msize.min(1_048_576));
                put_str(&mut r, "9P2000.L");
                wrap_9p(RVERSION, tag, &r)
            }
            TATTACH => {
                let fid = get_u32(&body, &mut off).unwrap_or(0);
                if fids.len() >= MAX_FIDS && !fids.contains_key(&fid) {
                    let mut r = Vec::new();
                    put_u32(&mut r, EINVAL);
                    wrap_9p(RLERROR, tag, &r)
                } else {
                    fids.insert(fid, String::new());
                    let mut r = Vec::new();
                    put_qid(&mut r, true, hash_path("/"));
                    wrap_9p(RATTACH, tag, &r)
                }
            }
            TWALK => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let newfid = get_u32(&body, &mut off)?;
                    let nwname = get_u16(&body, &mut off)? as usize;
                    if nwname > MAX_NWNAME
                        || (fids.len() >= MAX_FIDS && !fids.contains_key(&newfid))
                    {
                        return Err(EINVAL);
                    }
                    let mut cur = fids.get(&fid).cloned().ok_or(ENOENT)?;
                    let mut qids = Vec::new();
                    for _ in 0..nwname {
                        let seg = get_str(&body, &mut off)?;
                        if cur.is_empty() {
                            cur = seg;
                        } else {
                            cur = format!("{cur}/{seg}");
                        }
                        let attr = provider.getattr(&cur)?;
                        qids.push((attr.is_dir, hash_path(&cur)));
                    }
                    fids.insert(newfid, cur);
                    let mut r = Vec::new();
                    put_u16(&mut r, qids.len() as u16);
                    for (is_dir, h) in qids {
                        put_qid(&mut r, is_dir, h);
                    }
                    Ok(wrap_9p(RWALK, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TLOPEN => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let path = fids.get(&fid).ok_or(ENOENT)?;
                    let attr = provider.getattr(path)?;
                    let mut r = Vec::new();
                    put_qid(&mut r, attr.is_dir, hash_path(path));
                    put_u32(&mut r, 65_536);
                    Ok(wrap_9p(RLOPEN, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TGETATTR => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let _mask = get_u64(&body, &mut off)?;
                    let path = fids.get(&fid).ok_or(ENOENT)?;
                    let attr = provider.getattr(path)?;
                    let mut r = Vec::new();
                    put_u64(&mut r, 0x07FF); // valid mask
                    put_qid(&mut r, attr.is_dir, hash_path(path));
                    put_u32(&mut r, attr.mode);
                    put_u32(&mut r, 0); // uid
                    put_u32(&mut r, 0); // gid
                    put_u64(&mut r, 1); // nlink
                    put_u64(&mut r, 0); // rdev
                    put_u64(&mut r, attr.size);
                    put_u64(&mut r, 4096); // blksize
                    put_u64(&mut r, attr.size.div_ceil(512)); // blocks
                    Ok(wrap_9p(RGETATTR, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TREAD => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let offset = get_u64(&body, &mut off)?;
                    let count = get_u32(&body, &mut off)?;
                    let path = fids.get(&fid).ok_or(ENOENT)?;
                    let data = provider.read_file(path, offset, count)?;
                    let mut r = Vec::new();
                    put_u32(&mut r, data.len() as u32);
                    r.extend_from_slice(&data);
                    Ok(wrap_9p(RREAD, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TWRITE => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let offset = get_u64(&body, &mut off)?;
                    let count = get_u32(&body, &mut off)? as usize;
                    let data = body.get(off..off + count).ok_or(EINVAL)?;
                    let path = fids.get(&fid).ok_or(ENOENT)?;
                    let written = provider.write_file(path, offset, data)?;
                    let mut r = Vec::new();
                    put_u32(&mut r, written);
                    Ok(wrap_9p(RWRITE, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TREADDIR => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let _offset = get_u64(&body, &mut off)?;
                    let _count = get_u32(&body, &mut off)?;
                    let path = fids.get(&fid).ok_or(ENOENT)?;
                    let entries = provider.readdir(path)?;
                    let mut payload = Vec::new();
                    for (i, name) in entries.iter().enumerate() {
                        put_qid(&mut payload, false, hash_path(name));
                        put_u64(&mut payload, (i + 1) as u64);
                        payload.push(0); // dtype
                        put_str(&mut payload, name);
                    }
                    let mut r = Vec::new();
                    put_u32(&mut r, payload.len() as u32);
                    r.extend_from_slice(&payload);
                    Ok(wrap_9p(RREADDIR, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TREADLINK => {
                let res = (|| -> Result<Vec<u8>, u32> {
                    let fid = get_u32(&body, &mut off)?;
                    let path = fids.get(&fid).ok_or(ENOENT)?;
                    let target = provider.readlink(path)?;
                    let mut r = Vec::new();
                    put_str(&mut r, &target);
                    Ok(wrap_9p(RREADLINK, tag, &r))
                })();
                res.unwrap_or_else(|e| {
                    let mut r = Vec::new();
                    put_u32(&mut r, e);
                    wrap_9p(RLERROR, tag, &r)
                })
            }
            TCLUNK => {
                if let Ok(fid) = get_u32(&body, &mut off) {
                    fids.remove(&fid);
                }
                wrap_9p(RCLUNK, tag, &[])
            }
            _ => {
                let mut r = Vec::new();
                put_u32(&mut r, EINVAL);
                wrap_9p(RLERROR, tag, &r)
            }
        };
        if stream.write_all(&resp).is_err() {
            break;
        }
    }
}

pub struct NinePLServerHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl NinePLServerHandle {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

pub fn spawn_ninep_l_server(provider: Arc<dyn NinePLProvider>) -> io::Result<NinePLServerHandle> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = Arc::clone(&shutdown);
    crate::stdlib_abi::mark_multithreaded();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            if sh.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(stream) = conn {
                let prov = Arc::clone(&provider);
                std::thread::spawn(move || handle_9pl_conn(stream, prov));
            }
        }
    });
    Ok(NinePLServerHandle { addr, shutdown })
}

/// Live 9P2000.L client speaking over TCP.
pub struct NinePLClient {
    stream: TcpStream,
    next_fid: u32,
}

impl NinePLClient {
    pub fn connect(addr: SocketAddr) -> io::Result<Self> {
        let mut stream = TcpStream::connect(addr)?;
        let mut vbody = Vec::new();
        put_u32(&mut vbody, 65_536);
        put_str(&mut vbody, "9P2000.L");
        stream.write_all(&wrap_9p(TVERSION, 0xFFFF, &vbody))?;
        let (rtype, _, _) = read_9p_frame(&mut stream)?;
        if rtype != RVERSION {
            return Err(io::Error::other("9P2000.L Tversion rejected"));
        }
        let mut abody = Vec::new();
        put_u32(&mut abody, 0);
        put_u32(&mut abody, u32::MAX);
        put_str(&mut abody, "root");
        put_str(&mut abody, "");
        put_u32(&mut abody, 0);
        stream.write_all(&wrap_9p(TATTACH, 1, &abody))?;
        let (rtype, _, _) = read_9p_frame(&mut stream)?;
        if rtype != RATTACH {
            return Err(io::Error::other("9P2000.L Tattach rejected"));
        }
        Ok(Self {
            stream,
            next_fid: 1,
        })
    }

    fn walk(&mut self, rel_path: &str) -> Result<u32, u32> {
        let fid = self.next_fid;
        self.next_fid += 1;
        let segs: Vec<&str> = rel_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let mut b = Vec::new();
        put_u32(&mut b, 0);
        put_u32(&mut b, fid);
        put_u16(&mut b, segs.len() as u16);
        for s in segs {
            put_str(&mut b, s);
        }
        self.stream
            .write_all(&wrap_9p(TWALK, 2, &b))
            .map_err(|_| EINVAL)?;
        let (rtype, _, rbody) = read_9p_frame(&mut self.stream).map_err(|_| EINVAL)?;
        if rtype == RLERROR {
            let mut o = 0;
            return Err(get_u32(&rbody, &mut o).unwrap_or(ENOENT));
        }
        Ok(fid)
    }

    pub fn read_file(&mut self, rel_path: &str) -> Result<Vec<u8>, u32> {
        let fid = self.walk(rel_path)?;
        let mut lb = Vec::new();
        put_u32(&mut lb, fid);
        put_u32(&mut lb, 0);
        self.stream
            .write_all(&wrap_9p(TLOPEN, 3, &lb))
            .map_err(|_| EINVAL)?;
        let (rtype, _, rbody) = read_9p_frame(&mut self.stream).map_err(|_| EINVAL)?;
        if rtype == RLERROR {
            let mut o = 0;
            return Err(get_u32(&rbody, &mut o).unwrap_or(ENOENT));
        }
        let mut rb = Vec::new();
        put_u32(&mut rb, fid);
        put_u64(&mut rb, 0);
        put_u32(&mut rb, 65_536);
        self.stream
            .write_all(&wrap_9p(TREAD, 4, &rb))
            .map_err(|_| EINVAL)?;
        let (rtype, _, rbody) = read_9p_frame(&mut self.stream).map_err(|_| EINVAL)?;
        if rtype == RLERROR {
            let mut o = 0;
            return Err(get_u32(&rbody, &mut o).unwrap_or(ENOENT));
        }
        let mut o = 0;
        let count = get_u32(&rbody, &mut o)? as usize;
        Ok(rbody.get(o..o + count).unwrap_or(&[]).to_vec())
    }

    pub fn stat_size(&mut self, rel_path: &str) -> Result<u64, u32> {
        let fid = self.walk(rel_path)?;
        let mut b = Vec::new();
        put_u32(&mut b, fid);
        put_u64(&mut b, 0x07FF);
        self.stream
            .write_all(&wrap_9p(TGETATTR, 5, &b))
            .map_err(|_| EINVAL)?;
        let (rtype, _, rbody) = read_9p_frame(&mut self.stream).map_err(|_| EINVAL)?;
        if rtype == RLERROR {
            let mut o = 0;
            return Err(get_u32(&rbody, &mut o).unwrap_or(ENOENT));
        }
        // valid(8) + qid(13) + mode(4) + uid(4) + gid(4) + nlink(8) + rdev(8) = 49
        let mut o = 49;
        get_u64(&rbody, &mut o)
    }

    pub fn readdir_names(&mut self, rel_path: &str) -> Result<Vec<String>, u32> {
        let fid = self.walk(rel_path)?;
        let mut b = Vec::new();
        put_u32(&mut b, fid);
        put_u64(&mut b, 0);
        put_u32(&mut b, 65_536);
        self.stream
            .write_all(&wrap_9p(TREADDIR, 6, &b))
            .map_err(|_| EINVAL)?;
        let (rtype, _, rbody) = read_9p_frame(&mut self.stream).map_err(|_| EINVAL)?;
        if rtype == RLERROR {
            let mut o = 0;
            return Err(get_u32(&rbody, &mut o).unwrap_or(ENOENT));
        }
        let mut o = 0;
        let total = get_u32(&rbody, &mut o)? as usize;
        let end = (o + total).min(rbody.len());
        let mut names = Vec::new();
        while o + 22 <= end {
            o += 13 + 8 + 1; // qid + offset + dtype
            if let Ok(name) = get_str(&rbody, &mut o) {
                names.push(name);
            } else {
                break;
            }
        }
        Ok(names)
    }
}

// ---------- C-ABI Intrinsics for `.tek` (`std::ninep_l`) ----------

static NEXT_9PL_ID: AtomicI64 = AtomicI64::new(1);
static NINEPL_TABLE: OnceLock<Mutex<HashMap<i64, NinePLServerHandle>>> = OnceLock::new();

fn ninepl_table() -> &'static Mutex<HashMap<i64, NinePLServerHandle>> {
    NINEPL_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_serve_local(root_id: i64) -> i64 {
    let Some(root) = get_str_cloned(root_id) else {
        return -1;
    };
    let prov = Arc::new(LocalFsProvider::new(PathBuf::from(root)));
    let Ok(handle) = spawn_ninep_l_server(prov) else {
        return -2;
    };
    let id = NEXT_9PL_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut t) = ninepl_table().lock() {
        t.insert(id, handle);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_serve_nix_closure(store_root_id: i64, csv_entries_id: i64) -> i64 {
    let (Some(root), Some(csv)) = (
        get_str_cloned(store_root_id),
        get_str_cloned(csv_entries_id),
    ) else {
        return -1;
    };
    let allowed: BTreeSet<String> = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let prov = Arc::new(NixStoreProvider::new(PathBuf::from(root), allowed));
    let Ok(handle) = spawn_ninep_l_server(prov) else {
        return -2;
    };
    let id = NEXT_9PL_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut t) = ninepl_table().lock() {
        t.insert(id, handle);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_port(srv_id: i64) -> i64 {
    ninepl_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv_id).map(|h| i64::from(h.addr.port())))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_read_str(srv_id: i64, rel_path_id: i64) -> i64 {
    let Some(rel) = get_str_cloned(rel_path_id) else {
        return insert_str(String::new());
    };
    let Some(addr) = ninepl_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv_id).map(|h| h.addr))
    else {
        return insert_str(String::new());
    };
    let Ok(mut client) = NinePLClient::connect(addr) else {
        return insert_str(String::new());
    };
    match client.read_file(&rel) {
        Ok(bytes) => insert_str(String::from_utf8_lossy(&bytes).into_owned()),
        Err(_) => insert_str(String::new()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_stat_size(srv_id: i64, rel_path_id: i64) -> i64 {
    let Some(rel) = get_str_cloned(rel_path_id) else {
        return -1;
    };
    let Some(addr) = ninepl_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv_id).map(|h| h.addr))
    else {
        return -2;
    };
    let Ok(mut client) = NinePLClient::connect(addr) else {
        return -3;
    };
    client.stat_size(&rel).map_or(-4, |s| s as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_readdir_count(srv_id: i64, rel_path_id: i64) -> i64 {
    let Some(rel) = get_str_cloned(rel_path_id) else {
        return -1;
    };
    let Some(addr) = ninepl_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv_id).map(|h| h.addr))
    else {
        return -2;
    };
    let Ok(mut client) = NinePLClient::connect(addr) else {
        return -3;
    };
    client.readdir_names(&rel).map_or(-4, |v| v.len() as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_stop(srv_id: i64) -> i64 {
    if let Ok(mut t) = ninepl_table().lock()
        && let Some(h) = t.remove(&srv_id)
    {
        h.stop();
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ninep_l_local_confinement_and_nix_closure_filtering() {
        let td = tempfile::tempdir().expect("td");
        let root = td.path().join("store");
        std::fs::create_dir_all(root.join("aaa-strace/bin")).expect("mkdir");
        std::fs::create_dir_all(root.join("bbb-secret/bin")).expect("mkdir");
        std::fs::write(root.join("aaa-strace/bin/strace"), b"ELF-strace").expect("write");
        std::fs::write(root.join("bbb-secret/bin/secret"), b"nope").expect("write");

        // 1. LocalFsProvider blocks traversal (`../`)
        let local_srv = spawn_ninep_l_server(Arc::new(LocalFsProvider::new(root.clone()))).unwrap();
        let mut c = NinePLClient::connect(local_srv.addr).unwrap();
        assert_eq!(c.read_file("aaa-strace/bin/strace").unwrap(), b"ELF-strace");
        assert_eq!(c.read_file("../outside"), Err(EACCES));
        local_srv.stop();

        // 2. NixStoreProvider serves ONLY allowed closure paths and rejects writes (EROFS)
        let allowed = BTreeSet::from(["aaa-strace".to_string()]);
        let nix_srv = spawn_ninep_l_server(Arc::new(NixStoreProvider::new(root, allowed))).unwrap();
        let mut nc = NinePLClient::connect(nix_srv.addr).unwrap();
        assert_eq!(nc.readdir_names("").unwrap(), vec!["aaa-strace"]);
        assert_eq!(
            nc.read_file("aaa-strace/bin/strace").unwrap(),
            b"ELF-strace"
        );
        assert_eq!(nc.read_file("bbb-secret/bin/secret"), Err(ENOENT));
        nix_srv.stop();
    }
}
