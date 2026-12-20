//! Zero-dependency 9P2000.L (Linux `v9fs` dialect) server & client for `fore` and `wedge`.

use crate::linux_sys::resolve_beneath;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const TVERSION: u8 = 100;
const RVERSION: u8 = 101;
const TATTACH: u8 = 104;
const RATTACH: u8 = 105;
const RERROR_L: u8 = 7;
const TWALK: u8 = 110;
const RWALK: u8 = 111;
const TLOPEN: u8 = 12;
const RLOPEN: u8 = 13;
const TREAD: u8 = 116;
const RREAD: u8 = 117;
const TCLUNK: u8 = 120;
const RCLUNK: u8 = 121;
const TGETATTR: u8 = 24;
const RGETATTR: u8 = 25;
const TREADDIR: u8 = 40;
const RREADDIR: u8 = 41;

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
fn put_qid(b: &mut Vec<u8>, is_dir: bool, path_id: u64) {
    b.push(if is_dir { 0x80 } else { 0x00 });
    put_u32(b, 0);
    put_u64(b, path_id);
}

fn read_u16(buf: &[u8], off: &mut usize) -> Option<u16> {
    let v = u16::from_le_bytes(buf.get(*off..*off + 2)?.try_into().ok()?);
    *off += 2;
    Some(v)
}
fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    let v = u32::from_le_bytes(buf.get(*off..*off + 4)?.try_into().ok()?);
    *off += 4;
    Some(v)
}
fn read_u64(buf: &[u8], off: &mut usize) -> Option<u64> {
    let v = u64::from_le_bytes(buf.get(*off..*off + 8)?.try_into().ok()?);
    *off += 8;
    Some(v)
}
fn read_str(buf: &[u8], off: &mut usize) -> Option<String> {
    let n = read_u16(buf, off)? as usize;
    let s = std::str::from_utf8(buf.get(*off..*off + n)?).ok()?;
    *off += n;
    Some(s.to_string())
}

fn wrap_msg(mtype: u8, tag: u16, body: &[u8]) -> Vec<u8> {
    let total = (7 + body.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    put_u32(&mut out, total);
    out.push(mtype);
    put_u16(&mut out, tag);
    out.extend_from_slice(body);
    out
}

fn err_msg(tag: u16, errno: u32) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, errno);
    wrap_msg(RERROR_L, tag, &body)
}

fn path_qid(rel: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in rel.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn read_frame<R: Read>(r: &mut R) -> io::Result<(u8, u16, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    r.read_exact(&mut hdr)?;
    let total = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if !(7..=16 * 1024 * 1024).contains(&total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid 9P size",
        ));
    }
    let mtype = hdr[4];
    let tag = u16::from_le_bytes([hdr[5], hdr[6]]);
    let mut body = vec![0u8; total - 7];
    r.read_exact(&mut body)?;
    Ok((mtype, tag, body))
}

#[derive(Clone)]
pub enum NinePLProvider {
    LocalFs {
        root: PathBuf,
    },
    NixStore {
        store_root: PathBuf,
        allowed: BTreeSet<String>,
    },
}

impl NinePLProvider {
    fn resolve(&self, rel: &str) -> io::Result<PathBuf> {
        let trimmed = rel.trim_start_matches('/');
        match self {
            Self::LocalFs { root } => {
                if trimmed.is_empty() {
                    std::fs::canonicalize(root)
                } else {
                    resolve_beneath(root, Path::new(trimmed))
                }
            }
            Self::NixStore {
                store_root,
                allowed,
            } => {
                if trimmed.is_empty() {
                    return std::fs::canonicalize(store_root);
                }
                let first = trimmed.split('/').next().unwrap_or("");
                if !allowed.contains(first) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "store path not in closure",
                    ));
                }
                resolve_beneath(store_root, Path::new(trimmed))
            }
        }
    }

    fn list_dir(&self, rel: &str) -> io::Result<Vec<String>> {
        let path = self.resolve(rel)?;
        let mut names = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Self::NixStore { allowed, .. } = self
                && rel.trim_matches('/').is_empty()
                && !allowed.contains(&name)
            {
                continue;
            }
            names.push(name);
        }
        names.sort();
        Ok(names)
    }
}

fn handle_conn(mut stream: TcpStream, provider: &NinePLProvider) {
    const MAX_FIDS: usize = 4096;
    const MAX_NWNAME: u16 = 16;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut fids: BTreeMap<u32, String> = BTreeMap::new();
    while let Ok((mtype, tag, body)) = read_frame(&mut stream) {
        let mut off = 0usize;
        let reply = match mtype {
            TVERSION => {
                let msize = read_u32(&body, &mut off).unwrap_or(65536).min(1024 * 1024);
                let mut r = Vec::new();
                put_u32(&mut r, msize);
                put_str(&mut r, "9P2000.L");
                wrap_msg(RVERSION, tag, &r)
            }
            TATTACH => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                if fids.len() >= MAX_FIDS && !fids.contains_key(&fid) {
                    err_msg(tag, 24) // EMFILE
                } else {
                    fids.insert(fid, String::new());
                    let mut r = Vec::new();
                    put_qid(&mut r, true, path_qid(""));
                    wrap_msg(RATTACH, tag, &r)
                }
            }
            TWALK => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                let newfid = read_u32(&body, &mut off).unwrap_or(0);
                let nw = read_u16(&body, &mut off).unwrap_or(0);
                let Some(mut cur) = fids.get(&fid).cloned() else {
                    if stream.write_all(&err_msg(tag, 2)).is_err() || stream.flush().is_err() {
                        break;
                    }
                    continue;
                };
                if nw > MAX_NWNAME || (fids.len() >= MAX_FIDS && !fids.contains_key(&newfid)) {
                    err_msg(tag, 22)
                } else {
                    let mut qids = Vec::new();
                    let mut ok = true;
                    for _ in 0..nw {
                        let Some(seg) = read_str(&body, &mut off) else {
                            ok = false;
                            break;
                        };
                        let next = if cur.is_empty() {
                            seg
                        } else {
                            format!("{cur}/{seg}")
                        };
                        match provider.resolve(&next) {
                            Ok(p) if p.exists() => {
                                qids.push((p.is_dir(), path_qid(&next)));
                                cur = next;
                            }
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        fids.insert(newfid, cur);
                        let mut r = Vec::new();
                        put_u16(&mut r, qids.len() as u16);
                        for (is_dir, qid) in qids {
                            put_qid(&mut r, is_dir, qid);
                        }
                        wrap_msg(RWALK, tag, &r)
                    } else {
                        err_msg(tag, 2)
                    }
                }
            }
            TLOPEN => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                match fids
                    .get(&fid)
                    .cloned()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown fid"))
                    .and_then(|rel| provider.resolve(&rel).map(|p| (rel, p)))
                {
                    Ok((rel, p)) if p.exists() => {
                        let mut r = Vec::new();
                        put_qid(&mut r, p.is_dir(), path_qid(&rel));
                        put_u32(&mut r, 65536);
                        wrap_msg(RLOPEN, tag, &r)
                    }
                    _ => err_msg(tag, 2),
                }
            }
            TREAD => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                let offset = read_u64(&body, &mut off).unwrap_or(0);
                let count = (read_u32(&body, &mut off).unwrap_or(0) as usize).min(16 * 1024 * 1024);
                let read_res: io::Result<Vec<u8>> = (|| {
                    use std::io::Seek as _;
                    let rel = fids
                        .get(&fid)
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown fid"))?;
                    let path = provider.resolve(rel)?;
                    let mut f = std::fs::File::open(path)?;
                    let flen = f.metadata()?.len();
                    if offset >= flen || count == 0 {
                        return Ok(Vec::new());
                    }
                    f.seek(io::SeekFrom::Start(offset))?;
                    let want = (count as u64).min(flen - offset) as usize;
                    let mut buf = Vec::with_capacity(want.min(65536));
                    f.take(want as u64).read_to_end(&mut buf)?;
                    Ok(buf)
                })();
                match read_res {
                    Ok(slice) => {
                        let mut r = Vec::new();
                        put_u32(&mut r, slice.len() as u32);
                        r.extend_from_slice(&slice);
                        wrap_msg(RREAD, tag, &r)
                    }
                    Err(_) => err_msg(tag, 2),
                }
            }
            TGETATTR => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                match fids
                    .get(&fid)
                    .cloned()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown fid"))
                    .and_then(|rel| {
                        let p = provider.resolve(&rel)?;
                        let meta = std::fs::metadata(p)?;
                        Ok((rel, meta))
                    }) {
                    Ok((rel, meta)) => {
                        let mut r = Vec::new();
                        put_u64(&mut r, 0x7ff);
                        put_qid(&mut r, meta.is_dir(), path_qid(&rel));
                        put_u32(&mut r, if meta.is_dir() { 0o040755 } else { 0o100644 });
                        put_u32(&mut r, 0);
                        put_u32(&mut r, 0);
                        put_u64(&mut r, 1);
                        put_u64(&mut r, 0);
                        put_u64(&mut r, meta.len());
                        put_u64(&mut r, 4096);
                        put_u64(&mut r, meta.len().div_ceil(512));
                        wrap_msg(RGETATTR, tag, &r)
                    }
                    Err(_) => err_msg(tag, 2),
                }
            }
            TREADDIR => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                match fids
                    .get(&fid)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown fid"))
                    .and_then(|rel| provider.list_dir(rel))
                {
                    Ok(names) => {
                        let mut data = Vec::new();
                        for (idx, name) in names.iter().enumerate() {
                            put_qid(&mut data, false, path_qid(name));
                            put_u64(&mut data, (idx + 1) as u64);
                            data.push(8);
                            put_str(&mut data, name);
                        }
                        let mut r = Vec::new();
                        put_u32(&mut r, data.len() as u32);
                        r.extend_from_slice(&data);
                        wrap_msg(RREADDIR, tag, &r)
                    }
                    Err(_) => err_msg(tag, 2),
                }
            }
            TCLUNK => {
                let fid = read_u32(&body, &mut off).unwrap_or(0);
                fids.remove(&fid);
                wrap_msg(RCLUNK, tag, &[])
            }
            _ => err_msg(tag, 95),
        };
        if stream.write_all(&reply).is_err() || stream.flush().is_err() {
            break;
        }
    }
}

pub struct LiveNinePLServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LiveNinePLServer {
    pub fn start(provider: NinePLProvider) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let _ = listener.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        handle_conn(stream, &provider);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            port,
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

pub struct NinePLClient {
    stream: TcpStream,
    next_fid: u32,
}

impl NinePLClient {
    pub fn connect(port: u16) -> io::Result<Self> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut vbody = Vec::new();
        put_u32(&mut vbody, 65536);
        put_str(&mut vbody, "9P2000.L");
        stream.write_all(&wrap_msg(TVERSION, 0xffff, &vbody))?;
        let _ = read_frame(&mut stream)?;

        let mut abody = Vec::new();
        put_u32(&mut abody, 1);
        put_u32(&mut abody, u32::MAX);
        put_str(&mut abody, "back9");
        put_str(&mut abody, "");
        put_u32(&mut abody, 0);
        stream.write_all(&wrap_msg(TATTACH, 1, &abody))?;
        let _ = read_frame(&mut stream)?;
        Ok(Self {
            stream,
            next_fid: 2,
        })
    }

    fn walk(&mut self, rel: &str) -> io::Result<u32> {
        let fid = self.next_fid;
        self.next_fid += 1;
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        let mut body = Vec::new();
        put_u32(&mut body, 1);
        put_u32(&mut body, fid);
        put_u16(&mut body, segs.len() as u16);
        for s in &segs {
            put_str(&mut body, s);
        }
        self.stream.write_all(&wrap_msg(TWALK, 2, &body))?;
        let (mtype, _, _) = read_frame(&mut self.stream)?;
        if mtype != RWALK {
            return Err(io::Error::new(io::ErrorKind::NotFound, "9P walk failed"));
        }
        Ok(fid)
    }

    pub fn read_file(&mut self, rel: &str) -> io::Result<Vec<u8>> {
        let fid = self.walk(rel)?;
        let mut ob = Vec::new();
        put_u32(&mut ob, fid);
        put_u32(&mut ob, 0);
        self.stream.write_all(&wrap_msg(TLOPEN, 3, &ob))?;
        let (mt, _, _) = read_frame(&mut self.stream)?;
        if mt != RLOPEN {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lopen failed",
            ));
        }
        let mut rb = Vec::new();
        put_u32(&mut rb, fid);
        put_u64(&mut rb, 0);
        put_u32(&mut rb, 65536);
        self.stream.write_all(&wrap_msg(TREAD, 4, &rb))?;
        let (rt, _, rbody) = read_frame(&mut self.stream)?;
        if rt != RREAD {
            return Err(io::Error::other("read failed"));
        }
        let mut off = 0usize;
        let n = read_u32(&rbody, &mut off).unwrap_or(0) as usize;
        Ok(rbody.get(off..off + n).unwrap_or_default().to_vec())
    }

    pub fn stat_size(&mut self, rel: &str) -> io::Result<u64> {
        let fid = self.walk(rel)?;
        let mut gb = Vec::new();
        put_u32(&mut gb, fid);
        put_u64(&mut gb, 0x7ff);
        self.stream.write_all(&wrap_msg(TGETATTR, 5, &gb))?;
        let (gt, _, gbody) = read_frame(&mut self.stream)?;
        if gt != RGETATTR || gbody.len() < 57 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "getattr failed"));
        }
        Ok(u64::from_le_bytes(
            gbody[49..57].try_into().unwrap_or([0; 8]),
        ))
    }

    pub fn readdir_count(&mut self, rel: &str) -> io::Result<usize> {
        let fid = self.walk(rel)?;
        let mut db = Vec::new();
        put_u32(&mut db, fid);
        put_u64(&mut db, 0);
        put_u32(&mut db, 65536);
        self.stream.write_all(&wrap_msg(TREADDIR, 6, &db))?;
        let (dt, _, dbody) = read_frame(&mut self.stream)?;
        if dt != RREADDIR {
            return Err(io::Error::other("readdir failed"));
        }
        let mut off = 0usize;
        let len = read_u32(&dbody, &mut off).unwrap_or(0) as usize;
        let end = (off + len).min(dbody.len());
        let mut count = 0usize;
        while off < end {
            if off + 22 > end {
                break;
            }
            off += 22; // qid(13) + offset(8) + type(1)
            let Some(_) = read_str(&dbody, &mut off) else {
                break;
            };
            count += 1;
        }
        Ok(count)
    }
}
