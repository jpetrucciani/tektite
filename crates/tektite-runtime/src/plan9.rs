#![forbid(unsafe_code)]

//! Plan 9 & Unix-philosophy runtime primitives (`std::ns`, `std::ninep`):
//! - **Per-Process Capability Namespaces (`Namespace`)**: User-space `bind` / `mount`
//!   with Plan 9 union semantics (`Replace`, `Before`, `After`) — zero root required.
//! - **Synthetic Control/Status Filesystems (`CtlStatusFs`, `MemTreeFs`)**:
//!   Plan 9's `ctl`/`status`/`trace` pattern so any Tektite service is inspectable
//!   and controllable via plain-text files (`cat /status`, `echo "trace on" > /ctl`).
//! - **9P2000 Wire Codec & In-Process Server (`NinePHeader`, `NinePMessage`, `NinePServer`)**:
//!   Little-endian `[size: u32, kind: u8, tag: u16]` framing dispatching directly onto
//!   a capability-scoped `Namespace`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use thiserror::Error;

// ---------- Plan 9 Synthetic Filesystem Trait ----------

#[derive(Debug, Error)]
pub enum Plan9Error {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("invalid control command: {0}")]
    InvalidCtl(String),
    #[error("9P2000 wire framing error: {0}")]
    Wire(String),
    #[error("unknown fid: {0}")]
    UnknownFid(u32),
}

/// A Plan 9 synthetic filesystem mountable into a per-process `Namespace`.
pub trait SyntheticFs: Send + Sync {
    /// Read file contents at relative `path` (leading `/` stripped) from `offset`.
    fn read(&self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>, Plan9Error>;
    /// Write bytes to file at relative `path`.
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, Plan9Error>;
    /// List immediate child names under directory `path` (`""` = mount root).
    fn list(&self, path: &str) -> Result<Vec<String>, Plan9Error>;
    /// Return true if `path` exists in this synthetic filesystem.
    fn exists(&self, path: &str) -> bool;
}

// ---------- Per-Process Capability Namespace (`std::ns`) ----------

/// Plan 9 `bind(2)` / `mount(2)` union precedence flags (`MREPL`, `MBEFORE`, `MAFTER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    /// Replace any existing mounts at the target prefix (`MREPL`).
    Replace,
    /// Search this mount *before* existing mounts at the same prefix (`MBEFORE`).
    Before,
    /// Search this mount *after* existing mounts at the same prefix (`MAFTER`).
    After,
}

#[derive(Clone)]
struct MountEntry {
    prefix: String,
    fs: Arc<dyn SyntheticFs>,
}

/// Private, per-process Plan 9 union namespace composable with Tektite's `Fs` effect.
#[derive(Clone, Default)]
pub struct Namespace {
    mounts: Vec<MountEntry>,
}

impl Namespace {
    #[must_use]
    pub fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    fn normalize(path: &str) -> String {
        let mut segs: Vec<&str> = Vec::new();
        for seg in path.trim().split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segs.pop();
                }
                s => segs.push(s),
            }
        }
        if segs.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segs.join("/"))
        }
    }

    /// Mount a `SyntheticFs` at `prefix` with Plan 9 union semantics.
    pub fn mount(&mut self, prefix: &str, fs: Arc<dyn SyntheticFs>, mode: BindMode) {
        let norm = Self::normalize(prefix);
        match mode {
            BindMode::Replace => {
                self.mounts.retain(|m| m.prefix != norm);
                self.mounts.push(MountEntry { prefix: norm, fs });
            }
            BindMode::Before => {
                self.mounts.insert(0, MountEntry { prefix: norm, fs });
            }
            BindMode::After => {
                self.mounts.push(MountEntry { prefix: norm, fs });
            }
        }
    }

    /// Unmount all filesystems mounted at `prefix`.
    pub fn unmount(&mut self, prefix: &str) {
        let norm = Self::normalize(prefix);
        self.mounts.retain(|m| m.prefix != norm);
    }

    /// Resolve matching mounts by longest-prefix match, preserving union order for ties.
    fn resolve(&self, path: &str) -> Vec<(&MountEntry, String)> {
        let norm = Self::normalize(path);
        let mut best_len = 0usize;
        let mut matches = Vec::new();
        for m in &self.mounts {
            let rel = if m.prefix == "/" {
                Some(norm.trim_start_matches('/').to_string())
            } else if norm == m.prefix {
                Some(String::new())
            } else {
                norm.strip_prefix(&format!("{}/", m.prefix))
                    .map(str::to_string)
            };
            if let Some(rel) = rel {
                let plen = m.prefix.len();
                if plen > best_len {
                    best_len = plen;
                    matches.clear();
                    matches.push((m, rel));
                } else if plen == best_len {
                    matches.push((m, rel));
                }
            }
        }
        matches
    }

    pub fn read(&self, path: &str) -> Result<Vec<u8>, Plan9Error> {
        self.read_at(path, 0, u32::MAX)
    }

    pub fn read_at(&self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>, Plan9Error> {
        let candidates = self.resolve(path);
        for (m, rel) in candidates {
            if m.fs.exists(&rel) {
                return m.fs.read(&rel, offset, count);
            }
        }
        Err(Plan9Error::NotFound(Self::normalize(path)))
    }

    pub fn write(&self, path: &str, data: &[u8]) -> Result<u32, Plan9Error> {
        self.write_at(path, 0, data)
    }

    pub fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, Plan9Error> {
        let candidates = self.resolve(path);
        // Prefer an existing target in union order, otherwise the first mount.
        for (m, rel) in &candidates {
            if m.fs.exists(rel) {
                return m.fs.write(rel, offset, data);
            }
        }
        if let Some((m, rel)) = candidates.first() {
            return m.fs.write(rel, offset, data);
        }
        Err(Plan9Error::NotFound(Self::normalize(path)))
    }

    /// Union directory listing across all matching mounts + mounted child mountpoints.
    pub fn list(&self, path: &str) -> Result<Vec<String>, Plan9Error> {
        let norm = Self::normalize(path);
        let mut names = BTreeSet::new();
        let candidates = self.resolve(&norm);
        for (m, rel) in candidates {
            if let Ok(entries) = m.fs.list(&rel) {
                names.extend(entries);
            }
        }
        // Also surface sub-mountpoints mounted directly beneath `norm`.
        let dir_prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{norm}/")
        };
        for m in &self.mounts {
            if let Some(rest) = m.prefix.strip_prefix(&dir_prefix)
                && let Some(first) = rest.split('/').next()
                && !first.is_empty()
            {
                names.insert(first.to_string());
            }
        }
        Ok(names.into_iter().collect())
    }
}

// ---------- Built-in Synthetic Filesystems ----------

/// Plan 9 `ctl` / `status` / `trace` synthetic control filesystem.
///
/// Exposes:
/// - `ctl`: write plain-text commands (`"trace on"`, `"trace off"`, `"level <lvl>"`, `"reset"`)
/// - `status`: read live key=value status summary
/// - `trace`: read live Perfetto-compatible flight-recorder JSON
pub struct CtlStatusFs {
    service_name: String,
    state: Mutex<CtlState>,
}

struct CtlState {
    trace_enabled: bool,
    log_level: String,
    commands_handled: u64,
    last_command: String,
}

impl CtlStatusFs {
    #[must_use]
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            state: Mutex::new(CtlState {
                trace_enabled: false,
                log_level: "info".to_string(),
                commands_handled: 0,
                last_command: "init".to_string(),
            }),
        }
    }
}

impl SyntheticFs for CtlStatusFs {
    fn read(&self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>, Plan9Error> {
        let bytes = match path {
            "status" => {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| Plan9Error::Wire("lock".into()))?;
                format!(
                    "service={}\ntrace={}\nlevel={}\ncommands={}\nlast_cmd={}\n",
                    self.service_name,
                    if st.trace_enabled { "on" } else { "off" },
                    st.log_level,
                    st.commands_handled,
                    st.last_command,
                )
                .into_bytes()
            }
            "ctl" => {
                b"commands: trace on | trace off | level <debug|info|warn|error> | reset\n".to_vec()
            }
            "trace" => {
                let json = crate::global_flight_recorder()
                    .lock()
                    .map(|fr| fr.export_perfetto_json().to_string())
                    .unwrap_or_else(|_| "[]".to_string());
                json.into_bytes()
            }
            _ => return Err(Plan9Error::NotFound(path.to_string())),
        };
        Ok(slice_window(&bytes, offset, count))
    }

    fn write(&self, path: &str, _offset: u64, data: &[u8]) -> Result<u32, Plan9Error> {
        if path != "ctl" {
            return Err(Plan9Error::PermissionDenied(format!(
                "`{path}` is read-only; write commands to `ctl`"
            )));
        }
        let cmd = std::str::from_utf8(data)
            .map_err(|_| Plan9Error::InvalidCtl("non-UTF-8 ctl command".into()))?
            .trim();
        let mut st = self
            .state
            .lock()
            .map_err(|_| Plan9Error::Wire("lock".into()))?;
        match cmd {
            "trace on" => {
                st.trace_enabled = true;
                if let Ok(fr) = crate::global_flight_recorder().lock() {
                    let _ = fr.begin_span("plan9.ctl.trace_on", "plan9");
                }
            }
            "trace off" => {
                st.trace_enabled = false;
                if let Ok(fr) = crate::global_flight_recorder().lock() {
                    fr.end_span("plan9.ctl.trace_on", "plan9");
                }
            }
            "reset" => {
                st.trace_enabled = false;
                st.log_level = "info".to_string();
                st.commands_handled = 0;
                st.last_command = "reset".to_string();
                return Ok(data.len() as u32);
            }
            other if other.starts_with("level ") => {
                let lvl = other.trim_start_matches("level ").trim();
                if matches!(lvl, "debug" | "info" | "warn" | "error") {
                    st.log_level = lvl.to_string();
                } else {
                    return Err(Plan9Error::InvalidCtl(format!("unknown log level `{lvl}`")));
                }
            }
            other => return Err(Plan9Error::InvalidCtl(other.to_string())),
        }
        st.commands_handled += 1;
        st.last_command = cmd.to_string();
        Ok(data.len() as u32)
    }

    fn list(&self, path: &str) -> Result<Vec<String>, Plan9Error> {
        if path.is_empty() {
            Ok(vec!["ctl".into(), "status".into(), "trace".into()])
        } else {
            Ok(Vec::new())
        }
    }

    fn exists(&self, path: &str) -> bool {
        matches!(path, "" | "ctl" | "status" | "trace")
    }
}

/// In-memory synthetic key-value / config file tree (mountable at `/kv`, `/config`, etc.).
#[derive(Default)]
pub struct MemTreeFs {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemTreeFs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, path: &str, data: impl Into<Vec<u8>>) {
        if let Ok(mut map) = self.files.lock() {
            map.insert(path.trim_matches('/').to_string(), data.into());
        }
    }
}

impl SyntheticFs for MemTreeFs {
    fn read(&self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>, Plan9Error> {
        let key = path.trim_matches('/');
        let map = self
            .files
            .lock()
            .map_err(|_| Plan9Error::Wire("lock".into()))?;
        let data = map
            .get(key)
            .ok_or_else(|| Plan9Error::NotFound(key.to_string()))?;
        Ok(slice_window(data, offset, count))
    }

    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, Plan9Error> {
        const MAX_MEM_FILE_BYTES: usize = 16 * 1024 * 1024;
        let off = usize::try_from(offset)
            .map_err(|_| Plan9Error::Wire("write offset overflow".into()))?;
        let end = off
            .checked_add(data.len())
            .filter(|&e| e <= MAX_MEM_FILE_BYTES)
            .ok_or_else(|| Plan9Error::Wire("write exceeds 16 MiB memory file cap".into()))?;
        let key = path.trim_matches('/').to_string();
        let mut map = self
            .files
            .lock()
            .map_err(|_| Plan9Error::Wire("lock".into()))?;
        let entry = map.entry(key).or_default();
        if off == 0 {
            entry.clear();
            entry.extend_from_slice(data);
        } else {
            if entry.len() < end {
                entry.resize(end, 0);
            }
            entry[off..end].copy_from_slice(data);
        }
        Ok(data.len() as u32)
    }

    fn list(&self, path: &str) -> Result<Vec<String>, Plan9Error> {
        let prefix = path.trim_matches('/');
        let map = self
            .files
            .lock()
            .map_err(|_| Plan9Error::Wire("lock".into()))?;
        let mut out = BTreeSet::new();
        for key in map.keys() {
            let rest = if prefix.is_empty() {
                Some(key.as_str())
            } else {
                key.strip_prefix(&format!("{prefix}/"))
            };
            if let Some(rest) = rest
                && let Some(first) = rest.split('/').next()
                && !first.is_empty()
            {
                out.insert(first.to_string());
            }
        }
        Ok(out.into_iter().collect())
    }

    fn exists(&self, path: &str) -> bool {
        let key = path.trim_matches('/');
        if key.is_empty() {
            return true;
        }
        self.files.lock().is_ok_and(|map| {
            map.contains_key(key) || map.keys().any(|k| k.starts_with(&format!("{key}/")))
        })
    }
}

fn slice_window(data: &[u8], offset: u64, count: u32) -> Vec<u8> {
    let off = offset as usize;
    if off >= data.len() {
        return Vec::new();
    }
    let end = off.saturating_add(count as usize).min(data.len());
    data[off..end].to_vec()
}

// ---------- 9P2000 Wire Codec & Dispatch Server (`std::ninep`) ----------

pub const NINEP_HEADER_SIZE: usize = 7;

pub mod ninep_type {
    pub const TVERSION: u8 = 100;
    pub const RVERSION: u8 = 101;
    pub const TATTACH: u8 = 104;
    pub const RATTACH: u8 = 105;
    pub const RERROR: u8 = 107;
    pub const TWALK: u8 = 110;
    pub const RWALK: u8 = 111;
    pub const TOPEN: u8 = 112;
    pub const ROPEN: u8 = 113;
    pub const TREAD: u8 = 116;
    pub const RREAD: u8 = 117;
    pub const TWRITE: u8 = 118;
    pub const RWRITE: u8 = 119;
    pub const TCLUNK: u8 = 120;
    pub const RCLUNK: u8 = 121;
    pub const TSTAT: u8 = 124;
    pub const RSTAT: u8 = 125;
    pub const TWSTAT: u8 = 126;
    pub const RWSTAT: u8 = 127;
}

/// Plan 9 9P2000 `Stat` wire record (compatible with Linux `mount -t 9p` / `9pfuse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NinePStat {
    pub qid_type: u8, // 0x80 = DMDIR, 0x00 = regular file
    pub qid_path: u64,
    pub mode: u32,
    pub length: u64,
    pub name: String,
    pub uid: String,
    pub gid: String,
}

impl NinePStat {
    #[must_use]
    pub fn file(name: impl Into<String>, qid_path: u64, length: u64) -> Self {
        Self {
            qid_type: 0x00,
            qid_path,
            mode: 0o644,
            length,
            name: name.into(),
            uid: "tektite".to_string(),
            gid: "tektite".to_string(),
        }
    }

    #[must_use]
    pub fn dir(name: impl Into<String>, qid_path: u64) -> Self {
        Self {
            qid_type: 0x80,
            qid_path,
            mode: 0x8000_0000 | 0o755,
            length: 0,
            name: name.into(),
            uid: "tektite".to_string(),
            gid: "tektite".to_string(),
        }
    }

    /// Encode into the canonical 9P2000 `stat[n]` little-endian byte format.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = Vec::with_capacity(64 + self.name.len());
        inner.extend_from_slice(&0u16.to_le_bytes()); // type[2]
        inner.extend_from_slice(&0u32.to_le_bytes()); // dev[4]
        inner.push(self.qid_type);
        inner.extend_from_slice(&0u32.to_le_bytes());
        inner.extend_from_slice(&self.qid_path.to_le_bytes());
        inner.extend_from_slice(&self.mode.to_le_bytes());
        inner.extend_from_slice(&0u32.to_le_bytes());
        inner.extend_from_slice(&0u32.to_le_bytes());
        inner.extend_from_slice(&self.length.to_le_bytes());
        push_9p_str(&mut inner, &self.name);
        push_9p_str(&mut inner, &self.uid);
        push_9p_str(&mut inner, &self.gid);
        push_9p_str(&mut inner, &self.uid);
        let mut out = Vec::with_capacity(2 + inner.len());
        out.extend_from_slice(&(inner.len() as u16).to_le_bytes());
        out.extend_from_slice(&inner);
        out
    }

    pub fn decode(cur: &mut &[u8]) -> Result<Self, Plan9Error> {
        let sz = take_u16(cur)? as usize;
        if cur.len() < sz {
            return Err(Plan9Error::Wire("truncated 9P stat entry".into()));
        }
        let mut s = &cur[..sz];
        *cur = &cur[sz..];
        let _ty = take_u16(&mut s)?;
        let _dev = take_u32(&mut s)?;
        let qid_type = take_u8(&mut s)?;
        let _qid_ver = take_u32(&mut s)?;
        let qid_path = take_u64(&mut s)?;
        let mode = take_u32(&mut s)?;
        let _atime = take_u32(&mut s)?;
        let _mtime = take_u32(&mut s)?;
        let length = take_u64(&mut s)?;
        let name = take_9p_str(&mut s)?;
        let uid = take_9p_str(&mut s)?;
        let gid = take_9p_str(&mut s)?;
        let _muid = take_9p_str(&mut s)?;
        Ok(Self {
            qid_type,
            qid_path,
            mode,
            length,
            name,
            uid,
            gid,
        })
    }

    pub fn decode_dir_entries(mut data: &[u8]) -> Result<Vec<Self>, Plan9Error> {
        let mut out = Vec::new();
        while !data.is_empty() {
            out.push(Self::decode(&mut data)?);
        }
        Ok(out)
    }
}

/// 7-byte little-endian 9P2000 wire header (`size[4] type[1] tag[2]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NinePHeader {
    pub size: u32,
    pub msg_type: u8,
    pub tag: u16,
}

impl NinePHeader {
    pub fn decode(buf: &[u8]) -> Result<Self, Plan9Error> {
        if buf.len() < NINEP_HEADER_SIZE {
            return Err(Plan9Error::Wire("truncated 9P header".into()));
        }
        let size = u32::from_le_bytes(buf[0..4].try_into().unwrap_or([0; 4]));
        let msg_type = buf[4];
        let tag = u16::from_le_bytes(buf[5..7].try_into().unwrap_or([0; 2]));
        if (size as usize) < NINEP_HEADER_SIZE || (size as usize) > buf.len() {
            return Err(Plan9Error::Wire(format!(
                "invalid 9P frame size {size} for buffer len {}",
                buf.len()
            )));
        }
        Ok(Self {
            size,
            msg_type,
            tag,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NinePMessage {
    Tversion {
        tag: u16,
        msize: u32,
        version: String,
    },
    Rversion {
        tag: u16,
        msize: u32,
        version: String,
    },
    Tattach {
        tag: u16,
        fid: u32,
        aname: String,
    },
    Rattach {
        tag: u16,
        qid_path: u64,
    },
    Twalk {
        tag: u16,
        fid: u32,
        newfid: u32,
        names: Vec<String>,
    },
    Rwalk {
        tag: u16,
        walked: u16,
    },
    Topen {
        tag: u16,
        fid: u32,
        mode: u8,
    },
    Ropen {
        tag: u16,
        iounit: u32,
    },
    Tread {
        tag: u16,
        fid: u32,
        offset: u64,
        count: u32,
    },
    Rread {
        tag: u16,
        data: Vec<u8>,
    },
    Twrite {
        tag: u16,
        fid: u32,
        offset: u64,
        data: Vec<u8>,
    },
    Rwrite {
        tag: u16,
        count: u32,
    },
    Tclunk {
        tag: u16,
        fid: u32,
    },
    Rclunk {
        tag: u16,
    },
    Tstat {
        tag: u16,
        fid: u32,
    },
    Rstat {
        tag: u16,
        stat: NinePStat,
    },
    Twstat {
        tag: u16,
        fid: u32,
        stat: NinePStat,
    },
    Rwstat {
        tag: u16,
    },
    Rerror {
        tag: u16,
        ename: String,
    },
}

impl NinePMessage {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(64);
        let (msg_type, tag) = match self {
            Self::Tversion {
                tag,
                msize,
                version,
            } => {
                body.extend_from_slice(&msize.to_le_bytes());
                push_9p_str(&mut body, version);
                (ninep_type::TVERSION, *tag)
            }
            Self::Rversion {
                tag,
                msize,
                version,
            } => {
                body.extend_from_slice(&msize.to_le_bytes());
                push_9p_str(&mut body, version);
                (ninep_type::RVERSION, *tag)
            }
            Self::Tattach { tag, fid, aname } => {
                body.extend_from_slice(&fid.to_le_bytes());
                push_9p_str(&mut body, aname);
                (ninep_type::TATTACH, *tag)
            }
            Self::Rattach { tag, qid_path } => {
                body.extend_from_slice(&qid_path.to_le_bytes());
                (ninep_type::RATTACH, *tag)
            }
            Self::Twalk {
                tag,
                fid,
                newfid,
                names,
            } => {
                body.extend_from_slice(&fid.to_le_bytes());
                body.extend_from_slice(&newfid.to_le_bytes());
                body.extend_from_slice(&(names.len() as u16).to_le_bytes());
                for n in names {
                    push_9p_str(&mut body, n);
                }
                (ninep_type::TWALK, *tag)
            }
            Self::Rwalk { tag, walked } => {
                body.extend_from_slice(&walked.to_le_bytes());
                (ninep_type::RWALK, *tag)
            }
            Self::Topen { tag, fid, mode } => {
                body.extend_from_slice(&fid.to_le_bytes());
                body.push(*mode);
                (ninep_type::TOPEN, *tag)
            }
            Self::Ropen { tag, iounit } => {
                body.extend_from_slice(&iounit.to_le_bytes());
                (ninep_type::ROPEN, *tag)
            }
            Self::Tread {
                tag,
                fid,
                offset,
                count,
            } => {
                body.extend_from_slice(&fid.to_le_bytes());
                body.extend_from_slice(&offset.to_le_bytes());
                body.extend_from_slice(&count.to_le_bytes());
                (ninep_type::TREAD, *tag)
            }
            Self::Rread { tag, data } => {
                body.extend_from_slice(&(data.len() as u32).to_le_bytes());
                body.extend_from_slice(data);
                (ninep_type::RREAD, *tag)
            }
            Self::Twrite {
                tag,
                fid,
                offset,
                data,
            } => {
                body.extend_from_slice(&fid.to_le_bytes());
                body.extend_from_slice(&offset.to_le_bytes());
                body.extend_from_slice(&(data.len() as u32).to_le_bytes());
                body.extend_from_slice(data);
                (ninep_type::TWRITE, *tag)
            }
            Self::Rwrite { tag, count } => {
                body.extend_from_slice(&count.to_le_bytes());
                (ninep_type::RWRITE, *tag)
            }
            Self::Tclunk { tag, fid } => {
                body.extend_from_slice(&fid.to_le_bytes());
                (ninep_type::TCLUNK, *tag)
            }
            Self::Rclunk { tag } => (ninep_type::RCLUNK, *tag),
            Self::Tstat { tag, fid } => {
                body.extend_from_slice(&fid.to_le_bytes());
                (ninep_type::TSTAT, *tag)
            }
            Self::Rstat { tag, stat } => {
                let enc = stat.encode();
                body.extend_from_slice(&(enc.len() as u16).to_le_bytes());
                body.extend_from_slice(&enc);
                (ninep_type::RSTAT, *tag)
            }
            Self::Twstat { tag, fid, stat } => {
                body.extend_from_slice(&fid.to_le_bytes());
                let enc = stat.encode();
                body.extend_from_slice(&(enc.len() as u16).to_le_bytes());
                body.extend_from_slice(&enc);
                (ninep_type::TWSTAT, *tag)
            }
            Self::Rwstat { tag } => (ninep_type::RWSTAT, *tag),
            Self::Rerror { tag, ename } => {
                push_9p_str(&mut body, ename);
                (ninep_type::RERROR, *tag)
            }
        };

        let size = (NINEP_HEADER_SIZE + body.len()) as u32;
        let mut frame = Vec::with_capacity(size as usize);
        frame.extend_from_slice(&size.to_le_bytes());
        frame.push(msg_type);
        frame.extend_from_slice(&tag.to_le_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Plan9Error> {
        let hdr = NinePHeader::decode(buf)?;
        let mut cur = &buf[NINEP_HEADER_SIZE..hdr.size as usize];
        let tag = hdr.tag;
        match hdr.msg_type {
            ninep_type::TVERSION => Ok(Self::Tversion {
                tag,
                msize: take_u32(&mut cur)?,
                version: take_9p_str(&mut cur)?,
            }),
            ninep_type::RVERSION => Ok(Self::Rversion {
                tag,
                msize: take_u32(&mut cur)?,
                version: take_9p_str(&mut cur)?,
            }),
            ninep_type::TATTACH => Ok(Self::Tattach {
                tag,
                fid: take_u32(&mut cur)?,
                aname: take_9p_str(&mut cur)?,
            }),
            ninep_type::RATTACH => Ok(Self::Rattach {
                tag,
                qid_path: take_u64(&mut cur)?,
            }),
            ninep_type::TWALK => {
                let fid = take_u32(&mut cur)?;
                let newfid = take_u32(&mut cur)?;
                let nwname = take_u16(&mut cur)? as usize;
                let mut names = Vec::with_capacity(nwname);
                for _ in 0..nwname {
                    names.push(take_9p_str(&mut cur)?);
                }
                Ok(Self::Twalk {
                    tag,
                    fid,
                    newfid,
                    names,
                })
            }
            ninep_type::RWALK => Ok(Self::Rwalk {
                tag,
                walked: take_u16(&mut cur)?,
            }),
            ninep_type::TOPEN => Ok(Self::Topen {
                tag,
                fid: take_u32(&mut cur)?,
                mode: take_u8(&mut cur)?,
            }),
            ninep_type::ROPEN => Ok(Self::Ropen {
                tag,
                iounit: take_u32(&mut cur)?,
            }),
            ninep_type::TREAD => Ok(Self::Tread {
                tag,
                fid: take_u32(&mut cur)?,
                offset: take_u64(&mut cur)?,
                count: take_u32(&mut cur)?,
            }),
            ninep_type::RREAD => {
                let len = take_u32(&mut cur)? as usize;
                if cur.len() < len {
                    return Err(Plan9Error::Wire("truncated Rread payload".into()));
                }
                Ok(Self::Rread {
                    tag,
                    data: cur[..len].to_vec(),
                })
            }
            ninep_type::TWRITE => {
                let fid = take_u32(&mut cur)?;
                let offset = take_u64(&mut cur)?;
                let len = take_u32(&mut cur)? as usize;
                if cur.len() < len {
                    return Err(Plan9Error::Wire("truncated Twrite payload".into()));
                }
                Ok(Self::Twrite {
                    tag,
                    fid,
                    offset,
                    data: cur[..len].to_vec(),
                })
            }
            ninep_type::RWRITE => Ok(Self::Rwrite {
                tag,
                count: take_u32(&mut cur)?,
            }),
            ninep_type::TCLUNK => Ok(Self::Tclunk {
                tag,
                fid: take_u32(&mut cur)?,
            }),
            ninep_type::RCLUNK => Ok(Self::Rclunk { tag }),
            ninep_type::TSTAT => Ok(Self::Tstat {
                tag,
                fid: take_u32(&mut cur)?,
            }),
            ninep_type::RSTAT => {
                let _total_sz = take_u16(&mut cur)?;
                let stat = NinePStat::decode(&mut cur)?;
                Ok(Self::Rstat { tag, stat })
            }
            ninep_type::TWSTAT => {
                let fid = take_u32(&mut cur)?;
                let _total_sz = take_u16(&mut cur)?;
                let stat = NinePStat::decode(&mut cur)?;
                Ok(Self::Twstat { tag, fid, stat })
            }
            ninep_type::RWSTAT => Ok(Self::Rwstat { tag }),
            ninep_type::RERROR => Ok(Self::Rerror {
                tag,
                ename: take_9p_str(&mut cur)?,
            }),
            other => Err(Plan9Error::Wire(format!(
                "unknown 9P2000 message type {other}"
            ))),
        }
    }
}

/// In-process 9P2000 server exposing a capability-scoped `Namespace`.
pub struct NinePServer {
    ns: Namespace,
    fids: BTreeMap<u32, String>,
    msize: u32,
}

impl NinePServer {
    #[must_use]
    pub fn new(ns: Namespace) -> Self {
        Self {
            ns,
            fids: BTreeMap::new(),
            msize: 65_536,
        }
    }

    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.ns
    }

    /// Handle a single raw 9P2000 wire request frame and return the raw reply frame.
    pub fn handle_frame(&mut self, req_frame: &[u8]) -> Vec<u8> {
        let req = match NinePMessage::decode(req_frame) {
            Ok(m) => m,
            Err(e) => {
                return NinePMessage::Rerror {
                    tag: 0,
                    ename: e.to_string(),
                }
                .encode();
            }
        };
        self.handle_message(req).encode()
    }

    pub fn handle_message(&mut self, msg: NinePMessage) -> NinePMessage {
        match msg {
            NinePMessage::Tversion {
                tag,
                msize,
                version,
            } => {
                self.msize = msize.clamp(4096, 1_048_576);
                let negotiated = if version.starts_with("9P2000") {
                    version
                } else {
                    "9P2000.L".to_string()
                };
                NinePMessage::Rversion {
                    tag,
                    msize: self.msize,
                    version: negotiated,
                }
            }
            NinePMessage::Tattach { tag, fid, aname } => {
                let root = Namespace::normalize(&aname);
                self.fids.insert(fid, root);
                NinePMessage::Rattach { tag, qid_path: 1 }
            }
            NinePMessage::Twalk {
                tag,
                fid,
                newfid,
                names,
            } => {
                let Some(base) = self.fids.get(&fid).cloned() else {
                    return NinePMessage::Rerror {
                        tag,
                        ename: Plan9Error::UnknownFid(fid).to_string(),
                    };
                };
                let mut cur = base;
                for name in &names {
                    if name == ".." {
                        if let Some((parent, _)) = cur.rsplit_once('/') {
                            cur = if parent.is_empty() {
                                "/".to_string()
                            } else {
                                parent.to_string()
                            };
                        }
                    } else if cur == "/" {
                        cur = format!("/{name}");
                    } else {
                        cur = format!("{cur}/{name}");
                    }
                }
                self.fids.insert(newfid, cur);
                NinePMessage::Rwalk {
                    tag,
                    walked: names.len() as u16,
                }
            }
            NinePMessage::Topen { tag, fid, .. } => {
                if !self.fids.contains_key(&fid) {
                    return NinePMessage::Rerror {
                        tag,
                        ename: Plan9Error::UnknownFid(fid).to_string(),
                    };
                }
                NinePMessage::Ropen {
                    tag,
                    iounit: self.msize.saturating_sub(24),
                }
            }
            NinePMessage::Tread {
                tag,
                fid,
                offset,
                count,
            } => {
                let Some(path) = self.fids.get(&fid) else {
                    return NinePMessage::Rerror {
                        tag,
                        ename: Plan9Error::UnknownFid(fid).to_string(),
                    };
                };
                match self.ns.read_at(path, offset, count) {
                    Ok(data) => NinePMessage::Rread { tag, data },
                    Err(_) => match self.ns.list(path) {
                        Ok(entries) if !entries.is_empty() || path == "/" => {
                            let mut packed = Vec::new();
                            for (idx, name) in entries.iter().enumerate() {
                                let child_path = if path == "/" {
                                    format!("/{name}")
                                } else {
                                    format!("{path}/{name}")
                                };
                                let st = match self.ns.read(&child_path) {
                                    Ok(b) => {
                                        NinePStat::file(name, (idx as u64) + 10, b.len() as u64)
                                    }
                                    Err(_) => NinePStat::dir(name, (idx as u64) + 10),
                                };
                                packed.extend_from_slice(&st.encode());
                            }
                            NinePMessage::Rread {
                                tag,
                                data: slice_window(&packed, offset, count),
                            }
                        }
                        Ok(_) => NinePMessage::Rerror {
                            tag,
                            ename: Plan9Error::NotFound(path.clone()).to_string(),
                        },
                        Err(e) => NinePMessage::Rerror {
                            tag,
                            ename: e.to_string(),
                        },
                    },
                }
            }
            NinePMessage::Twrite {
                tag,
                fid,
                offset,
                data,
            } => {
                let Some(path) = self.fids.get(&fid) else {
                    return NinePMessage::Rerror {
                        tag,
                        ename: Plan9Error::UnknownFid(fid).to_string(),
                    };
                };
                match self.ns.write_at(path, offset, &data) {
                    Ok(count) => NinePMessage::Rwrite { tag, count },
                    Err(e) => NinePMessage::Rerror {
                        tag,
                        ename: e.to_string(),
                    },
                }
            }
            NinePMessage::Tclunk { tag, fid } => {
                self.fids.remove(&fid);
                NinePMessage::Rclunk { tag }
            }
            NinePMessage::Tstat { tag, fid } => {
                let Some(path) = self.fids.get(&fid) else {
                    return NinePMessage::Rerror {
                        tag,
                        ename: Plan9Error::UnknownFid(fid).to_string(),
                    };
                };
                let name = path
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/");
                let qid_path = u64::from_le_bytes(
                    blake3::hash(path.as_bytes()).as_bytes()[..8]
                        .try_into()
                        .unwrap_or([0; 8]),
                );
                let stat = match self.ns.read(path) {
                    Ok(bytes) => NinePStat::file(name, qid_path, bytes.len() as u64),
                    Err(_) => NinePStat::dir(name, qid_path),
                };
                NinePMessage::Rstat { tag, stat }
            }
            NinePMessage::Twstat { tag, fid, .. } => {
                if !self.fids.contains_key(&fid) {
                    return NinePMessage::Rerror {
                        tag,
                        ename: Plan9Error::UnknownFid(fid).to_string(),
                    };
                }
                NinePMessage::Rwstat { tag }
            }
            other => NinePMessage::Rerror {
                tag: 0,
                ename: format!("unsupported 9P client request: {other:?}"),
            },
        }
    }
}

fn push_9p_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn take_u8(cur: &mut &[u8]) -> Result<u8, Plan9Error> {
    if cur.is_empty() {
        return Err(Plan9Error::Wire("unexpected EOF reading u8".into()));
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn take_u16(cur: &mut &[u8]) -> Result<u16, Plan9Error> {
    if cur.len() < 2 {
        return Err(Plan9Error::Wire("unexpected EOF reading u16".into()));
    }
    let v = u16::from_le_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(v)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, Plan9Error> {
    if cur.len() < 4 {
        return Err(Plan9Error::Wire("unexpected EOF reading u32".into()));
    }
    let v = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn take_u64(cur: &mut &[u8]) -> Result<u64, Plan9Error> {
    if cur.len() < 8 {
        return Err(Plan9Error::Wire("unexpected EOF reading u64".into()));
    }
    let v = u64::from_le_bytes(cur[0..8].try_into().unwrap_or([0; 8]));
    *cur = &cur[8..];
    Ok(v)
}

fn take_9p_str(cur: &mut &[u8]) -> Result<String, Plan9Error> {
    let len = take_u16(cur)? as usize;
    if cur.len() < len {
        return Err(Plan9Error::Wire("unexpected EOF reading 9P string".into()));
    }
    let s = std::str::from_utf8(&cur[..len])
        .map_err(|_| Plan9Error::Wire("invalid UTF-8 in 9P string".into()))?
        .to_string();
    *cur = &cur[len..];
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan9_union_namespace_precedence_works() {
        let base = Arc::new(MemTreeFs::new());
        base.insert("app.toml", b"env = \"prod\"\n");
        base.insert("base.txt", b"base-only");

        let overlay = Arc::new(MemTreeFs::new());
        overlay.insert("app.toml", b"env = \"dev-override\"\n");
        overlay.insert("dev.txt", b"overlay-only");

        let mut ns = Namespace::new();
        ns.mount("/config", base, BindMode::Replace);
        ns.mount("/config", overlay, BindMode::Before);

        assert_eq!(
            ns.read("/config/app.toml").expect("override"),
            b"env = \"dev-override\"\n"
        );
        assert_eq!(
            ns.read("/config/base.txt").expect("fallthrough"),
            b"base-only"
        );
        assert_eq!(
            ns.list("/config").expect("union list"),
            vec!["app.toml", "base.txt", "dev.txt"]
        );
    }

    #[test]
    fn ninep2000_ctl_status_trace_and_kv_session() {
        let mut ns = Namespace::new();
        ns.mount(
            "/",
            Arc::new(CtlStatusFs::new("tektite-gateway")),
            BindMode::Replace,
        );
        let kv = Arc::new(MemTreeFs::new());
        kv.insert("version", b"0.1.0");
        ns.mount("/kv", kv, BindMode::Replace);

        let mut srv = NinePServer::new(ns);

        // 1. Negotiate 9P2000.L + attach root
        let rver = NinePMessage::decode(
            &srv.handle_frame(
                &NinePMessage::Tversion {
                    tag: 1,
                    msize: 65_536,
                    version: "9P2000.L".into(),
                }
                .encode(),
            ),
        )
        .expect("rver");
        assert!(matches!(rver, NinePMessage::Rversion { tag: 1, .. }));

        let _ = srv.handle_frame(
            &NinePMessage::Tattach {
                tag: 2,
                fid: 1,
                aname: "/".into(),
            }
            .encode(),
        );

        // 2. Walk to /ctl and write `trace on` + `level debug`
        let _ = srv.handle_frame(
            &NinePMessage::Twalk {
                tag: 3,
                fid: 1,
                newfid: 2,
                names: vec!["ctl".into()],
            }
            .encode(),
        );
        let rwrite = NinePMessage::decode(
            &srv.handle_frame(
                &NinePMessage::Twrite {
                    tag: 4,
                    fid: 2,
                    offset: 0,
                    data: b"trace on\n".to_vec(),
                }
                .encode(),
            ),
        )
        .expect("rwrite");
        assert_eq!(rwrite, NinePMessage::Rwrite { tag: 4, count: 9 });

        // 3. Walk to /status and verify live state changed
        let _ = srv.handle_frame(
            &NinePMessage::Twalk {
                tag: 5,
                fid: 1,
                newfid: 3,
                names: vec!["status".into()],
            }
            .encode(),
        );
        let rread = NinePMessage::decode(
            &srv.handle_frame(
                &NinePMessage::Tread {
                    tag: 6,
                    fid: 3,
                    offset: 0,
                    count: 4096,
                }
                .encode(),
            ),
        )
        .expect("rread");
        if let NinePMessage::Rread { data, .. } = rread {
            let status = String::from_utf8(data).expect("utf8");
            assert!(status.contains("service=tektite-gateway"));
            assert!(status.contains("trace=on"));
        } else {
            panic!("expected Rread");
        }

        // 4. Walk to /kv/version
        let _ = srv.handle_frame(
            &NinePMessage::Twalk {
                tag: 7,
                fid: 1,
                newfid: 4,
                names: vec!["kv".into(), "version".into()],
            }
            .encode(),
        );
        let rkv = NinePMessage::decode(
            &srv.handle_frame(
                &NinePMessage::Tread {
                    tag: 8,
                    fid: 4,
                    offset: 0,
                    count: 64,
                }
                .encode(),
            ),
        )
        .expect("rkv");
        assert_eq!(
            rkv,
            NinePMessage::Rread {
                tag: 8,
                data: b"0.1.0".to_vec()
            }
        );
    }
}
