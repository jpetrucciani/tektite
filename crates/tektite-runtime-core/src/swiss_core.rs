//! Zero-dependency high-speed Swiss-Army-Knife CLI primitives for standalone static Tektite binaries:
//! `which`, `kill`, `hex`/`xxd`, `file`, `ps`, `base64`, `base32`, `base58`,
//! `dig` (RFC 1035 UDP/TCP DNS), `tr`, `tac`, `xargs`, `du`, `sleep`, `touch`, `ln`, `realpath`.

use crate::coreutils_core::{find_byte_simd, stdout_buf, svec_to_vec, sys_username};
use crate::moreutils_core::validate_utf8_simd;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, UNIX_EPOCH};

// ============================================================================
// Shared Helpers (AVX2 reverse byte scan, PATH executable resolver, mmap read)
// ============================================================================

#[inline]
pub fn rfind_byte_simd(hay: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && hay.len() >= 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { rfind_byte_avx2(hay, needle) };
        }
    }
    hay.iter().rposition(|&b| b == needle)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn rfind_byte_avx2(hay: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };
    let ptr = hay.as_ptr();
    let vneedle = _mm256_set1_epi8(needle as i8);
    let mut i = hay.len();
    while i >= 32 {
        i -= 32;
        // SAFETY: `i + 32 <= hay.len()`.
        let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
        let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vneedle)) as u32;
        if mask != 0 {
            return Some(i + (31 - mask.leading_zeros() as usize));
        }
    }
    hay[..i].iter().rposition(|&b| b == needle)
}

enum InputBuf {
    Vec(Vec<u8>),
    #[cfg(unix)]
    Mmap(crate::coreutils_core::MmapBuf),
}

impl InputBuf {
    fn open(path: &str) -> io::Result<Self> {
        if path.is_empty() || path == "-" {
            let mut v = Vec::with_capacity(64 * 1024);
            io::stdin().lock().read_to_end(&mut v)?;
            return Ok(Self::Vec(v));
        }
        #[cfg(unix)]
        {
            let f = File::open(path)?;
            if let Some(mm) = crate::coreutils_core::MmapBuf::map_file(&f) {
                return Ok(Self::Mmap(mm));
            }
        }
        Ok(Self::Vec(fs::read(path)?))
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Vec(v) => v.as_slice(),
            #[cfg(unix)]
            Self::Mmap(m) => m.as_slice(),
        }
    }
}

fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_exe_once(prog: &str) -> PathBuf {
    let p = Path::new(prog);
    if prog.contains('/') {
        return p.to_path_buf();
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(prog);
            if is_executable_file(&cand) {
                return cand;
            }
        }
    }
    p.to_path_buf()
}

// ============================================================================
// 1. `which` (-a, -s, multiple commands)
// ============================================================================

pub fn swiss_which(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut show_all = false;
    let mut silent = false;
    let mut cmds = Vec::new();
    for a in args {
        if a == "-a" || a == "--all" {
            show_all = true;
        } else if a == "-s" {
            silent = true;
        } else {
            cmds.push(a);
        }
    }
    if cmds.is_empty() {
        return 1;
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut rc = 0i64;
    for cmd in cmds {
        let mut found = false;
        if cmd.contains('/') {
            let p = Path::new(&cmd);
            if is_executable_file(p) {
                found = true;
                if !silent {
                    let _ = writeln!(out, "{}", p.display());
                }
            }
        } else {
            for dir in &dirs {
                let cand = dir.join(&cmd);
                if is_executable_file(&cand) {
                    found = true;
                    if !silent {
                        let _ = writeln!(out, "{}", cand.display());
                    }
                    if !show_all {
                        break;
                    }
                }
            }
        }
        if !found {
            rc = 1;
        }
    }
    let _ = out.flush();
    rc
}

// ============================================================================
// 2. `kill` (-l, -s SIG, -<SIG>, -<NUM>, multiple PIDs)
// ============================================================================

const POSIX_SIGNALS: &[(i32, &str)] = &[
    (1, "HUP"),
    (2, "INT"),
    (3, "QUIT"),
    (4, "ILL"),
    (5, "TRAP"),
    (6, "ABRT"),
    (7, "BUS"),
    (8, "FPE"),
    (9, "KILL"),
    (10, "USR1"),
    (11, "SEGV"),
    (12, "USR2"),
    (13, "PIPE"),
    (14, "ALRM"),
    (15, "TERM"),
    (17, "CHLD"),
    (18, "CONT"),
    (19, "STOP"),
    (20, "TSTP"),
    (21, "TTIN"),
    (22, "TTOU"),
    (23, "URG"),
    (24, "XCPU"),
    (25, "XFSZ"),
    (26, "VTALRM"),
    (27, "PROF"),
    (28, "WINCH"),
    (29, "IO"),
    (31, "SYS"),
];

fn parse_sig_spec(spec: &str) -> Option<i32> {
    if let Ok(n) = spec.parse::<i32>() {
        return Some(n);
    }
    let upper = spec.to_ascii_uppercase();
    let trimmed = upper.strip_prefix("SIG").unwrap_or(&upper);
    for &(num, name) in POSIX_SIGNALS {
        if name == trimmed {
            return Some(num);
        }
    }
    None
}

pub fn swiss_kill(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    if args.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "usage: kill [-s sigspec | -sigspec] pid ... | kill -l"
        );
        return 2;
    }
    let mut sig: i32 = 15; // SIGTERM
    let mut pids: Vec<i64> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-l" || a == "--list" {
            let Ok(mut out) = stdout_buf().lock() else {
                return 1;
            };
            if i + 1 < args.len() {
                let q = &args[i + 1];
                if let Ok(n) = q.parse::<i32>() {
                    let s = if n > 128 { n - 128 } else { n };
                    if let Some(&(_, name)) = POSIX_SIGNALS.iter().find(|&&(num, _)| num == s) {
                        let _ = writeln!(out, "{name}");
                        let _ = out.flush();
                        return 0;
                    }
                    return 1;
                }
                if let Some(num) = parse_sig_spec(q) {
                    let _ = writeln!(out, "{num}");
                    let _ = out.flush();
                    return 0;
                }
                return 1;
            }
            for &(num, name) in POSIX_SIGNALS {
                let _ = write!(out, "{num:2}) SIG{name:<7}");
                if num % 5 == 0 {
                    let _ = writeln!(out);
                }
            }
            let _ = writeln!(out);
            let _ = out.flush();
            return 0;
        } else if (a == "-s" || a == "-n") && i + 1 < args.len() {
            i += 1;
            let Some(parsed) = parse_sig_spec(&args[i]) else {
                let _ = writeln!(io::stderr(), "kill: invalid signal `{}`", args[i]);
                return 1;
            };
            sig = parsed;
        } else if a == "--" {
            for p in &args[i + 1..] {
                if let Ok(pid) = p.parse::<i64>() {
                    pids.push(pid);
                }
            }
            break;
        } else if let Some(rest) = a.strip_prefix('-')
            && pids.is_empty()
            && !rest.is_empty()
            && let Some(parsed) = parse_sig_spec(rest)
        {
            sig = parsed;
        } else if let Ok(pid) = a.parse::<i64>() {
            pids.push(pid);
        } else {
            let _ = writeln!(io::stderr(), "kill: invalid pid `{a}`");
            return 1;
        }
        i += 1;
    }
    if pids.is_empty() {
        return 2;
    }
    let mut rc = 0i64;
    for pid in pids {
        #[cfg(unix)]
        {
            // SAFETY: POSIX `kill(2)` is safe for any pid/signal pair.
            if unsafe { kill(pid as i32, sig) } != 0 {
                let _ = writeln!(io::stderr(), "kill: ({pid}) - failed");
                rc = 1;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (pid, sig);
            rc = 1;
        }
    }
    rc
}

// ============================================================================
// 3. `hex` / `xxd` (-p, -r, -l, -s, -c, -g, -u)
// ============================================================================

const HEX_LO: &[u8; 16] = b"0123456789abcdef";
const HEX_HI: &[u8; 16] = b"0123456789ABCDEF";

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn swiss_xxd(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut plain = false;
    let mut reverse = false;
    let mut upper = false;
    let mut cols: usize = 16;
    let mut group: usize = 2;
    let mut seek: u64 = 0;
    let mut max_len: Option<usize> = None;
    let mut files: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-p" || a == "-ps" || a == "-plain" {
            plain = true;
        } else if a == "-r" || a == "-revert" {
            reverse = true;
        } else if a == "-u" {
            upper = true;
        } else if a == "-c" && i + 1 < args.len() {
            i += 1;
            cols = args[i].parse::<usize>().unwrap_or(16).clamp(1, 256);
        } else if a == "-g" && i + 1 < args.len() {
            i += 1;
            group = args[i].parse::<usize>().unwrap_or(2);
        } else if a == "-l" && i + 1 < args.len() {
            i += 1;
            max_len = args[i].parse::<usize>().ok();
        } else if a == "-s" && i + 1 < args.len() {
            i += 1;
            seek = args[i].parse::<u64>().unwrap_or(0);
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    let in_path = files.first().map_or("-", String::as_str);
    let Ok(inp) = InputBuf::open(in_path) else {
        let _ = writeln!(io::stderr(), "xxd: {in_path}: No such file or directory");
        return 1;
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };

    if reverse {
        let src = inp.as_slice();
        let mut decoded = Vec::with_capacity(src.len() / 2);
        if plain {
            let mut hi: Option<u8> = None;
            for &b in src {
                if let Some(n) = hex_nibble(b) {
                    if let Some(h) = hi.take() {
                        decoded.push((h << 4) | n);
                    } else {
                        hi = Some(n);
                    }
                }
            }
        } else {
            // Parse standard xxd lines: `00000000: 6865 6c6c ...  ascii`
            for line in src.split(|&b| b == b'\n') {
                let Some(colon) = line.iter().position(|&b| b == b':') else {
                    continue;
                };
                let rest = &line[colon + 1..];
                let hex_part = rest
                    .windows(2)
                    .position(|w| w == b"  ")
                    .map_or(rest, |p| &rest[..p]);
                let mut hi: Option<u8> = None;
                for &b in hex_part {
                    if let Some(n) = hex_nibble(b) {
                        if let Some(h) = hi.take() {
                            decoded.push((h << 4) | n);
                        } else {
                            hi = Some(n);
                        }
                    }
                }
            }
        }
        let res = out.write_all(&decoded).and_then(|()| out.flush());
        return i64::from(res.is_err());
    }

    let full = inp.as_slice();
    let start = (seek as usize).min(full.len());
    let end = max_len.map_or(full.len(), |l| start.saturating_add(l).min(full.len()));
    let data = &full[start..end];
    let hex = if upper { HEX_HI } else { HEX_LO };

    if plain {
        let mut line_buf = Vec::with_capacity(64);
        for chunk in data.chunks(30) {
            line_buf.clear();
            for &b in chunk {
                line_buf.push(hex[(b >> 4) as usize]);
                line_buf.push(hex[(b & 0xf) as usize]);
            }
            line_buf.push(b'\n');
            if out.write_all(&line_buf).is_err() {
                return 1;
            }
        }
        let _ = out.flush();
        return 0;
    }

    let mut line_buf = Vec::with_capacity(cols * 4 + 32);
    let mut offset = start as u64;
    for chunk in data.chunks(cols) {
        line_buf.clear();
        let _ = write!(line_buf, "{offset:08x}: ");
        for idx in 0..cols {
            if idx < chunk.len() {
                let b = chunk[idx];
                line_buf.push(hex[(b >> 4) as usize]);
                line_buf.push(hex[(b & 0xf) as usize]);
            } else {
                line_buf.extend_from_slice(b"  ");
            }
            if group > 0 && (idx + 1) % group == 0 {
                line_buf.push(b' ');
            }
        }
        line_buf.push(b' ');
        for &b in chunk {
            line_buf.push(if (0x20..=0x7e).contains(&b) { b } else { b'.' });
        }
        line_buf.push(b'\n');
        if out.write_all(&line_buf).is_err() {
            return 1;
        }
        offset += chunk.len() as u64;
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 4. `file` (-b, -i/--mime, -L, rich magic-byte & UTF-8 classifier)
// ============================================================================

fn classify_bytes(head: &[u8], mime: bool) -> String {
    if head.is_empty() {
        return if mime {
            "inode/x-empty; charset=binary".to_string()
        } else {
            "empty".to_string()
        };
    }
    if head.len() >= 20 && &head[0..4] == b"\x7fELF" {
        if mime {
            let et = u16::from_le_bytes([head[16], head[17]]);
            return match et {
                2 => "application/x-executable; charset=binary".to_string(),
                3 => "application/x-pie-executable; charset=binary".to_string(),
                _ => "application/x-object; charset=binary".to_string(),
            };
        }
        let bits = if head[4] == 2 { "64-bit" } else { "32-bit" };
        let endian = if head[5] == 1 { "LSB" } else { "MSB" };
        let (et, em) = if head[5] == 1 {
            (
                u16::from_le_bytes([head[16], head[17]]),
                u16::from_le_bytes([head[18], head[19]]),
            )
        } else {
            (
                u16::from_be_bytes([head[16], head[17]]),
                u16::from_be_bytes([head[18], head[19]]),
            )
        };
        let kind = match et {
            1 => "relocatable",
            2 => "executable",
            3 => "pie executable",
            4 => "core file",
            _ => "ELF",
        };
        let arch = match em {
            3 => "Intel 80386",
            40 => "ARM",
            62 => "x86-64",
            183 => "ARM aarch64",
            243 => "UCB RISC-V",
            _ => "unknown arch",
        };
        return format!("ELF {bits} {endian} {kind}, {arch}");
    }
    if head.len() >= 4
        && (head[0..4] == [0xCF, 0xFA, 0xED, 0xFE]
            || head[0..4] == [0xFE, 0xED, 0xFA, 0xCF]
            || head[0..4] == [0xCA, 0xFE, 0xBA, 0xBE])
    {
        return if mime {
            "application/x-mach-binary; charset=binary".to_string()
        } else {
            "Mach-O 64-bit executable".to_string()
        };
    }
    if head.len() >= 2 && &head[0..2] == b"MZ" {
        return if mime {
            "application/vnd.microsoft.portable-executable; charset=binary".to_string()
        } else {
            "PE32/PE32+ executable (MS Windows)".to_string()
        };
    }
    if head.len() >= 4 && head[0..4] == [0x00, 0x61, 0x73, 0x6D] {
        return if mime {
            "application/wasm; charset=binary".to_string()
        } else {
            "WebAssembly (wasm) binary module".to_string()
        };
    }
    if head.len() >= 24 && &head[0..8] == b"\x89PNG\r\n\x1a\n" {
        if mime {
            return "image/png; charset=binary".to_string();
        }
        let w = u32::from_be_bytes([head[16], head[17], head[18], head[19]]);
        let h = u32::from_be_bytes([head[20], head[21], head[22], head[23]]);
        return format!("PNG image data, {w} x {h}");
    }
    if head.len() >= 3 && head[0..3] == [0xFF, 0xD8, 0xFF] {
        return if mime {
            "image/jpeg; charset=binary".to_string()
        } else {
            "JPEG image data".to_string()
        };
    }
    if head.len() >= 10 && (&head[0..6] == b"GIF87a" || &head[0..6] == b"GIF89a") {
        if mime {
            return "image/gif; charset=binary".to_string();
        }
        let w = u16::from_le_bytes([head[6], head[7]]);
        let h = u16::from_le_bytes([head[8], head[9]]);
        return format!("GIF image data, {w} x {h}");
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return if mime {
            "image/webp; charset=binary".to_string()
        } else {
            "RIFF (little-endian) data, Web/P image".to_string()
        };
    }
    if head.len() >= 5 && &head[0..5] == b"%PDF-" {
        return if mime {
            "application/pdf; charset=binary".to_string()
        } else {
            let ver: String = head[5..head.len().min(9)]
                .iter()
                .take_while(|&&b| b.is_ascii_digit() || b == b'.')
                .map(|&b| b as char)
                .collect();
            format!("PDF document, version {ver}")
        };
    }
    if head.len() >= 4 && &head[0..4] == b"PK\x03\x04" {
        return if mime {
            "application/zip; charset=binary".to_string()
        } else {
            "Zip archive data".to_string()
        };
    }
    if head.len() >= 2 && head[0..2] == [0x1F, 0x8B] {
        return if mime {
            "application/gzip; charset=binary".to_string()
        } else {
            "gzip compressed data".to_string()
        };
    }
    if head.len() >= 4 && head[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return if mime {
            "application/zstd; charset=binary".to_string()
        } else {
            "Zstandard compressed data (v0.8+)".to_string()
        };
    }
    if head.len() >= 6 && head[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return if mime {
            "application/x-xz; charset=binary".to_string()
        } else {
            "XZ compressed data".to_string()
        };
    }
    if head.len() >= 3 && &head[0..3] == b"BZh" {
        return if mime {
            "application/x-bzip2; charset=binary".to_string()
        } else {
            "bzip2 compressed data".to_string()
        };
    }
    if head.len() >= 4 && head[0..4] == [0x04, 0x22, 0x4D, 0x18] {
        return if mime {
            "application/x-lz4; charset=binary".to_string()
        } else {
            "LZ4 compressed data".to_string()
        };
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return if mime {
            "application/x-tar; charset=binary".to_string()
        } else {
            "POSIX tar archive".to_string()
        };
    }
    if head.len() >= 16 && &head[0..16] == b"SQLite format 3\0" {
        return if mime {
            "application/vnd.sqlite3; charset=binary".to_string()
        } else {
            "SQLite 3.x database".to_string()
        };
    }
    if head.len() >= 4 && &head[0..4] == b"PAR1" {
        return if mime {
            "application/vnd.apache.parquet; charset=binary".to_string()
        } else {
            "Apache Parquet".to_string()
        };
    }
    if head.len() >= 6 && &head[0..6] == b"ARROW1" {
        return if mime {
            "application/vnd.apache.arrow.file; charset=binary".to_string()
        } else {
            "Apache Arrow IPC file".to_string()
        };
    }
    // Text vs binary detection (zero NUL bytes + valid UTF-8 via AVX2)
    if find_byte_simd(head, 0).is_none() && validate_utf8_simd(head).is_ok() {
        let is_ascii = head.iter().all(|&b| b < 0x80);
        let trimmed = head
            .iter()
            .skip_while(|&&b| b.is_ascii_whitespace())
            .copied()
            .take(64)
            .collect::<Vec<u8>>();
        if head.starts_with(b"#!") {
            let line_end = find_byte_simd(head, b'\n').unwrap_or(head.len().min(64));
            let interp = String::from_utf8_lossy(&head[2..line_end])
                .trim()
                .to_string();
            return if mime {
                format!(
                    "text/x-script; charset={}",
                    if is_ascii { "us-ascii" } else { "utf-8" }
                )
            } else {
                format!(
                    "{interp} script, {} text executable",
                    if is_ascii { "ASCII" } else { "UTF-8 Unicode" }
                )
            };
        }
        if trimmed.starts_with(b"<?xml") {
            return if mime {
                "text/xml; charset=utf-8".to_string()
            } else {
                "XML document, ASCII text".to_string()
            };
        }
        if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
            if mime {
                return format!(
                    "application/json; charset={}",
                    if is_ascii { "us-ascii" } else { "utf-8" }
                );
            }
            return "JSON text data".to_string();
        }
        return if mime {
            format!(
                "text/plain; charset={}",
                if is_ascii { "us-ascii" } else { "utf-8" }
            )
        } else if is_ascii {
            "ASCII text".to_string()
        } else {
            "Unicode text, UTF-8 text".to_string()
        };
    }
    if mime {
        "application/octet-stream; charset=binary".to_string()
    } else {
        "data".to_string()
    }
}

pub fn swiss_file(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut brief = false;
    let mut mime = false;
    let mut deref = false;
    let mut paths = Vec::new();
    for a in args {
        if a == "-b" || a == "--brief" {
            brief = true;
        } else if a == "-i" || a == "--mime" || a == "--mime-type" {
            mime = true;
        } else if a == "-L" || a == "--dereference" {
            deref = true;
        } else {
            paths.push(a);
        }
    }
    if paths.is_empty() {
        return 1;
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut buf = [0u8; 8192];
    let mut rc = 0i64;
    for p in paths {
        let desc = if p == "-" {
            let n = io::stdin().lock().read(&mut buf).unwrap_or(0);
            classify_bytes(&buf[..n], mime)
        } else {
            let meta_res = if deref {
                fs::metadata(&p)
            } else {
                fs::symlink_metadata(&p)
            };
            match meta_res {
                Err(_) => {
                    rc = 1;
                    "cannot open (No such file or directory)".to_string()
                }
                Ok(m) => {
                    let ft = m.file_type();
                    if ft.is_dir() {
                        if mime {
                            "inode/directory; charset=binary".to_string()
                        } else {
                            "directory".to_string()
                        }
                    } else if ft.is_symlink() {
                        if mime {
                            "inode/symlink; charset=binary".to_string()
                        } else {
                            let tgt = fs::read_link(&p)
                                .map(|t| t.display().to_string())
                                .unwrap_or_default();
                            format!("symbolic link to {tgt}")
                        }
                    } else if !ft.is_file() {
                        "special file".to_string()
                    } else if m.len() == 0 {
                        classify_bytes(&[], mime)
                    } else if let Ok(mut f) = File::open(&p) {
                        let n = f.read(&mut buf).unwrap_or(0);
                        classify_bytes(&buf[..n], mime)
                    } else {
                        rc = 1;
                        "cannot open".to_string()
                    }
                }
            }
        };
        if brief {
            let _ = writeln!(out, "{desc}");
        } else {
            let _ = writeln!(out, "{p}: {desc}");
        }
    }
    let _ = out.flush();
    rc
}

// ============================================================================
// 5. `ps` — Native Linux `/proc` Process List (-e, -A, aux, -f, -p, -u, --no-headers)
// ============================================================================

pub fn swiss_ps(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut show_all = false;
    let mut full_fmt = false;
    let mut no_headers = false;
    let mut filter_pids: HashSet<u32> = HashSet::new();
    let mut filter_user: Option<String> = None;
    let mut custom_cols: Option<Vec<String>> = None;
    let mut sort_key: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-e" || a == "-A" || a == "-ef" || a == "ax" || a == "aux" || a == "-aux" {
            show_all = true;
            if a.contains('f') || a.contains('u') {
                full_fmt = true;
            }
        } else if a == "-f" {
            full_fmt = true;
        } else if a == "--no-headers" {
            no_headers = true;
        } else if a == "-o" && i + 1 < args.len() {
            i += 1;
            custom_cols = Some(
                args[i]
                    .split(',')
                    .map(|c| c.trim().to_ascii_lowercase())
                    .filter(|c| !c.is_empty())
                    .collect(),
            );
        } else if let Some(rest) = a.strip_prefix("-o") {
            custom_cols = Some(
                rest.split(',')
                    .map(|c| c.trim().to_ascii_lowercase())
                    .filter(|c| !c.is_empty())
                    .collect(),
            );
        } else if let Some(sk) = a.strip_prefix("--sort=") {
            sort_key = Some(sk.to_ascii_lowercase());
        } else if a == "-p" && i + 1 < args.len() {
            i += 1;
            show_all = true;
            for tok in args[i].split(',') {
                if let Ok(pid) = tok.trim().parse::<u32>() {
                    filter_pids.insert(pid);
                }
            }
        } else if a == "-u" && i + 1 < args.len() {
            i += 1;
            show_all = true;
            filter_user = Some(args[i].clone());
        }
        i += 1;
    }

    #[cfg(unix)]
    // SAFETY: POSIX `getuid(2)` has no preconditions.
    let my_uid = unsafe { getuid() };
    #[cfg(not(unix))]
    let my_uid = 0u32;
    let Ok(rd) = fs::read_dir("/proc") else {
        return 1;
    };
    let mut pids: Vec<u32> = Vec::with_capacity(256);
    for e in rd.flatten() {
        if let Some(s) = e.file_name().to_str()
            && let Ok(pid) = s.parse::<u32>()
            && (filter_pids.is_empty() || filter_pids.contains(&pid))
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();

    let need_user = full_fmt
        || filter_user.is_some()
        || custom_cols
            .as_ref()
            .is_some_and(|c| c.iter().any(|x| x == "user" || x == "uid"))
        || sort_key.as_deref().is_some_and(|k| k.contains("user"));
    let need_cmd = full_fmt
        || custom_cols.as_ref().is_some_and(|c| {
            c.iter()
                .any(|x| x == "cmd" || x == "args" || x == "command")
        })
        || sort_key.as_deref().is_some_and(|k| k.contains("cmd"));

    struct PsRow {
        pid: u32,
        uid: u32,
        user: String,
        rss_kb: u64,
        state: String,
        comm: String,
        cmdline: String,
    }

    let mut rows: Vec<PsRow> = Vec::with_capacity(pids.len());
    let mut stat_buf = [0u8; 1024];
    let mut cmd_buf = [0u8; 2048];
    for pid in pids {
        let dir_path = format!("/proc/{pid}");
        let uid = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(&dir_path).map_or(0, |m| m.uid())
            }
            #[cfg(not(unix))]
            {
                0u32
            }
        };
        if !show_all && uid != my_uid {
            continue;
        }
        let user = if need_user {
            sys_username(i64::from(uid))
        } else {
            String::new()
        };
        if let Some(ref want) = filter_user
            && &user != want
            && want != &uid.to_string()
        {
            continue;
        }
        let Ok(mut sf) = File::open(format!("{dir_path}/stat")) else {
            continue;
        };
        let sn = sf.read(&mut stat_buf).unwrap_or(0);
        let stat_str = String::from_utf8_lossy(&stat_buf[..sn]);
        let (Some(lp), Some(rp)) = (stat_str.find('('), stat_str.rfind(')')) else {
            continue;
        };
        let comm = stat_str[lp + 1..rp].to_string();
        let mut fields = stat_str[rp + 2..].split_ascii_whitespace();
        let state = fields.next().unwrap_or("?").to_string();
        let rss_pages: u64 = fields.nth(20).and_then(|s| s.parse().ok()).unwrap_or(0);
        let rss_kb = rss_pages * 4;

        let cmdline = if need_cmd {
            if let Ok(mut cf) = File::open(format!("{dir_path}/cmdline")) {
                let cn = cf.read(&mut cmd_buf).unwrap_or(0);
                if cn > 0 {
                    let mut s = String::with_capacity(cn);
                    for &b in &cmd_buf[..cn] {
                        s.push(if b == 0 { ' ' } else { b as char });
                    }
                    s.trim().to_string()
                } else {
                    format!("[{comm}]")
                }
            } else {
                format!("[{comm}]")
            }
        } else {
            comm.clone()
        };

        rows.push(PsRow {
            pid,
            uid,
            user,
            rss_kb,
            state,
            comm,
            cmdline,
        });
    }

    if let Some(ref sk) = sort_key {
        let desc = sk.starts_with('-');
        let field = sk.trim_start_matches(['-', '+']);
        rows.sort_by(|a, b| {
            let ord = match field {
                "rss" | "mem" => a.rss_kb.cmp(&b.rss_kb),
                "user" => a.user.cmp(&b.user),
                "cmd" | "comm" | "command" => a.cmdline.cmp(&b.cmdline),
                _ => a.pid.cmp(&b.pid),
            };
            if desc { ord.reverse() } else { ord }
        });
    }

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    if let Some(ref cols) = custom_cols {
        if !no_headers {
            let hdr: Vec<String> = cols
                .iter()
                .map(|c| match c.as_str() {
                    "pid" => format!("{:>7}", "PID"),
                    "uid" => format!("{:>6}", "UID"),
                    "user" => format!("{:<10}", "USER"),
                    "rss" => format!("{:>8}", "RSS"),
                    "stat" | "state" => format!("{:>4}", "STAT"),
                    "comm" => format!("{:<16}", "COMM"),
                    _ => "COMMAND".to_string(),
                })
                .collect();
            let _ = writeln!(out, "{}", hdr.join(" "));
        }
        for r in &rows {
            let line: Vec<String> = cols
                .iter()
                .map(|c| match c.as_str() {
                    "pid" => format!("{:>7}", r.pid),
                    "uid" => format!("{:>6}", r.uid),
                    "user" => format!("{:<10}", r.user),
                    "rss" => format!("{:>8}", r.rss_kb),
                    "stat" | "state" => format!("{:>4}", r.state),
                    "comm" => format!("{:<16}", r.comm),
                    _ => r.cmdline.clone(),
                })
                .collect();
            let _ = writeln!(out, "{}", line.join(" "));
        }
    } else {
        if !no_headers {
            if full_fmt {
                let _ = writeln!(
                    out,
                    "{:<10} {:>7} {:>7} {:>4} COMMAND",
                    "USER", "PID", "RSS", "STAT"
                );
            } else {
                let _ = writeln!(out, "{:>7} {:>4} CMD", "PID", "STAT");
            }
        }
        for r in &rows {
            if full_fmt {
                let _ = writeln!(
                    out,
                    "{:<10} {:>7} {:>7} {:>4} {}",
                    r.user, r.pid, r.rss_kb, r.state, r.cmdline
                );
            } else {
                let _ = writeln!(out, "{:>7} {:>4} {}", r.pid, r.state, r.cmdline);
            }
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 6. `base64`, `base32`, `base58` — Fast Zero-Dep LUT Encoders & Decoders
// ============================================================================

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B32_STD: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const B58_ALPH: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn base64_encode(data: &[u8], url_safe: bool) -> Vec<u8> {
    let tbl = if url_safe { B64_URL } else { B64_STD };
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    let (chunks, rem) = data.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(tbl[((n >> 18) & 63) as usize]);
        out.push(tbl[((n >> 12) & 63) as usize]);
        out.push(tbl[((n >> 6) & 63) as usize]);
        out.push(tbl[(n & 63) as usize]);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(tbl[((n >> 18) & 63) as usize]);
            out.push(tbl[((n >> 12) & 63) as usize]);
            out.push(b'=');
            out.push(b'=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(tbl[((n >> 18) & 63) as usize]);
            out.push(tbl[((n >> 12) & 63) as usize]);
            out.push(tbl[((n >> 6) & 63) as usize]);
            out.push(b'=');
        }
        _ => {}
    }
    out
}

pub fn base64_decode(data: &[u8], ignore_garbage: bool) -> Result<Vec<u8>, &'static str> {
    let mut rev = [0xFFu8; 256];
    for (i, &c) in B64_STD.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    rev[b'-' as usize] = 62;
    rev[b'_' as usize] = 63;

    let mut out = Vec::with_capacity((data.len() / 4) * 3);
    let mut buf = [0u8; 4];
    let mut bi = 0usize;
    let mut pad = 0usize;
    for &b in data {
        if b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' {
            continue;
        }
        if b == b'=' {
            pad += 1;
            buf[bi] = 0;
            bi += 1;
        } else {
            let v = rev[b as usize];
            if v == 0xFF {
                if ignore_garbage {
                    continue;
                }
                return Err("invalid base64 input");
            }
            buf[bi] = v;
            bi += 1;
        }
        if bi == 4 {
            let n = (u32::from(buf[0]) << 18)
                | (u32::from(buf[1]) << 12)
                | (u32::from(buf[2]) << 6)
                | u32::from(buf[3]);
            out.push((n >> 16) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xFF) as u8);
            }
            if pad == 0 {
                out.push((n & 0xFF) as u8);
            }
            bi = 0;
            pad = 0;
        }
    }
    if bi == 2 {
        let n = (u32::from(buf[0]) << 18) | (u32::from(buf[1]) << 12);
        out.push((n >> 16) as u8);
    } else if bi == 3 {
        let n = (u32::from(buf[0]) << 18) | (u32::from(buf[1]) << 12) | (u32::from(buf[2]) << 6);
        out.push((n >> 16) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    } else if bi == 1 && !ignore_garbage {
        return Err("truncated base64 input");
    }
    Ok(out)
}

pub fn base32_encode(data: &[u8], hex: bool) -> Vec<u8> {
    let tbl = if hex { B32_HEX } else { B32_STD };
    let mut out = Vec::with_capacity(data.len().div_ceil(5) * 8);
    let (chunks, rem) = data.as_chunks::<5>();
    for &[a, b, c, d, e] in chunks {
        let v = (u64::from(a) << 32)
            | (u64::from(b) << 24)
            | (u64::from(c) << 16)
            | (u64::from(d) << 8)
            | u64::from(e);
        for shift in [35, 30, 25, 20, 15, 10, 5, 0] {
            out.push(tbl[((v >> shift) & 31) as usize]);
        }
    }
    if !rem.is_empty() {
        let mut v: u64 = 0;
        for (i, &byte) in rem.iter().enumerate() {
            v |= u64::from(byte) << (32 - i * 8);
        }
        let valid_chars = (rem.len() * 8).div_ceil(5);
        for idx in 0..8 {
            if idx < valid_chars {
                out.push(tbl[((v >> (35 - idx * 5)) & 31) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

pub fn base32_decode(
    data: &[u8],
    hex: bool,
    ignore_garbage: bool,
) -> Result<Vec<u8>, &'static str> {
    let tbl = if hex { B32_HEX } else { B32_STD };
    let mut rev = [0xFFu8; 256];
    for (i, &c) in tbl.iter().enumerate() {
        rev[c as usize] = i as u8;
        rev[c.to_ascii_lowercase() as usize] = i as u8;
    }
    let mut out = Vec::with_capacity((data.len() / 8) * 5);
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        if b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' || b == b'=' {
            continue;
        }
        let v = rev[b as usize];
        if v == 0xFF {
            if ignore_garbage {
                continue;
            }
            return Err("invalid base32 input");
        }
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn base58_encode(data: &[u8]) -> Vec<u8> {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let cap = ((data.len() - zeros) * 138 / 100) + 2;
    let mut digits = vec![0u8; cap];
    let mut len = 0usize;
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        let mut i = 0usize;
        while i < len || carry != 0 {
            carry += u32::from(digits[i]) * 256;
            digits[i] = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        len = i;
    }
    let mut out = Vec::with_capacity(zeros + len);
    out.resize(zeros, b'1');
    for &d in digits[..len].iter().rev() {
        out.push(B58_ALPH[d as usize]);
    }
    out
}

pub fn base58_decode(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut rev = [0xFFu8; 256];
    for (i, &c) in B58_ALPH.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    let clean: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let zeros = clean.iter().take_while(|&&b| b == b'1').count();
    let cap = ((clean.len() - zeros) * 733 / 1000) + 2;
    let mut bytes = vec![0u8; cap];
    let mut len = 0usize;
    for &ch in &clean[zeros..] {
        let val = rev[ch as usize];
        if val == 0xFF {
            return Err("invalid base58 character");
        }
        let mut carry = u32::from(val);
        let mut i = 0usize;
        while i < len || carry != 0 {
            carry += u32::from(bytes[i]) * 58;
            bytes[i] = (carry & 0xFF) as u8;
            carry >>= 8;
            i += 1;
        }
        len = i;
    }
    let mut out = Vec::with_capacity(zeros + len);
    out.resize(zeros, 0);
    for &b in bytes[..len].iter().rev() {
        out.push(b);
    }
    Ok(out)
}

fn write_wrapped(out: &mut impl Write, data: &[u8], wrap: usize) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if wrap == 0 {
        out.write_all(data)?;
        out.write_all(b"\n")?;
        return Ok(());
    }
    for chunk in data.chunks(wrap) {
        out.write_all(chunk)?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

fn base64_encode_block(src: &[u8], dst: &mut Vec<u8>, tbl: &[u8; 64], wrap: usize) {
    if wrap == 76 {
        let full_lines = src.len() / 57;
        for line_idx in 0..full_lines {
            let line = &src[line_idx * 57..(line_idx + 1) * 57];
            let (chunks, _) = line.as_chunks::<3>();
            for &[a, b, c] in chunks {
                let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
                dst.extend_from_slice(&[
                    tbl[((n >> 18) & 63) as usize],
                    tbl[((n >> 12) & 63) as usize],
                    tbl[((n >> 6) & 63) as usize],
                    tbl[(n & 63) as usize],
                ]);
            }
            dst.push(b'\n');
        }
        let tail = &src[full_lines * 57..];
        if !tail.is_empty() {
            let (chunks, rem) = tail.as_chunks::<3>();
            for &[a, b, c] in chunks {
                let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
                dst.extend_from_slice(&[
                    tbl[((n >> 18) & 63) as usize],
                    tbl[((n >> 12) & 63) as usize],
                    tbl[((n >> 6) & 63) as usize],
                    tbl[(n & 63) as usize],
                ]);
            }
            match rem {
                [a] => {
                    let n = u32::from(*a) << 16;
                    dst.extend_from_slice(&[
                        tbl[((n >> 18) & 63) as usize],
                        tbl[((n >> 12) & 63) as usize],
                        b'=',
                        b'=',
                    ]);
                }
                [a, b] => {
                    let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                    dst.extend_from_slice(&[
                        tbl[((n >> 18) & 63) as usize],
                        tbl[((n >> 12) & 63) as usize],
                        tbl[((n >> 6) & 63) as usize],
                        b'=',
                    ]);
                }
                _ => {}
            }
            dst.push(b'\n');
        }
        return;
    }
    let raw = base64_encode(src, tbl == B64_URL);
    let _ = write_wrapped(dst, &raw, wrap);
}

fn base64_encode_to(
    data: &[u8],
    url_safe: bool,
    wrap: usize,
    out: &mut impl Write,
) -> io::Result<()> {
    let tbl = if url_safe { B64_URL } else { B64_STD };
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    if data.len() < 1024 * 1024 || threads <= 1 || (wrap != 76 && wrap != 0) {
        let mut buf = Vec::with_capacity(data.len().div_ceil(3) * 4 + data.len() / 57 + 4);
        base64_encode_block(data, &mut buf, tbl, wrap);
        return out.write_all(&buf);
    }
    let quantum = if wrap == 76 { 57 * 256 } else { 3 * 4096 };
    let chunk_bytes = data.len().div_ceil(threads).div_ceil(quantum).max(1) * quantum;
    let num_parts = data.len().div_ceil(chunk_bytes);
    let parts: Vec<std::sync::Mutex<Vec<u8>>> = (0..num_parts)
        .map(|_| std::sync::Mutex::new(Vec::new()))
        .collect();
    let parts_ref = &parts;
    std::thread::scope(|sc| {
        for (idx, slice) in data.chunks(chunk_bytes).enumerate() {
            let is_last = idx + 1 == num_parts;
            sc.spawn(move || {
                let mut local =
                    Vec::with_capacity(slice.len().div_ceil(3) * 4 + slice.len() / 57 + 4);
                if wrap == 76 {
                    base64_encode_block(slice, &mut local, tbl, 76);
                } else {
                    let raw = base64_encode(slice, url_safe);
                    local.extend_from_slice(&raw);
                    if is_last && !local.is_empty() {
                        local.push(b'\n');
                    }
                }
                if let Ok(mut slot) = parts_ref[idx].lock() {
                    *slot = local;
                }
            });
        }
    });
    for m in parts {
        if let Ok(v) = m.into_inner() {
            out.write_all(&v)?;
        }
    }
    Ok(())
}

fn base64_decode_fast(data: &[u8], ignore_garbage: bool) -> Result<Vec<u8>, &'static str> {
    let mut rev = [0xFFu8; 256];
    for (i, &c) in B64_STD.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    rev[b'-' as usize] = 62;
    rev[b'_' as usize] = 63;

    let mut out = Vec::with_capacity((data.len() / 4) * 3 + 4);
    let len = data.len();
    let mut i = 0usize;
    let mut buf = [0u8; 4];
    let mut bi = 0usize;
    let mut pad = 0usize;

    while i < len {
        while bi == 0 && i + 4 <= len {
            let v0 = rev[data[i] as usize];
            let v1 = rev[data[i + 1] as usize];
            let v2 = rev[data[i + 2] as usize];
            let v3 = rev[data[i + 3] as usize];
            if ((v0 | v1 | v2 | v3) & 0x80) == 0 {
                let n = (u32::from(v0) << 18)
                    | (u32::from(v1) << 12)
                    | (u32::from(v2) << 6)
                    | u32::from(v3);
                out.extend_from_slice(&[
                    (n >> 16) as u8,
                    ((n >> 8) & 0xFF) as u8,
                    (n & 0xFF) as u8,
                ]);
                i += 4;
            } else {
                break;
            }
        }
        if i >= len {
            break;
        }
        let b = data[i];
        i += 1;
        if b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' {
            continue;
        }
        if b == b'=' {
            pad += 1;
            buf[bi] = 0;
            bi += 1;
        } else {
            let v = rev[b as usize];
            if v == 0xFF {
                if ignore_garbage {
                    continue;
                }
                return Err("invalid base64 input");
            }
            buf[bi] = v;
            bi += 1;
        }
        if bi == 4 {
            let n = (u32::from(buf[0]) << 18)
                | (u32::from(buf[1]) << 12)
                | (u32::from(buf[2]) << 6)
                | u32::from(buf[3]);
            out.push((n >> 16) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xFF) as u8);
            }
            if pad == 0 {
                out.push((n & 0xFF) as u8);
            }
            bi = 0;
            pad = 0;
        }
    }
    if bi == 2 {
        let n = (u32::from(buf[0]) << 18) | (u32::from(buf[1]) << 12);
        out.push((n >> 16) as u8);
    } else if bi == 3 {
        let n = (u32::from(buf[0]) << 18) | (u32::from(buf[1]) << 12) | (u32::from(buf[2]) << 6);
        out.push((n >> 16) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    } else if bi == 1 && !ignore_garbage {
        return Err("truncated base64 input");
    }
    Ok(out)
}

fn base64_decode_to(
    data: &[u8],
    ignore_garbage: bool,
    out: &mut impl Write,
) -> Result<(), &'static str> {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    let first_nl = find_byte_simd(&data[..data.len().min(256)], b'\n');
    let line_len = first_nl.map(|p| {
        if p > 0 && data[p - 1] == b'\r' {
            p - 1
        } else {
            p
        }
    });
    if data.len() < 1024 * 1024
        || threads <= 1
        || line_len.is_none_or(|l| l == 0 || !l.is_multiple_of(4))
    {
        let bytes = base64_decode_fast(data, ignore_garbage)?;
        return out.write_all(&bytes).map_err(|_| "write failed");
    }
    let mut bounds = Vec::with_capacity(threads + 1);
    bounds.push(0usize);
    let step = data.len() / threads;
    for t in 1..threads {
        let approx = t * step;
        if let Some(rel) = find_byte_simd(&data[approx..], b'\n') {
            let b = approx + rel + 1;
            if b > *bounds.last().unwrap_or(&0) && b < data.len() {
                bounds.push(b);
            }
        }
    }
    bounds.push(data.len());
    let num_parts = bounds.len() - 1;
    let parts: Vec<std::sync::Mutex<Result<Vec<u8>, &'static str>>> = (0..num_parts)
        .map(|_| std::sync::Mutex::new(Ok(Vec::new())))
        .collect();
    let bounds_ref = &bounds;
    let parts_ref = &parts;
    std::thread::scope(|sc| {
        for idx in 0..num_parts {
            let slice = &data[bounds_ref[idx]..bounds_ref[idx + 1]];
            sc.spawn(move || {
                let res = base64_decode_fast(slice, ignore_garbage);
                if let Ok(mut slot) = parts_ref[idx].lock() {
                    *slot = res;
                }
            });
        }
    });
    for m in parts {
        let v = m.into_inner().unwrap_or(Ok(Vec::new()))?;
        out.write_all(&v).map_err(|_| "write failed")?;
    }
    Ok(())
}

fn base32_encode_to(data: &[u8], hex: bool, wrap: usize, out: &mut impl Write) -> io::Result<()> {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    if data.len() >= 1024 * 1024 && threads > 1 && (wrap == 76 || wrap == 0) {
        // 95 input bytes -> 152 base32 chars = exactly 2 x 76-char lines!
        let quantum = if wrap == 76 { 95 * 128 } else { 5 * 2048 };
        let chunk_bytes = data.len().div_ceil(threads).div_ceil(quantum).max(1) * quantum;
        let num_parts = data.len().div_ceil(chunk_bytes);
        let parts: Vec<std::sync::Mutex<Vec<u8>>> = (0..num_parts)
            .map(|_| std::sync::Mutex::new(Vec::new()))
            .collect();
        let parts_ref = &parts;
        std::thread::scope(|sc| {
            for (idx, slice) in data.chunks(chunk_bytes).enumerate() {
                let is_last = idx + 1 == num_parts;
                sc.spawn(move || {
                    let raw = base32_encode(slice, hex);
                    let mut local = Vec::with_capacity(raw.len() + raw.len() / 76 + 4);
                    if wrap == 76 {
                        for line in raw.chunks(76) {
                            local.extend_from_slice(line);
                            local.push(b'\n');
                        }
                    } else {
                        local.extend_from_slice(&raw);
                        if is_last && !local.is_empty() {
                            local.push(b'\n');
                        }
                    }
                    if let Ok(mut slot) = parts_ref[idx].lock() {
                        *slot = local;
                    }
                });
            }
        });
        for m in parts {
            if let Ok(v) = m.into_inner() {
                out.write_all(&v)?;
            }
        }
        return Ok(());
    }
    let raw = base32_encode(data, hex);
    write_wrapped(out, &raw, wrap)
}

fn base32_decode_fast(
    data: &[u8],
    hex: bool,
    ignore_garbage: bool,
) -> Result<Vec<u8>, &'static str> {
    let tbl = if hex { B32_HEX } else { B32_STD };
    let mut rev = [0xFFu8; 256];
    for (i, &c) in tbl.iter().enumerate() {
        rev[c as usize] = i as u8;
        rev[c.to_ascii_lowercase() as usize] = i as u8;
    }
    let mut out = Vec::with_capacity((data.len() / 8) * 5 + 8);
    let len = data.len();
    let mut i = 0usize;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    while i < len {
        while bits == 0 && i + 8 <= len {
            let v0 = rev[data[i] as usize];
            let v1 = rev[data[i + 1] as usize];
            let v2 = rev[data[i + 2] as usize];
            let v3 = rev[data[i + 3] as usize];
            let v4 = rev[data[i + 4] as usize];
            let v5 = rev[data[i + 5] as usize];
            let v6 = rev[data[i + 6] as usize];
            let v7 = rev[data[i + 7] as usize];
            if ((v0 | v1 | v2 | v3 | v4 | v5 | v6 | v7) & 0x80) == 0 {
                let v = (u64::from(v0) << 35)
                    | (u64::from(v1) << 30)
                    | (u64::from(v2) << 25)
                    | (u64::from(v3) << 20)
                    | (u64::from(v4) << 15)
                    | (u64::from(v5) << 10)
                    | (u64::from(v6) << 5)
                    | u64::from(v7);
                out.extend_from_slice(&[
                    ((v >> 32) & 0xFF) as u8,
                    ((v >> 24) & 0xFF) as u8,
                    ((v >> 16) & 0xFF) as u8,
                    ((v >> 8) & 0xFF) as u8,
                    (v & 0xFF) as u8,
                ]);
                i += 8;
            } else {
                break;
            }
        }
        if i >= len {
            break;
        }
        let b = data[i];
        i += 1;
        if b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' || b == b'=' {
            continue;
        }
        let v = rev[b as usize];
        if v == 0xFF {
            if ignore_garbage {
                continue;
            }
            return Err("invalid base32 input");
        }
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn base32_decode_to(
    data: &[u8],
    hex: bool,
    ignore_garbage: bool,
    out: &mut impl Write,
) -> Result<(), &'static str> {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    let stride = 77 * 2;
    if data.len() < 1024 * 1024
        || threads <= 1
        || data.len() < stride * 2
        || data[76] != b'\n'
        || data[stride - 1] != b'\n'
    {
        let bytes = base32_decode_fast(data, hex, ignore_garbage)?;
        return out.write_all(&bytes).map_err(|_| "write failed");
    }
    let chunk_bytes = (data.len() / stride).div_ceil(threads).max(1) * stride;
    let mut bounds = Vec::with_capacity(threads + 1);
    bounds.push(0usize);
    let mut pos = chunk_bytes;
    while pos < data.len() {
        if data[pos - 1] != b'\n' {
            let bytes = base32_decode_fast(data, hex, ignore_garbage)?;
            return out.write_all(&bytes).map_err(|_| "write failed");
        }
        bounds.push(pos);
        pos += chunk_bytes;
    }
    bounds.push(data.len());
    let num_parts = bounds.len() - 1;
    let parts: Vec<std::sync::Mutex<Result<Vec<u8>, &'static str>>> = (0..num_parts)
        .map(|_| std::sync::Mutex::new(Ok(Vec::new())))
        .collect();
    let bounds_ref = &bounds;
    let parts_ref = &parts;
    std::thread::scope(|sc| {
        for idx in 0..num_parts {
            let slice = &data[bounds_ref[idx]..bounds_ref[idx + 1]];
            sc.spawn(move || {
                let res = base32_decode_fast(slice, hex, ignore_garbage);
                if let Ok(mut slot) = parts_ref[idx].lock() {
                    *slot = res;
                }
            });
        }
    });
    for m in parts {
        let v = m.into_inner().unwrap_or(Ok(Vec::new()))?;
        out.write_all(&v).map_err(|_| "write failed")?;
    }
    Ok(())
}

/// Unified CLI handler for `base64` (`kind == 64`), `base32` (`kind == 32`), and `base58` (`kind == 58`).
pub fn swiss_base_codec(kind: i64, args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut decode = false;
    let mut ignore_garbage = false;
    let mut url_or_hex = false;
    let mut wrap: usize = if kind == 58 { 0 } else { 76 };
    let mut file = "-".to_string();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-d" || a == "--decode" {
            decode = true;
        } else if a == "-i" || a == "--ignore-garbage" {
            ignore_garbage = true;
        } else if a == "--url" || a == "--hex" {
            url_or_hex = true;
        } else if a == "-w" && i + 1 < args.len() {
            i += 1;
            wrap = args[i].parse::<usize>().unwrap_or(76);
        } else if let Some(v) = a.strip_prefix("-w") {
            wrap = v.parse::<usize>().unwrap_or(76);
        } else if let Some(v) = a.strip_prefix("--wrap=") {
            wrap = v.parse::<usize>().unwrap_or(76);
        } else {
            file = a.clone();
        }
        i += 1;
    }

    let Ok(inp) = InputBuf::open(&file) else {
        let _ = writeln!(
            io::stderr(),
            "base{kind}: {file}: No such file or directory"
        );
        return 1;
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let data = inp.as_slice();
    if decode {
        let res = match kind {
            32 => base32_decode_to(data, url_or_hex, ignore_garbage, &mut *out),
            58 => base58_decode(data).and_then(|b| out.write_all(&b).map_err(|_| "write failed")),
            _ => base64_decode_to(data, ignore_garbage, &mut *out),
        };
        match res {
            Ok(()) => i64::from(out.flush().is_err()),
            Err(e) => {
                let _ = writeln!(io::stderr(), "base{kind}: {e}");
                1
            }
        }
    } else {
        let res = match kind {
            32 => base32_encode_to(data, url_or_hex, wrap, &mut *out),
            58 => {
                let enc = base58_encode(data);
                write_wrapped(&mut *out, &enc, wrap)
            }
            _ => base64_encode_to(data, url_or_hex, wrap, &mut *out),
        };
        i64::from(res.is_err() || out.flush().is_err())
    }
}

// ============================================================================
// 7. `dig` — Pure-Rust RFC 1035 DNS Client (UDP/TCP, A/AAAA/CNAME/MX/TXT/NS/SOA/PTR/SRV)
// ============================================================================

fn qtype_from_str(s: &str) -> Option<u16> {
    match s.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "CAA" => Some(257),
        "ANY" => Some(255),
        _ => None,
    }
}

fn qtype_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        257 => "CAA",
        _ => "TYPE",
    }
}

fn default_nameserver() -> String {
    if let Ok(txt) = fs::read_to_string("/etc/resolv.conf") {
        for line in txt.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver")
                && let Some(ip) = rest.split_whitespace().next()
                && !ip.is_empty()
            {
                return ip.to_string();
            }
        }
    }
    "1.1.1.1".to_string()
}

fn encode_dns_query(domain: &str, qtype: u16, txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let lb = label.as_bytes();
        let n = lb.len().min(63);
        pkt.push(n as u8);
        pkt.extend_from_slice(&lb[..n]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN class
    pkt
}

fn decode_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_off = off;
    let mut hops = 0usize;
    let mut terminated = false;
    while off < pkt.len() && hops < 64 {
        hops += 1;
        let len = pkt[off];
        if len == 0 {
            if !jumped {
                end_off = off + 1;
            }
            terminated = true;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(pkt[off + 1]);
            if ptr >= pkt.len() {
                return None;
            }
            if !jumped {
                end_off = off + 2;
                jumped = true;
            }
            off = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = usize::from(len);
        if off + 1 + l > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[off + 1..off + 1 + l]).into_owned());
        off += 1 + l;
    }
    if !terminated {
        return None;
    }
    let mut s = labels.join(".");
    s.push('.');
    Some((s, end_off))
}

fn format_rdata(pkt: &[u8], rtype: u16, rdata_off: usize, rdlen: usize) -> String {
    if rdata_off + rdlen > pkt.len() {
        return String::new();
    }
    let rd = &pkt[rdata_off..rdata_off + rdlen];
    match rtype {
        1 if rdlen == 4 => Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]).to_string(),
        28 if rdlen == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(rd);
            Ipv6Addr::from(arr).to_string()
        }
        2 | 5 | 12 => decode_dns_name(pkt, rdata_off).map_or_else(String::new, |(n, _)| n),
        15 if rdlen >= 3 => {
            let pref = u16::from_be_bytes([rd[0], rd[1]]);
            let exch = decode_dns_name(pkt, rdata_off + 2).map_or_else(String::new, |(n, _)| n);
            format!("{pref} {exch}")
        }
        16 => {
            let mut parts = Vec::new();
            let mut i = 0usize;
            while i < rd.len() {
                let l = usize::from(rd[i]);
                i += 1;
                if i + l > rd.len() {
                    break;
                }
                parts.push(format!("\"{}\"", String::from_utf8_lossy(&rd[i..i + l])));
                i += l;
            }
            parts.join(" ")
        }
        6 => {
            if let Some((mname, p1)) = decode_dns_name(pkt, rdata_off)
                && let Some((rname, p2)) = decode_dns_name(pkt, p1)
                && p2 + 20 <= pkt.len()
            {
                let ser = u32::from_be_bytes([pkt[p2], pkt[p2 + 1], pkt[p2 + 2], pkt[p2 + 3]]);
                let ref_s =
                    u32::from_be_bytes([pkt[p2 + 4], pkt[p2 + 5], pkt[p2 + 6], pkt[p2 + 7]]);
                let ret =
                    u32::from_be_bytes([pkt[p2 + 8], pkt[p2 + 9], pkt[p2 + 10], pkt[p2 + 11]]);
                let exp =
                    u32::from_be_bytes([pkt[p2 + 12], pkt[p2 + 13], pkt[p2 + 14], pkt[p2 + 15]]);
                let min =
                    u32::from_be_bytes([pkt[p2 + 16], pkt[p2 + 17], pkt[p2 + 18], pkt[p2 + 19]]);
                return format!("{mname} {rname} {ser} {ref_s} {ret} {exp} {min}");
            }
            String::new()
        }
        33 if rdlen >= 7 => {
            let prio = u16::from_be_bytes([rd[0], rd[1]]);
            let weight = u16::from_be_bytes([rd[2], rd[3]]);
            let port = u16::from_be_bytes([rd[4], rd[5]]);
            let target = decode_dns_name(pkt, rdata_off + 6).map_or_else(String::new, |(n, _)| n);
            format!("{prio} {weight} {port} {target}")
        }
        _ => format!("\\# {rdlen}"),
    }
}

pub fn swiss_dig(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut server = String::new();
    let mut port: u16 = 53;
    let mut domain = String::new();
    let mut qtype: u16 = 1; // A
    let mut short = false;
    let mut use_tcp = false;
    let mut noall = false;
    let mut answer_only = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if let Some(s) = a.strip_prefix('@') {
            server = s.to_string();
        } else if a == "+short" {
            short = true;
        } else if a == "+tcp" {
            use_tcp = true;
        } else if a == "+noall" {
            noall = true;
        } else if a == "+answer" {
            answer_only = true;
        } else if a.starts_with('+') {
            // Accept other +flags gracefully
        } else if a == "-t" && i + 1 < args.len() {
            i += 1;
            if let Some(qt) = qtype_from_str(&args[i]) {
                qtype = qt;
            }
        } else if a == "-p" && i + 1 < args.len() {
            i += 1;
            port = args[i].parse().unwrap_or(53);
        } else if a == "-x" && i + 1 < args.len() {
            i += 1;
            if let Ok(ip) = args[i].parse::<Ipv4Addr>() {
                let o = ip.octets();
                domain = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
                qtype = 12; // PTR
            }
        } else if !domain.is_empty()
            && let Some(qt) = qtype_from_str(a)
        {
            qtype = qt;
        } else {
            domain = a.clone();
        }
        i += 1;
    }

    if domain.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "usage: dig [@server] <domain> [type] [+short] [+tcp]"
        );
        return 2;
    }
    if server.is_empty() {
        server = default_nameserver();
    }
    let addr: SocketAddr = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([1, 1, 1, 1], port)))
    } else if let Ok(sa) = format!("{server}:{port}").parse::<SocketAddr>() {
        sa
    } else if let Ok(mut resolved) = format!("{server}:{port}").to_socket_addrs() {
        resolved
            .next()
            .unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], port)))
    } else {
        SocketAddr::from(([1, 1, 1, 1], port))
    };

    let mut txid_bytes = [0u8; 2];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut txid_bytes);
    }
    let txid = u16::from_be_bytes(txid_bytes) ^ (std::process::id() as u16) ^ 0x5A3C;
    let query = encode_dns_query(&domain, qtype, txid);
    let t0 = Instant::now();

    let resp = if use_tcp {
        let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
            let _ = writeln!(io::stderr(), "dig: connection to {addr} failed");
            return 9;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let len_be = (query.len() as u16).to_be_bytes();
        if s.write_all(&len_be).is_err() || s.write_all(&query).is_err() {
            return 9;
        }
        let mut rlen = [0u8; 2];
        if s.read_exact(&mut rlen).is_err() {
            return 9;
        }
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        if s.read_exact(&mut buf).is_err() {
            return 9;
        }
        buf
    } else {
        let bind_addr = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(sock) = UdpSocket::bind(bind_addr) else {
            return 9;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        if sock.send_to(&query, addr).is_err() {
            let _ = writeln!(io::stderr(), "dig: send to {addr} failed");
            return 9;
        }
        let mut buf = vec![0u8; 4096];
        let Ok((n, from_addr)) = sock.recv_from(&mut buf) else {
            let _ = writeln!(io::stderr(), "dig: timed out waiting for {addr}");
            return 9;
        };
        if from_addr.ip() != addr.ip() {
            let _ = writeln!(io::stderr(), "dig: unexpected DNS reply source {from_addr}");
            return 9;
        }
        buf.truncate(n);
        buf
    };

    let elapsed_ms = t0.elapsed().as_millis();
    if resp.len() < 12 {
        return 1;
    }
    let resp_txid = u16::from_be_bytes([resp[0], resp[1]]);
    if resp_txid != txid {
        let _ = writeln!(io::stderr(), "dig: mismatched DNS transaction ID");
        return 9;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let rcode = flags & 0x0F;
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = decode_dns_name(&resp, off) else {
            return 1;
        };
        off = next + 4;
    }

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let suppress_headers = short || (noall && answer_only);
    if !suppress_headers {
        let status = match rcode {
            0 => "NOERROR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            5 => "REFUSED",
            _ => "ERROR",
        };
        let _ = writeln!(
            out,
            ";; ->>HEADER<<- status: {status}, QUERY: {qdcount}, ANSWER: {ancount}"
        );
        if ancount > 0 {
            let _ = writeln!(out, ";; ANSWER SECTION:");
        }
    }

    for _ in 0..ancount {
        let Some((name, next)) = decode_dns_name(&resp, off) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([resp[next + 8], resp[next + 9]]));
        let rdata_off = next + 10;
        let val = format_rdata(&resp, rtype, rdata_off, rdlen);
        if short {
            let _ = writeln!(out, "{val}");
        } else {
            let tn = qtype_name(rtype);
            let _ = writeln!(out, "{name:<24} {ttl:<6} IN {tn:<6} {val}");
        }
        off = rdata_off + rdlen;
    }

    if !suppress_headers {
        let _ = writeln!(out, ";; Query time: {elapsed_ms} msec");
        let _ = writeln!(out, ";; SERVER: {addr}");
    }
    let _ = out.flush();
    i64::from(rcode != 0)
}

// ============================================================================
// 8. `tr` — 256-Byte LUT High-Speed Stream Translator (-d, -s, -c/-C, POSIX classes)
// ============================================================================

fn expand_tr_set(spec: &str) -> Vec<u8> {
    let b = spec.as_bytes();
    let mut out = Vec::with_capacity(b.len().max(16));
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'['
            && i + 2 < b.len()
            && b[i + 1] == b':'
            && let Some(end_rel) = b[i + 2..].windows(2).position(|w| w == b":]")
        {
            let cls = &spec[i + 2..i + 2 + end_rel];
            match cls {
                "lower" => out.extend(b'a'..=b'z'),
                "upper" => out.extend(b'A'..=b'Z'),
                "digit" => out.extend(b'0'..=b'9'),
                "alpha" => {
                    out.extend(b'A'..=b'Z');
                    out.extend(b'a'..=b'z');
                }
                "alnum" => {
                    out.extend(b'0'..=b'9');
                    out.extend(b'A'..=b'Z');
                    out.extend(b'a'..=b'z');
                }
                "space" => out.extend([b'\t', b'\n', 0x0b, 0x0c, b'\r', b' ']),
                "blank" => out.extend(*b"\t "),
                "xdigit" => {
                    out.extend(b'0'..=b'9');
                    out.extend(b'A'..=b'F');
                    out.extend(b'a'..=b'f');
                }
                "print" => out.extend(0x20u8..=0x7e),
                "cntrl" => {
                    out.extend(0x00u8..=0x1f);
                    out.push(0x7f);
                }
                "punct" => {
                    for c in 0x21u8..=0x7e {
                        if !c.is_ascii_alphanumeric() {
                            out.push(c);
                        }
                    }
                }
                _ => {}
            }
            i = i + 2 + end_rel + 2;
            continue;
        }
        let ch = if b[i] == b'\\' && i + 1 < b.len() {
            i += 2;
            match b[i - 1] {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 0x0b,
                b'f' => 0x0c,
                b'a' => 0x07,
                b'b' => 0x08,
                b'0' => 0,
                other => other,
            }
        } else {
            let c = b[i];
            i += 1;
            c
        };
        if i + 1 < b.len() && b[i] == b'-' {
            let end = if b[i + 1] == b'\\' && i + 2 < b.len() {
                i += 3;
                b[i - 1]
            } else {
                let c = b[i + 1];
                i += 2;
                c
            };
            if ch <= end {
                out.extend(ch..=end);
            } else {
                out.push(ch);
                out.push(b'-');
                out.push(end);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn swiss_tr(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut delete = false;
    let mut squeeze = false;
    let mut complement = false;
    let mut sets: Vec<String> = Vec::new();
    for a in args {
        if sets.is_empty() && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'd' => delete = true,
                    's' => squeeze = true,
                    'c' | 'C' => complement = true,
                    _ => {}
                }
            }
        } else {
            sets.push(a);
        }
    }
    if sets.is_empty() {
        let _ = writeln!(io::stderr(), "usage: tr [-dsc] SET1 [SET2]");
        return 1;
    }

    let mut s1 = expand_tr_set(&sets[0]);
    if complement {
        let mut present = [false; 256];
        for &c in &s1 {
            present[c as usize] = true;
        }
        s1 = (0u8..=255).filter(|&c| !present[c as usize]).collect();
    }
    let s2 = sets.get(1).map(|s| expand_tr_set(s)).unwrap_or_default();

    let mut stdin = io::stdin().lock();
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut in_buf = vec![0u8; 256 * 1024];

    if !delete && !squeeze {
        // Pure 256-byte LUT in-place translate fast path!
        if s2.is_empty() {
            let _ = writeln!(io::stderr(), "tr: missing operand SET2");
            return 1;
        }
        let mut lut: [u8; 256] = core::array::from_fn(|idx| idx as u8);
        let last2 = *s2.last().unwrap();
        for (idx, &src) in s1.iter().enumerate() {
            lut[src as usize] = s2.get(idx).copied().unwrap_or(last2);
        }
        loop {
            let n = stdin.read(&mut in_buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            for b in &mut in_buf[..n] {
                *b = lut[*b as usize];
            }
            if out.write_all(&in_buf[..n]).is_err() {
                return 1;
            }
        }
        let _ = out.flush();
        return 0;
    }

    if delete && !squeeze {
        // Branchless in-place compaction fast path (zero extra alloc, zero branch mispredictions!).
        let mut keep = [1usize; 256];
        for &c in &s1 {
            keep[c as usize] = 0;
        }
        loop {
            let n = stdin.read(&mut in_buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            let mut w = 0usize;
            for r in 0..n {
                let b = in_buf[r];
                in_buf[w] = b;
                w += keep[b as usize];
            }
            if w > 0 && out.write_all(&in_buf[..w]).is_err() {
                return 1;
            }
        }
        let _ = out.flush();
        return 0;
    }

    let mut del_map = [false; 256];
    let mut sq_map = [false; 256];
    let mut lut: [u8; 256] = core::array::from_fn(|idx| idx as u8);

    if delete {
        for &c in &s1 {
            del_map[c as usize] = true;
        }
        if squeeze {
            for &c in &s2 {
                sq_map[c as usize] = true;
            }
        }
    } else {
        // squeeze only, or translate + squeeze
        if !s2.is_empty() {
            let last2 = *s2.last().unwrap();
            for (idx, &src) in s1.iter().enumerate() {
                lut[src as usize] = s2.get(idx).copied().unwrap_or(last2);
            }
            for &c in &s2 {
                sq_map[c as usize] = true;
            }
        } else {
            for &c in &s1 {
                sq_map[c as usize] = true;
            }
        }
    }

    let mut out_buf = Vec::with_capacity(256 * 1024);
    let mut prev: Option<u8> = None;
    loop {
        let n = stdin.read(&mut in_buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        out_buf.clear();
        for &b in &in_buf[..n] {
            if delete && del_map[b as usize] {
                continue;
            }
            let mapped = if delete { b } else { lut[b as usize] };
            if squeeze && sq_map[mapped as usize] && prev == Some(mapped) {
                continue;
            }
            out_buf.push(mapped);
            prev = Some(mapped);
        }
        if out.write_all(&out_buf).is_err() {
            return 1;
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 9. `tac` — `mmap` + AVX2 Reverse Byte Scan (-s SEP, -b)
// ============================================================================

pub fn swiss_tac(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut sep = "\n".to_string();
    let mut before = false;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-b" || a == "--before" {
            before = true;
        } else if a == "-s" && i + 1 < args.len() {
            i += 1;
            sep = args[i].clone();
        } else if let Some(s) = a.strip_prefix("--separator=") {
            sep = s.to_string();
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let sep_bytes = sep.as_bytes();
    let mut rc = 0i64;
    for f in files {
        let Ok(inp) = InputBuf::open(&f) else {
            let _ = writeln!(io::stderr(), "tac: {f}: No such file or directory");
            rc = 1;
            continue;
        };
        let data = inp.as_slice();
        if data.is_empty() {
            continue;
        }
        if sep_bytes.len() == 1 && !before {
            let sb = sep_bytes[0];
            let mut end = data.len();
            // If file ends with `sb`, skip trailing separator for the first search.
            let mut search_end = if data[end - 1] == sb { end - 1 } else { end };
            loop {
                if let Some(pos) = rfind_byte_simd(&data[..search_end], sb) {
                    if out.write_all(&data[pos + 1..end]).is_err() {
                        return 1;
                    }
                    end = pos + 1;
                    search_end = pos;
                } else {
                    if out.write_all(&data[..end]).is_err() {
                        return 1;
                    }
                    break;
                }
            }
        } else if !sep_bytes.is_empty() {
            // General multi-byte / `-b` separator path
            let mut positions = Vec::new();
            let mut pos = 0usize;
            while pos + sep_bytes.len() <= data.len() {
                if &data[pos..pos + sep_bytes.len()] == sep_bytes {
                    positions.push(pos);
                    pos += sep_bytes.len();
                } else {
                    pos += 1;
                }
            }
            if before {
                let mut end = data.len();
                for &p in positions.iter().rev() {
                    let _ = out.write_all(&data[p..end]);
                    end = p;
                }
                if end > 0 {
                    let _ = out.write_all(&data[..end]);
                }
            } else {
                let mut end = data.len();
                for &p in positions.iter().rev() {
                    let split = p + sep_bytes.len();
                    if split < end {
                        let _ = out.write_all(&data[split..end]);
                        end = split;
                    }
                }
                if end > 0 {
                    let _ = out.write_all(&data[..end]);
                }
            }
        }
    }
    let _ = out.flush();
    rc
}

// ============================================================================
// 10. `xargs` (-n, -P, -0, -d, -I, -r, -t) with Zero-Thread `waitpid(-1)` Pool
// ============================================================================

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn getuid() -> u32;
}

pub fn swiss_xargs(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut nul_delim = false;
    let mut custom_delim: Option<u8> = None;
    let mut max_args: Option<usize> = None;
    let mut max_lines: Option<usize> = None;
    let mut input_file: Option<String> = None;
    let mut max_procs: usize = 1;
    let mut replace_str: Option<String> = None;
    let mut no_run_empty = false;
    let mut trace = false;
    let mut cmd: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if !cmd.is_empty() {
            cmd.push(a.clone());
        } else if a == "-0" || a == "--null" {
            nul_delim = true;
        } else if a == "-r" || a == "--no-run-if-empty" {
            no_run_empty = true;
        } else if a == "-t" || a == "--verbose" {
            trace = true;
        } else if a == "-n" && i + 1 < args.len() {
            i += 1;
            max_args = args[i].parse::<usize>().ok().map(|v| v.max(1));
        } else if let Some(v) = a.strip_prefix("-n") {
            max_args = v.parse::<usize>().ok().map(|v| v.max(1));
        } else if a == "-L" && i + 1 < args.len() {
            i += 1;
            max_lines = args[i].parse::<usize>().ok().map(|v| v.max(1));
        } else if let Some(v) = a.strip_prefix("-L") {
            max_lines = v.parse::<usize>().ok().map(|v| v.max(1));
        } else if (a == "-a" || a == "--arg-file") && i + 1 < args.len() {
            i += 1;
            input_file = Some(args[i].clone());
        } else if let Some(v) = a.strip_prefix("--arg-file=") {
            input_file = Some(v.to_string());
        } else if a == "-P" && i + 1 < args.len() {
            i += 1;
            let n = args[i].parse::<usize>().unwrap_or(1);
            max_procs = if n == 0 {
                std::thread::available_parallelism()
                    .map(std::num::NonZeroUsize::get)
                    .unwrap_or(4)
            } else {
                n
            };
        } else if let Some(v) = a.strip_prefix("-P") {
            let n = v.parse::<usize>().unwrap_or(1);
            max_procs = if n == 0 { 8 } else { n };
        } else if a == "-I" && i + 1 < args.len() {
            i += 1;
            replace_str = Some(args[i].clone());
        } else if let Some(v) = a.strip_prefix("-I") {
            replace_str = Some(v.to_string());
        } else if a == "-d" && i + 1 < args.len() {
            i += 1;
            custom_delim = match args[i].as_str() {
                "\\n" => Some(b'\n'),
                "\\t" => Some(b'\t'),
                "\\0" => Some(0),
                s => s.as_bytes().first().copied(),
            };
        } else if a == "--" {
            cmd.extend(args[i + 1..].iter().cloned());
            break;
        } else {
            cmd.push(a.clone());
        }
        i += 1;
    }

    if cmd.is_empty() {
        cmd.push("echo".to_string());
    }

    let mut raw = Vec::with_capacity(64 * 1024);
    if let Some(ref fpath) = input_file {
        match fs::read(fpath) {
            Ok(bytes) => raw = bytes,
            Err(_) => {
                let _ = writeln!(io::stderr(), "xargs: {fpath}: No such file or directory");
                return 1;
            }
        }
    } else {
        let _ = io::stdin().lock().read_to_end(&mut raw);
    }
    if let Some(lcount) = max_lines {
        let line_items: Vec<Vec<String>> = raw
            .split(|&b| b == b'\n')
            .map(|s| {
                String::from_utf8_lossy(s.strip_suffix(b"\r").unwrap_or(s))
                    .split_ascii_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .collect();
        if line_items.is_empty() {
            return 0;
        }
        let resolved = resolve_exe_once(&cmd[0]);
        let base_args = &cmd[1..];
        let mut rc = 0i64;
        for chunk in line_items.chunks(lcount) {
            let mut argv = base_args.to_vec();
            for line_toks in chunk {
                argv.extend(line_toks.iter().cloned());
            }
            if trace {
                let _ = writeln!(io::stderr(), "{} {}", cmd[0], argv.join(" "));
            }
            let st = Command::new(&resolved).args(&argv).status();
            if !matches!(st, Ok(s) if s.success()) {
                rc = 123;
            }
        }
        return rc;
    }
    let items: Vec<String> = if nul_delim {
        raw.split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    } else if let Some(d) = custom_delim {
        let mut v: Vec<String> = raw
            .split(|&b| b == d)
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if raw.last() == Some(&d) {
            v.pop();
        }
        v
    } else if replace_str.is_some() {
        raw.split(|&b| b == b'\n')
            .map(|s| s.strip_suffix(b"\r").unwrap_or(s))
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    } else {
        String::from_utf8_lossy(&raw)
            .split_ascii_whitespace()
            .map(str::to_string)
            .collect()
    };

    if items.is_empty() {
        if no_run_empty {
            return 0;
        }
        let resolved = resolve_exe_once(&cmd[0]);
        return Command::new(&resolved)
            .args(&cmd[1..])
            .status()
            .map_or(127, |s| i64::from(s.code().unwrap_or(1)));
    }

    let resolved = resolve_exe_once(&cmd[0]);
    let base_args = &cmd[1..];
    let mut batches: Vec<Vec<String>> = Vec::new();
    if let Some(ref repl) = replace_str {
        for item in &items {
            let mut argv = Vec::with_capacity(base_args.len());
            for a in base_args {
                argv.push(a.replace(repl, item));
            }
            batches.push(argv);
        }
    } else {
        let chunk_sz = max_args.unwrap_or(4096);
        for chunk in items.chunks(chunk_sz) {
            let mut argv = Vec::with_capacity(base_args.len() + chunk.len());
            argv.extend(base_args.iter().cloned());
            argv.extend(chunk.iter().cloned());
            batches.push(argv);
        }
    }

    if max_procs <= 1 || batches.len() == 1 {
        let mut rc = 0i64;
        for batch in &batches {
            if trace {
                let _ = writeln!(io::stderr(), "{} {}", cmd[0], batch.join(" "));
            }
            let c = Command::new(&resolved)
                .args(batch)
                .status()
                .map_or(127, |s| i64::from(s.code().unwrap_or(1)));
            if c != 0 {
                rc = 123;
            }
        }
        return rc;
    }

    {
        let mut children: Vec<std::process::Child> = Vec::with_capacity(max_procs);
        let mut idx: usize = 0;
        let mut rc = 0i64;
        while idx < batches.len() || !children.is_empty() {
            while idx < batches.len() && children.len() < max_procs {
                if trace {
                    let _ = writeln!(io::stderr(), "{} {}", cmd[0], batches[idx].join(" "));
                }
                match Command::new(&resolved).args(&batches[idx]).spawn() {
                    Ok(ch) => children.push(ch),
                    Err(_) => rc = 127,
                }
                idx += 1;
            }
            if !children.is_empty() {
                let mut reaped = false;
                let mut ci = 0;
                while ci < children.len() {
                    match children[ci].try_wait() {
                        Ok(Some(st)) => {
                            if !st.success() {
                                rc = 123;
                            }
                            let _ = children.swap_remove(ci).wait();
                            reaped = true;
                        }
                        Ok(None) => ci += 1,
                        Err(_) => {
                            rc = 123;
                            let _ = children.swap_remove(ci).wait();
                            reaped = true;
                        }
                    }
                }
                if !reaped {
                    if idx >= batches.len() {
                        let mut ch = children.remove(0);
                        if !ch.wait().is_ok_and(|s| s.success()) {
                            rc = 123;
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        }
        rc
    }
}

// ============================================================================
// 11. `du` (-s, -h, -a, -b/--apparent-size, -c, -k, -d/--max-depth)
// ============================================================================

fn fmt_human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["", "K", "M", "G", "T"];
    if bytes < 1024 {
        return format!("{bytes}");
    }
    let mut val = bytes as f64;
    let mut u = 0usize;
    while val >= 1024.0 && u + 1 < UNITS.len() {
        val /= 1024.0;
        u += 1;
    }
    if val < 10.0 {
        format!("{val:.1}{}", UNITS[u])
    } else {
        format!("{:.0}{}", val.ceil(), UNITS[u])
    }
}

struct DuOpts {
    apparent: bool,
    human: bool,
    all_files: bool,
    max_depth: Option<usize>,
}

fn du_format_size(bytes: u64, opts: &DuOpts) -> String {
    if opts.human {
        fmt_human_bytes(bytes)
    } else if opts.apparent {
        bytes.to_string()
    } else {
        bytes.div_ceil(1024).to_string()
    }
}

fn du_walk(
    path: &Path,
    depth: usize,
    opts: &DuOpts,
    seen: &mut HashSet<(u64, u64)>,
    out: &mut impl Write,
) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    #[cfg(unix)]
    let entry_bytes = {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 && !meta.file_type().is_dir() && !seen.insert((meta.dev(), meta.ino()))
        {
            return 0;
        }
        if opts.apparent {
            if meta.file_type().is_dir() {
                0
            } else {
                meta.len()
            }
        } else {
            meta.blocks() * 512
        }
    };
    #[cfg(not(unix))]
    let entry_bytes = {
        let _ = seen;
        meta.len()
    };

    if !meta.file_type().is_dir() {
        if opts.all_files && opts.max_depth.is_none_or(|md| depth <= md) {
            let sz = du_format_size(entry_bytes, opts);
            let _ = writeln!(out, "{sz}\t{}", path.display());
        }
        return entry_bytes;
    }

    let mut total = entry_bytes;
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            total += du_walk(&e.path(), depth + 1, opts, seen, out);
        }
    }
    if opts.max_depth.is_none_or(|md| depth <= md) {
        let sz = du_format_size(total, opts);
        let _ = writeln!(out, "{sz}\t{}", path.display());
    }
    total
}

pub fn swiss_du(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut opts = DuOpts {
        apparent: false,
        human: false,
        all_files: false,
        max_depth: None,
    };
    let mut grand_total = false;
    let mut paths = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--apparent-size" {
            opts.apparent = true;
        } else if let Some(v) = a.strip_prefix("--max-depth=") {
            opts.max_depth = v.parse().ok();
        } else if a == "-d" && i + 1 < args.len() {
            i += 1;
            opts.max_depth = args[i].parse().ok();
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    's' => opts.max_depth = Some(0),
                    'h' => opts.human = true,
                    'a' => opts.all_files = true,
                    'b' => opts.apparent = true,
                    'c' => grand_total = true,
                    'k' => {}
                    _ => {}
                }
            }
        } else {
            paths.push(a.clone());
        }
        i += 1;
    }
    if paths.is_empty() {
        paths.push(".".to_string());
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut grand = 0u64;
    for p in paths {
        grand += du_walk(Path::new(&p), 0, &opts, &mut seen, &mut *out);
    }
    if grand_total {
        let sz = du_format_size(grand, &opts);
        let _ = writeln!(out, "{sz}\ttotal");
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 12. `sleep`, `touch`, `ln`, `realpath`
// ============================================================================

pub fn swiss_sleep(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    if args.is_empty() {
        let _ = writeln!(io::stderr(), "sleep: missing operand");
        return 1;
    }
    let mut total_secs = 0.0f64;
    for a in args {
        let (num_str, mult) = if let Some(s) = a.strip_suffix("ms") {
            (s, 0.001)
        } else if let Some(s) = a.strip_suffix('s') {
            (s, 1.0)
        } else if let Some(s) = a.strip_suffix('m') {
            (s, 60.0)
        } else if let Some(s) = a.strip_suffix('h') {
            (s, 3600.0)
        } else if let Some(s) = a.strip_suffix('d') {
            (s, 86_400.0)
        } else {
            (a.as_str(), 1.0)
        };
        let Ok(v) = num_str.parse::<f64>() else {
            let _ = writeln!(io::stderr(), "sleep: invalid time interval `{a}`");
            return 1;
        };
        if v < 0.0 || !v.is_finite() {
            return 1;
        }
        total_secs += v * mult;
    }
    if total_secs > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(total_secs));
    }
    0
}

#[cfg(unix)]
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(unix)]
unsafe extern "C" {
    fn utimensat(
        dirfd: i32,
        pathname: *const core::ffi::c_char,
        times: *const Timespec,
        flags: i32,
    ) -> i32;
}

pub fn swiss_touch(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut no_create = false;
    let mut ref_file: Option<String> = None;
    let mut only_atime = false;
    let mut only_mtime = false;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-c" || a == "--no-create" {
            no_create = true;
        } else if a == "-a" {
            only_atime = true;
        } else if a == "-m" {
            only_mtime = true;
        } else if a == "-r" && i + 1 < args.len() {
            i += 1;
            ref_file = Some(args[i].clone());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if files.is_empty() {
        return 1;
    }

    let ref_time: Option<(i64, i64)> = ref_file.as_deref().and_then(|rf| {
        let m = fs::metadata(rf).ok()?;
        let dur = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some((dur.as_secs() as i64, i64::from(dur.subsec_nanos())))
    });

    let mut rc = 0i64;
    for f in files {
        let p = Path::new(&f);
        if !p.exists() {
            if no_create {
                continue;
            }
            if OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(p)
                .is_err()
            {
                rc = 1;
                continue;
            }
        }
        #[cfg(unix)]
        {
            #[cfg(target_os = "macos")]
            const AT_FDCWD: i32 = -2;
            #[cfg(not(target_os = "macos"))]
            const AT_FDCWD: i32 = -100;
            #[cfg(target_os = "macos")]
            const UTIME_NOW: i64 = -1;
            #[cfg(not(target_os = "macos"))]
            const UTIME_NOW: i64 = (1 << 30) - 1;
            #[cfg(target_os = "macos")]
            const UTIME_OMIT: i64 = -2;
            #[cfg(not(target_os = "macos"))]
            const UTIME_OMIT: i64 = (1 << 30) - 2;
            let (sec, nsec) = ref_time.unwrap_or((0, UTIME_NOW));
            let at = if only_mtime && !only_atime {
                Timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_OMIT,
                }
            } else {
                Timespec {
                    tv_sec: sec,
                    tv_nsec: nsec,
                }
            };
            let mt = if only_atime && !only_mtime {
                Timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_OMIT,
                }
            } else {
                Timespec {
                    tv_sec: sec,
                    tv_nsec: nsec,
                }
            };
            let times = [at, mt];
            if let Ok(cpath) = std::ffi::CString::new(f.as_bytes()) {
                // SAFETY: Valid NUL-terminated path and 2-element `Timespec` array.
                if unsafe { utimensat(AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) } != 0 {
                    rc = 1;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (ref_time, only_atime, only_mtime);
        }
    }
    rc
}

pub fn swiss_ln(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut symbolic = false;
    let mut force = false;
    let mut verbose = false;
    let mut no_deref = false;
    let mut pos = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    's' => symbolic = true,
                    'f' => force = true,
                    'v' => verbose = true,
                    'n' => no_deref = true,
                    _ => {}
                }
            }
        } else {
            pos.push(a);
        }
    }
    if pos.len() < 2 {
        let _ = writeln!(io::stderr(), "usage: ln [-sfvn] TARGET LINK_NAME");
        return 1;
    }
    let target = Path::new(&pos[0]);
    let raw_dst = Path::new(&pos[1]);
    let dst_is_dir = if no_deref {
        fs::symlink_metadata(raw_dst).is_ok_and(|m| m.file_type().is_dir())
    } else {
        fs::metadata(raw_dst).is_ok_and(|m| m.file_type().is_dir())
    };
    let dst = if dst_is_dir {
        if let Some(name) = target.file_name() {
            raw_dst.join(name)
        } else {
            raw_dst.to_path_buf()
        }
    } else {
        raw_dst.to_path_buf()
    };
    if force && fs::symlink_metadata(&dst).is_ok() {
        let _ = fs::remove_file(&dst);
    }
    let res = if symbolic {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &dst)
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "symlinks unsupported",
            ))
        }
    } else {
        fs::hard_link(target, &dst)
    };
    if let Err(e) = res {
        let _ = writeln!(io::stderr(), "ln: {e}");
        return 1;
    }
    if verbose {
        let Ok(mut out) = stdout_buf().lock() else {
            return 0;
        };
        let arrow = if symbolic { "->" } else { "=>" };
        let _ = writeln!(out, "'{}' {arrow} '{}'", dst.display(), target.display());
        let _ = out.flush();
    }
    0
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

fn canonicalize_missing(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let abs = normalize_lexical(path);
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    while let Some(parent) = cur.parent() {
        if let Ok(c) = fs::canonicalize(cur) {
            let mut res = c;
            for seg in tail.into_iter().rev() {
                res.push(seg);
            }
            return res;
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        cur = parent;
    }
    abs
}

fn make_relative(target: &Path, base: &Path) -> PathBuf {
    let tc: Vec<_> = target.components().collect();
    let bc: Vec<_> = base.components().collect();
    let common = tc.iter().zip(bc.iter()).take_while(|(a, b)| a == b).count();
    let mut rel = PathBuf::new();
    for _ in common..bc.len() {
        rel.push("..");
    }
    for c in &tc[common..] {
        rel.push(c.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    rel
}

pub fn swiss_realpath(args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    let mut require_existing = false;
    let mut no_symlinks = false;
    let mut zero = false;
    let mut rel_to: Option<String> = None;
    let mut paths = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-e" || a == "--canonicalize-existing" {
            require_existing = true;
        } else if a == "-m" || a == "--canonicalize-missing" {
            require_existing = false;
        } else if a == "-s" || a == "--strip" || a == "--no-symlinks" {
            no_symlinks = true;
        } else if a == "-z" || a == "--zero" {
            zero = true;
        } else if let Some(r) = a.strip_prefix("--relative-to=") {
            rel_to = Some(r.to_string());
        } else {
            paths.push(a.clone());
        }
        i += 1;
    }
    if paths.is_empty() {
        return 1;
    }
    let rel_base = rel_to.map(|r| {
        if no_symlinks {
            normalize_lexical(Path::new(&r))
        } else {
            canonicalize_missing(Path::new(&r))
        }
    });
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut rc = 0i64;
    for p in paths {
        let resolved = if no_symlinks {
            normalize_lexical(Path::new(&p))
        } else if require_existing {
            match fs::canonicalize(&p) {
                Ok(c) => c,
                Err(_) => {
                    let _ = writeln!(io::stderr(), "realpath: {p}: No such file or directory");
                    rc = 1;
                    continue;
                }
            }
        } else {
            canonicalize_missing(Path::new(&p))
        };
        let final_p = match &rel_base {
            Some(base) => make_relative(&resolved, base),
            None => resolved,
        };
        let term = if zero { "\0" } else { "\n" };
        let _ = write!(out, "{}{term}", final_p.display());
    }
    let _ = out.flush();
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_base32_base58_roundtrip_and_vectors_match() {
        assert_eq!(base64_encode(b"foobar", false), b"Zm9vYmFy");
        assert_eq!(base64_decode(b"Zm9vYmFy\n", false).unwrap(), b"foobar");
        assert_eq!(base32_encode(b"foobar", false), b"MZXW6YTBOI======");
        assert_eq!(
            base32_decode(b"MZXW6YTBOI======", false, false).unwrap(),
            b"foobar"
        );
        assert_eq!(base58_encode(b"Hello World!"), b"2NEpo7TZRRrLZSi2U");
        assert_eq!(
            base58_decode(b"2NEpo7TZRRrLZSi2U").unwrap(),
            b"Hello World!"
        );
        // Leading zero bytes preserved as '1's in Base58
        assert_eq!(base58_encode(&[0, 0, 1]), b"112");
        assert_eq!(base58_decode(b"112").unwrap(), &[0, 0, 1]);
    }

    #[test]
    fn tr_expansion_file_magic_rfind_and_dns_wire_codec_work() {
        assert_eq!(expand_tr_set("a-f"), b"abcdef");
        assert_eq!(expand_tr_set("[:digit:]"), b"0123456789");
        assert_eq!(expand_tr_set("\\n\\t"), b"\n\t");

        let hay = b"0123456789012345678901234567890123456789\nsecond\nthird";
        assert_eq!(rfind_byte_simd(hay, b'\n'), Some(47));

        assert!(
            classify_bytes(
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00\x00\x00\x00\x80",
                false
            )
            .contains("256 x 128")
        );
        assert!(classify_bytes(b"SQLite format 3\0extra", false).contains("SQLite"));
        assert!(classify_bytes(b"#!/usr/bin/env bash\necho hi\n", false).contains("script"));
        assert_eq!(
            classify_bytes(b"plain ascii\n", true),
            "text/plain; charset=us-ascii"
        );

        // Verify RFC 1035 DNS query + name compression pointer decoder
        let q = encode_dns_query("example.com", 1, 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        let (name, end) = decode_dns_name(&q, 12).unwrap();
        assert_eq!(name, "example.com.");
        assert_eq!(u16::from_be_bytes([q[end], q[end + 1]]), 1);
    }
}
