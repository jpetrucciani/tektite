//! Zero-dependency high-speed `moreutils` primitives for standalone static Tektite binaries:
//! - `io_sponge`: soak up stdin completely before atomically writing/appending to target file
//! - `io_ts`: 256 KiB streaming timestamp prefixer (`-s` since start, `-i` delta, custom format)
//! - `io_combine`: zero-copy `mmap` + FxHash `&[u8]` set operations (`and`, `not`, `or`, `xor`)
//! - `io_isutf8`: `mmap` + 4x unrolled AVX2 ASCII fast-path RFC 3629 UTF-8 validator
//! - `proc_chronic`: quiet-unless-failure command runner with concurrent stdout/stderr capture
//! - `proc_ifne`: run command iff stdin is non-empty (`-n` invert)
//! - `proc_pee`: concurrent multi-command stdin tee
//! - `proc_mispipe`: `cmd1 | cmd2` returning `cmd1`'s exit status
//! - `sys_errno_lookup`: built-in Linux POSIX errno table (`errno 2`, `ENOENT`, `-l`, `-s`)
//! - `proc_parallel`: multi-threaded parallel job runner (`-j N`)

use crate::coreutils_core::{find_byte_simd, stdout_buf, svec_to_vec};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
#[cfg(not(unix))]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// ============================================================================
// 0. Tiny Zero-Dep FxHash for Zero-Copy `&[u8]` Sets (`combine`)
// ============================================================================

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_ne_bytes(*chunk);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        for &b in rem {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
        }
        self.0 = h;
    }
}

type FastByteSet<'a> = HashSet<&'a [u8], BuildHasherDefault<FxHasher>>;

// ============================================================================
// 1. `sponge` — Soak up stdin completely, then atomically write/append target
// ============================================================================

pub fn io_sponge(path: &str, append: bool) -> i64 {
    let mut data = Vec::with_capacity(64 * 1024);
    let mut stdin = io::stdin().lock();
    let mut chunk = vec![0u8; 256 * 1024];
    loop {
        match stdin.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&chunk[..n]),
            Err(_) => return 1,
        }
    }
    drop(stdin);

    if path.is_empty() || path == "-" {
        let Ok(mut out) = stdout_buf().lock() else {
            return 1;
        };
        if out.write_all(&data).is_err() || out.flush().is_err() {
            return 1;
        }
        return 0;
    }

    if append {
        let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) else {
            return 1;
        };
        return i64::from(f.write_all(&data).is_err());
    }

    // Atomic same-directory temp file + rename when possible (preserves target on crash/OOM),
    // with seamless fallback to direct truncate+write (e.g. `/dev/null` or read-only parent dir).
    let target = Path::new(path);
    let existing_perms = fs::metadata(target).ok().map(|m| m.permissions());
    if let Some(parent) = target.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let fname = target
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sponge".to_string());
        let tmp = dir.join(format!(".{fname}.sponge.{}", std::process::id()));
        if let Ok(mut f) = File::create(&tmp) {
            if f.write_all(&data).is_ok() {
                drop(f);
                if let Some(perms) = existing_perms {
                    let _ = fs::set_permissions(&tmp, perms);
                }
                if fs::rename(&tmp, target).is_ok() {
                    return 0;
                }
            }
            let _ = fs::remove_file(&tmp);
        }
    }

    let Ok(mut f) = File::create(target) else {
        return 1;
    };
    i64::from(f.write_all(&data).is_err())
}

// ============================================================================
// 2. `ts` — High-Speed Streaming Line Timestamp Prefixer
// ============================================================================

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn civil_from_epoch(epoch_secs: i64) -> (i64, usize, u64, i64, i64, i64) {
    let days = epoch_secs.div_euclid(86_400);
    let sod = epoch_secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, hour, min, sec)
}

fn format_ts_wall(fmt: &str, secs: i64, micros: u32) -> String {
    let (year, month, day, hour, min, sec) = civil_from_epoch(secs);
    if fmt.is_empty() {
        let mon = MONTHS
            .get(month.saturating_sub(1))
            .copied()
            .unwrap_or("Jan");
        return format!("{mon} {day:02} {hour:02}:{min:02}:{sec:02}");
    }
    if fmt == "%Y-%m-%d %H:%M:%S" {
        return format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}");
    }
    let bytes = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'Y' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{year:04}"));
                    i += 2;
                }
                b'm' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{month:02}"));
                    i += 2;
                }
                b'b' => {
                    out.push_str(
                        MONTHS
                            .get(month.saturating_sub(1))
                            .copied()
                            .unwrap_or("Jan"),
                    );
                    i += 2;
                }
                b'd' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{day:02}"));
                    i += 2;
                }
                b'H' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{hour:02}"));
                    i += 2;
                }
                b'M' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{min:02}"));
                    i += 2;
                }
                b'S' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{sec:02}"));
                    i += 2;
                }
                b's' => {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{secs}"));
                    i += 2;
                }
                b'T' => {
                    let _ = std::fmt::Write::write_fmt(
                        &mut out,
                        format_args!("{hour:02}:{min:02}:{sec:02}"),
                    );
                    i += 2;
                }
                b'F' => {
                    let _ = std::fmt::Write::write_fmt(
                        &mut out,
                        format_args!("{year:04}-{month:02}-{day:02}"),
                    );
                    i += 2;
                }
                b'.' if i + 2 < bytes.len() && (bytes[i + 2] == b'S' || bytes[i + 2] == b's') => {
                    if bytes[i + 2] == b'S' {
                        let _ = std::fmt::Write::write_fmt(
                            &mut out,
                            format_args!("{sec:02}.{micros:06}"),
                        );
                    } else {
                        let _ = std::fmt::Write::write_fmt(
                            &mut out,
                            format_args!("{secs}.{micros:06}"),
                        );
                    }
                    i += 3;
                }
                b'%' => {
                    out.push('%');
                    i += 2;
                }
                other => {
                    out.push('%');
                    out.push(other as char);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn format_ts_rel(fmt: &str, elapsed_secs: u64, micros: u32) -> String {
    let hour = elapsed_secs / 3600;
    let min = (elapsed_secs % 3600) / 60;
    let sec = elapsed_secs % 60;
    if fmt.is_empty() || fmt == "%H:%M:%S" {
        return format!("{hour:02}:{min:02}:{sec:02}");
    }
    if fmt == "%H:%M:%.S" {
        return format!("{hour:02}:{min:02}:{sec:02}.{micros:06}");
    }
    if fmt == "%.s" {
        return format!("{elapsed_secs}.{micros:06}");
    }
    format_ts_wall(fmt, elapsed_secs as i64, micros)
}

/// Stream stdin to buffered stdout prepending a timestamp to every line.
/// `mode`: `0` = wallclock, `1` = `-s` (since start), `2` = `-i` (incremental delta).
pub fn io_ts(mode: i64, fmt: &str) -> i64 {
    let want_subsec = fmt.contains("%.");
    let start = Instant::now();
    let mut prev = start;
    let mut cached_sec: i64 = -1;
    let mut cached_prefix = String::new();

    let mut stdin = io::stdin().lock();
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };

    const CHUNK: usize = 256 * 1024;
    let mut buf = vec![0u8; CHUNK];
    let mut filled = 0usize;

    loop {
        if filled == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        let n = stdin.read(&mut buf[filled..]).unwrap_or(0);
        let is_eof = n == 0;
        filled += n;
        if filled == 0 && is_eof {
            break;
        }
        let process_end = if is_eof {
            filled
        } else if let Some(last_nl) = buf[..filled].iter().rposition(|&b| b == b'\n') {
            last_nl + 1
        } else {
            continue;
        };

        // Snapshot clock once per read batch when not in incremental/subsecond mode —
        // makes 100k-line pipes scream with ~1 clock_gettime per 256 KiB!
        let batch_wall = if mode == 0 && !want_subsec {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let s = dur.as_secs() as i64;
            if s != cached_sec {
                cached_sec = s;
                cached_prefix = format_ts_wall(fmt, s, 0);
                cached_prefix.push(' ');
            }
            Some(cached_prefix.as_bytes())
        } else if mode == 1 && !want_subsec {
            let s = start.elapsed().as_secs() as i64;
            if s != cached_sec {
                cached_sec = s;
                cached_prefix = format_ts_rel(fmt, s as u64, 0);
                cached_prefix.push(' ');
            }
            Some(cached_prefix.as_bytes())
        } else {
            None
        };

        let region = &buf[..process_end];
        let mut pos = 0usize;
        while pos < region.len() {
            let nl = find_byte_simd(&region[pos..], b'\n').map_or(region.len(), |off| pos + off);
            let line = &region[pos..nl];
            if let Some(pre) = batch_wall {
                let _ = out.write_all(pre);
            } else {
                let ts_str = match mode {
                    1 => {
                        let el = start.elapsed();
                        format_ts_rel(fmt, el.as_secs(), el.subsec_micros())
                    }
                    2 => {
                        let now = Instant::now();
                        let el = now.duration_since(prev);
                        prev = now;
                        format_ts_rel(fmt, el.as_secs(), el.subsec_micros())
                    }
                    _ => {
                        let dur = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default();
                        format_ts_wall(fmt, dur.as_secs() as i64, dur.subsec_micros())
                    }
                };
                let _ = out.write_all(ts_str.as_bytes());
                let _ = out.write_all(b" ");
            }
            let _ = out.write_all(line);
            let _ = out.write_all(b"\n");
            pos = (nl + 1).min(region.len());
        }

        let rem = filled - process_end;
        if rem > 0 {
            buf.copy_within(process_end..filled, 0);
        }
        filled = rem;
        let _ = out.flush();
        if is_eof {
            break;
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 3. `combine` — Zero-Copy `mmap` + FxHash `&[u8]` Set Ops (`and`/`not`/`or`/`xor`)
// ============================================================================

enum CombineBuf {
    Vec(Vec<u8>),
    #[cfg(unix)]
    Mmap(crate::coreutils_core::MmapBuf),
}

impl CombineBuf {
    fn open(path: &str) -> io::Result<Self> {
        if path == "-" {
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

fn for_each_line<'a>(data: &'a [u8], mut f: impl FnMut(&'a [u8])) {
    let mut pos = 0usize;
    while pos < data.len() {
        if let Some(rel) = find_byte_simd(&data[pos..], b'\n') {
            f(&data[pos..pos + rel]);
            pos = pos + rel + 1;
        } else {
            f(&data[pos..]);
            break;
        }
    }
}

/// Set operations on unsorted line-oriented files matching upstream `moreutils` `combine`:
/// `op` is `"and"`, `"not"`, `"or"`, or `"xor"`.
pub fn io_combine(file1: &str, op: &str, file2: &str) -> i64 {
    let Ok(b1) = CombineBuf::open(file1) else {
        return 1;
    };
    let Ok(b2) = CombineBuf::open(file2) else {
        return 1;
    };
    let d1 = b1.as_slice();
    let d2 = b2.as_slice();
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };

    let res: io::Result<()> = match op {
        "or" => (|| {
            out.write_all(d1)?;
            if !d1.is_empty() && d1.last() != Some(&b'\n') {
                out.write_all(b"\n")?;
            }
            out.write_all(d2)?;
            if !d2.is_empty() && d2.last() != Some(&b'\n') {
                out.write_all(b"\n")?;
            }
            out.flush()
        })(),
        "and" => (|| {
            let mut set2: FastByteSet<'_> =
                HashSet::with_capacity_and_hasher((d2.len() / 24).max(64), Default::default());
            for_each_line(d2, |line| {
                set2.insert(line);
            });
            let mut err: Option<io::Error> = None;
            for_each_line(d1, |line| {
                if err.is_none()
                    && set2.contains(line)
                    && let Err(e) = out.write_all(line).and_then(|()| out.write_all(b"\n"))
                {
                    err = Some(e);
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            out.flush()
        })(),
        "not" => (|| {
            let mut set2: FastByteSet<'_> =
                HashSet::with_capacity_and_hasher((d2.len() / 24).max(64), Default::default());
            for_each_line(d2, |line| {
                set2.insert(line);
            });
            let mut err: Option<io::Error> = None;
            for_each_line(d1, |line| {
                if err.is_none()
                    && !set2.contains(line)
                    && let Err(e) = out.write_all(line).and_then(|()| out.write_all(b"\n"))
                {
                    err = Some(e);
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            out.flush()
        })(),
        "xor" => (|| {
            let mut set2: FastByteSet<'_> =
                HashSet::with_capacity_and_hasher((d2.len() / 24).max(64), Default::default());
            for_each_line(d2, |line| {
                set2.insert(line);
            });
            let mut set1: FastByteSet<'_> =
                HashSet::with_capacity_and_hasher((d1.len() / 24).max(64), Default::default());
            let mut err: Option<io::Error> = None;
            for_each_line(d1, |line| {
                set1.insert(line);
                if err.is_none()
                    && !set2.contains(line)
                    && let Err(e) = out.write_all(line).and_then(|()| out.write_all(b"\n"))
                {
                    err = Some(e);
                }
            });
            for_each_line(d2, |line| {
                if err.is_none()
                    && !set1.contains(line)
                    && let Err(e) = out.write_all(line).and_then(|()| out.write_all(b"\n"))
                {
                    err = Some(e);
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            out.flush()
        })(),
        _ => return 2,
    };
    i64::from(res.is_err())
}

// ============================================================================
// 4. `isutf8` — 4x Unrolled AVX2 ASCII Fast-Path Strict RFC 3629 UTF-8 Validator
// ============================================================================

/// Returns `Ok(())` if `data` is valid UTF-8, or `Err(byte_offset)` of the first invalid byte.
pub fn validate_utf8_simd(data: &[u8]) -> Result<(), usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && data.len() >= 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { validate_utf8_avx2(data) };
        }
    }
    validate_utf8_scalar(data, 0)
}

#[inline]
fn validate_utf8_scalar(data: &[u8], base_off: usize) -> Result<(), usize> {
    let mut i = 0usize;
    let len = data.len();
    while i < len {
        let b0 = data[i];
        if b0 < 0x80 {
            i += 1;
            continue;
        }
        if (0xC2..=0xDF).contains(&b0) {
            if i + 1 >= len || (data[i + 1] & 0xC0) != 0x80 {
                return Err(base_off + i);
            }
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            if i + 2 >= len {
                return Err(base_off + i);
            }
            let (b1, b2) = (data[i + 1], data[i + 2]);
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
                return Err(base_off + i);
            }
            // Reject overlong encodings (E0 80..9F) and UTF-16 surrogates (ED A0..BF).
            if (b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0) {
                return Err(base_off + i);
            }
            i += 3;
        } else if (0xF0..=0xF4).contains(&b0) {
            if i + 3 >= len {
                return Err(base_off + i);
            }
            let (b1, b2, b3) = (data[i + 1], data[i + 2], data[i + 3]);
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
                return Err(base_off + i);
            }
            // Reject overlong (F0 80..8F) and > U+10FFFF (F4 90..BF).
            if (b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 >= 0x90) {
                return Err(base_off + i);
            }
            i += 4;
        } else {
            return Err(base_off + i);
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn validate_utf8_avx2(data: &[u8]) -> Result<(), usize> {
    use std::arch::x86_64::{_mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256};
    let len = data.len();
    let ptr = data.as_ptr();
    let mut i = 0usize;

    while i < len {
        // 4x unrolled (128 bytes/iter) pure-ASCII fast path: 5 SIMD instructions per 128 bytes!
        while i + 128 <= len {
            // SAFETY: `i + 128 <= len`.
            let c0 = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
            let c1 = unsafe { _mm256_loadu_si256(ptr.add(i + 32).cast()) };
            let c2 = unsafe { _mm256_loadu_si256(ptr.add(i + 64).cast()) };
            let c3 = unsafe { _mm256_loadu_si256(ptr.add(i + 96).cast()) };
            let combined = _mm256_or_si256(_mm256_or_si256(c0, c1), _mm256_or_si256(c2, c3));
            if _mm256_movemask_epi8(combined) == 0 {
                i += 128;
            } else {
                break;
            }
        }
        // Single 32-byte ASCII stride
        while i + 32 <= len {
            // SAFETY: `i + 32 <= len`.
            let c = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
            if _mm256_movemask_epi8(c) == 0 {
                i += 32;
            } else {
                break;
            }
        }
        if i >= len {
            break;
        }
        // Validate non-ASCII bytes until we land back on an ASCII run.
        let b0 = data[i];
        if b0 < 0x80 {
            i += 1;
            continue;
        }
        if (0xC2..=0xDF).contains(&b0) {
            if i + 1 >= len || (data[i + 1] & 0xC0) != 0x80 {
                return Err(i);
            }
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            if i + 2 >= len {
                return Err(i);
            }
            let (b1, b2) = (data[i + 1], data[i + 2]);
            if (b1 & 0xC0) != 0x80
                || (b2 & 0xC0) != 0x80
                || (b0 == 0xE0 && b1 < 0xA0)
                || (b0 == 0xED && b1 >= 0xA0)
            {
                return Err(i);
            }
            i += 3;
        } else if (0xF0..=0xF4).contains(&b0) {
            if i + 3 >= len {
                return Err(i);
            }
            let (b1, b2, b3) = (data[i + 1], data[i + 2], data[i + 3]);
            if (b1 & 0xC0) != 0x80
                || (b2 & 0xC0) != 0x80
                || (b3 & 0xC0) != 0x80
                || (b0 == 0xF0 && b1 < 0x90)
                || (b0 == 0xF4 && b1 >= 0x90)
            {
                return Err(i);
            }
            i += 4;
        } else {
            return Err(i);
        }
    }
    Ok(())
}

/// Validate UTF-8 of `path` (or stdin if `"-"`) using `mmap` + 4x AVX2 ASCII fast path.
/// Returns `0` if valid, `-1` on I/O error, or `(1 + byte_offset)` if invalid.
pub fn io_isutf8(path: &str) -> i64 {
    let Ok(buf) = CombineBuf::open(path) else {
        return -1;
    };
    let data = buf.as_slice();
    // Parallel chunk validation for large regular files >= 4 MiB (aligned on UTF-8 char starts!).
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    if data.len() >= 4 * 1024 * 1024 && threads > 1 {
        let mut bounds = Vec::with_capacity(threads + 1);
        bounds.push(0usize);
        let step = data.len() / threads;
        for t in 1..threads {
            let mut b = t * step;
            // Advance at most 3 bytes past any UTF-8 continuation byte (0b10xxxxxx).
            let mut hops = 0;
            while b < data.len() && (data[b] & 0xC0) == 0x80 && hops < 4 {
                b += 1;
                hops += 1;
            }
            if b > *bounds.last().unwrap_or(&0) && b < data.len() {
                bounds.push(b);
            }
        }
        bounds.push(data.len());
        let first_err = AtomicUsize::new(usize::MAX);
        let bounds_ref = &bounds;
        let first_err_ref = &first_err;
        std::thread::scope(|sc| {
            for idx in 0..bounds_ref.len() - 1 {
                let start = bounds_ref[idx];
                let end = bounds_ref[idx + 1];
                sc.spawn(move || {
                    if let Err(off) = validate_utf8_simd(&data[start..end]) {
                        first_err_ref.fetch_min(start + off, Ordering::Relaxed);
                    }
                });
            }
        });
        let err_off = first_err.load(Ordering::Relaxed);
        return if err_off == usize::MAX {
            0
        } else {
            (err_off + 1) as i64
        };
    }

    match validate_utf8_simd(data) {
        Ok(()) => 0,
        Err(off) => (off + 1) as i64,
    }
}

// ============================================================================
// 5. `chronic`, `ifne`, `pee`, `mispipe`, `parallel` — Process Orchestration
// ============================================================================

/// Run `cmd_svec` silently unless it exits non-zero (or `check_stderr && stderr non-empty`, or `verbose`).
pub fn proc_chronic(cmd_svec: i64, check_stderr: bool, verbose: bool) -> i64 {
    let args = svec_to_vec(cmd_svec);
    let Some((prog, rest)) = args.split_first() else {
        return 2;
    };
    let Ok(output) = Command::new(prog)
        .args(rest)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    else {
        return 127;
    };
    let code = i64::from(output.status.code().unwrap_or(1));
    let failed = code != 0 || (check_stderr && !output.stderr.is_empty());
    if failed || verbose {
        if verbose {
            let _ = io::stdout().write_all(b"STDOUT:\n");
        }
        let _ = io::stdout().write_all(&output.stdout);
        let _ = io::stdout().flush();
        if verbose {
            let _ = io::stderr().write_all(b"\nSTDERR:\n");
        }
        let _ = io::stderr().write_all(&output.stderr);
        let _ = io::stderr().flush();
        if verbose {
            let _ = writeln!(io::stdout(), "\nRETVAL: {code}");
        }
    }
    if failed && code == 0 { 2 } else { code }
}

/// Run `cmd_svec` iff stdin is non-empty (or iff stdin is empty when `invert == true`).
pub fn proc_ifne(cmd_svec: i64, invert: bool) -> i64 {
    let args = svec_to_vec(cmd_svec);
    let Some((prog, rest)) = args.split_first() else {
        return 2;
    };
    let mut stdin = io::stdin().lock();
    let mut probe = vec![0u8; 64 * 1024];
    let n = stdin.read(&mut probe).unwrap_or(0);

    if invert {
        if n == 0 {
            return Command::new(prog)
                .args(rest)
                .stdin(Stdio::null())
                .status()
                .map_or(127, |s| i64::from(s.code().unwrap_or(1)));
        }
        let mut out = io::stdout().lock();
        let _ = out.write_all(&probe[..n]);
        let _ = io::copy(&mut stdin, &mut out);
        let _ = out.flush();
        return 0;
    }

    if n == 0 {
        return 0;
    }
    let Ok(mut child) = Command::new(prog).args(rest).stdin(Stdio::piped()).spawn() else {
        return 127;
    };
    if let Some(mut child_in) = child.stdin.take() {
        let _ = child_in.write_all(&probe[..n]);
        let _ = io::copy(&mut stdin, &mut child_in);
    }
    child.wait().map_or(1, |s| i64::from(s.code().unwrap_or(1)))
}

/// Build a `sh -c <cmd>` Command that falls back to `<current_exe> sh -c <cmd>` when host `sh`
/// is unavailable (e.g. inside a `FROM scratch` container with only `tekbox`).
pub fn shell_command(cmd: &str) -> Command {
    let has_host_sh = Path::new("/bin/sh").is_file()
        || std::env::var("PATH")
            .is_ok_and(|pv| std::env::split_paths(&pv).any(|d| d.join("sh").is_file()));
    if has_host_sh {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    } else if let Ok(exe) = std::env::current_exe() {
        let mut c = Command::new(exe);
        c.arg("sh").arg("-c").arg(cmd);
        c
    } else {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    }
}

/// Pipe stdin simultaneously to every shell command in `cmds_svec`.
pub fn proc_pee(cmds_svec: i64) -> i64 {
    let cmds = svec_to_vec(cmds_svec);
    if cmds.is_empty() {
        let mut stdin = io::stdin().lock();
        let mut out = io::stdout().lock();
        let _ = io::copy(&mut stdin, &mut out);
        return 0;
    }
    let mut children = Vec::with_capacity(cmds.len());
    let mut stdins = Vec::with_capacity(cmds.len());
    for cmd in &cmds {
        let Ok(mut ch) = shell_command(cmd).stdin(Stdio::piped()).spawn() else {
            return 127;
        };
        stdins.push(ch.stdin.take());
        children.push(ch);
    }
    let mut stdin = io::stdin().lock();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = stdin.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        for slot in &mut stdins {
            if let Some(w) = slot.as_mut()
                && w.write_all(slice).is_err()
            {
                *slot = None;
            }
        }
    }
    drop(stdins);
    let mut rc = 0i64;
    for mut ch in children {
        let c = ch.wait().map_or(1, |s| i64::from(s.code().unwrap_or(1)));
        if c != 0 && rc == 0 {
            rc = c;
        }
    }
    rc
}

/// Pipe `cmd1 | cmd2` via `sh -c` and return `cmd1`'s exit code.
pub fn proc_mispipe(cmd1: &str, cmd2: &str) -> i64 {
    let Ok(mut c1) = shell_command(cmd1).stdout(Stdio::piped()).spawn() else {
        return 127;
    };
    let Some(c1_out) = c1.stdout.take() else {
        return 1;
    };
    let Ok(mut c2) = shell_command(cmd2).stdin(Stdio::from(c1_out)).spawn() else {
        let _ = c1.wait();
        return 127;
    };
    let rc1 = c1.wait().map_or(1, |s| i64::from(s.code().unwrap_or(1)));
    let _ = c2.wait();
    rc1
}

/// Resolve `prog` once against `$PATH` so parallel spawns avoid repeating `PATH` directory scans.
fn resolve_in_path(prog: &str) -> std::path::PathBuf {
    let p = Path::new(prog);
    if prog.contains('/') {
        return p.to_path_buf();
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(prog);
            if cand.is_file() {
                return cand;
            }
        }
    }
    p.to_path_buf()
}

/// Run `cmd_svec` + one item from `args_svec` in parallel across up to `max_jobs` concurrent children.
/// Uses a zero-thread sliding window + `waitpid(-1)` reaping on Unix (zero thread-spawn or
/// `ENV_LOCK` contention, single `$PATH` resolution!) and returns the count of failing jobs.
pub fn proc_parallel(cmd_svec: i64, args_svec: i64, max_jobs: i64) -> i64 {
    let cmd = svec_to_vec(cmd_svec);
    let items = svec_to_vec(args_svec);
    let Some((prog, base_args)) = cmd.split_first() else {
        return 2;
    };
    if items.is_empty() {
        return 0;
    }
    let default_jobs = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let jobs = if max_jobs <= 0 {
        default_jobs
    } else {
        (max_jobs as usize).max(1)
    }
    .min(items.len());

    let resolved = resolve_in_path(prog);

    #[cfg(unix)]
    {
        let mut children: Vec<std::process::Child> = Vec::with_capacity(jobs);
        let mut failures: i64 = 0;
        let mut idx: usize = 0;

        while idx < items.len() || !children.is_empty() {
            while idx < items.len() && children.len() < jobs {
                match Command::new(&resolved)
                    .args(base_args)
                    .arg(&items[idx])
                    .spawn()
                {
                    Ok(child) => children.push(child),
                    Err(_) => failures += 1,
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
                                failures += 1;
                            }
                            let _ = children.swap_remove(ci).wait();
                            reaped = true;
                        }
                        Ok(None) => ci += 1,
                        Err(_) => {
                            failures += 1;
                            let _ = children.swap_remove(ci).wait();
                            reaped = true;
                        }
                    }
                }
                if !reaped {
                    if idx >= items.len() {
                        let mut ch = children.remove(0);
                        if !ch.wait().is_ok_and(|s| s.success()) {
                            failures += 1;
                        }
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
            }
        }
        failures.min(255)
    }

    #[cfg(not(unix))]
    {
        let next_idx = AtomicUsize::new(0);
        let failures = AtomicI64::new(0);
        let items_ref = &items;
        let next_ref = &next_idx;
        let fail_ref = &failures;
        let resolved_ref = &resolved;
        std::thread::scope(|sc| {
            for _ in 0..jobs {
                sc.spawn(move || {
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= items_ref.len() {
                            break;
                        }
                        let ok = Command::new(resolved_ref)
                            .args(base_args)
                            .arg(&items_ref[idx])
                            .status()
                            .is_ok_and(|s| s.success());
                        if !ok {
                            fail_ref.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        failures.load(Ordering::Relaxed).min(255)
    }
}

// ============================================================================
// 6. `errno` — Built-In Zero-Dep Linux POSIX Errno Table
// ============================================================================

const LINUX_ERRNOS: &[(i32, &str, &str)] = &[
    (1, "EPERM", "Operation not permitted"),
    (2, "ENOENT", "No such file or directory"),
    (3, "ESRCH", "No such process"),
    (4, "EINTR", "Interrupted system call"),
    (5, "EIO", "Input/output error"),
    (6, "ENXIO", "No such device or address"),
    (7, "E2BIG", "Argument list too long"),
    (8, "ENOEXEC", "Exec format error"),
    (9, "EBADF", "Bad file descriptor"),
    (10, "ECHILD", "No child processes"),
    (11, "EAGAIN", "Resource temporarily unavailable"),
    (12, "ENOMEM", "Cannot allocate memory"),
    (13, "EACCES", "Permission denied"),
    (14, "EFAULT", "Bad address"),
    (15, "ENOTBLK", "Block device required"),
    (16, "EBUSY", "Device or resource busy"),
    (17, "EEXIST", "File exists"),
    (18, "EXDEV", "Invalid cross-device link"),
    (19, "ENODEV", "No such device"),
    (20, "ENOTDIR", "Not a directory"),
    (21, "EISDIR", "Is a directory"),
    (22, "EINVAL", "Invalid argument"),
    (23, "ENFILE", "Too many open files in system"),
    (24, "EMFILE", "Too many open files"),
    (25, "ENOTTY", "Inappropriate ioctl for device"),
    (26, "ETXTBSY", "Text file busy"),
    (27, "EFBIG", "File too large"),
    (28, "ENOSPC", "No space left on device"),
    (29, "ESPIPE", "Illegal seek"),
    (30, "EROFS", "Read-only file system"),
    (31, "EMLINK", "Too many links"),
    (32, "EPIPE", "Broken pipe"),
    (33, "EDOM", "Numerical argument out of domain"),
    (34, "ERANGE", "Numerical result out of range"),
    (35, "EDEADLK", "Resource deadlock avoided"),
    (36, "ENAMETOOLONG", "File name too long"),
    (37, "ENOLCK", "No locks available"),
    (38, "ENOSYS", "Function not implemented"),
    (39, "ENOTEMPTY", "Directory not empty"),
    (40, "ELOOP", "Too many levels of symbolic links"),
    (42, "ENOMSG", "No message of desired type"),
    (43, "EIDRM", "Identifier removed"),
    (61, "ENODATA", "No data available"),
    (62, "ETIME", "Timer expired"),
    (71, "EPROTO", "Protocol error"),
    (74, "EBADMSG", "Bad message"),
    (75, "EOVERFLOW", "Value too large for defined data type"),
    (
        84,
        "EILSEQ",
        "Invalid or incomplete multibyte or wide character",
    ),
    (88, "ENOTSOCK", "Socket operation on non-socket"),
    (89, "EDESTADDRREQ", "Destination address required"),
    (90, "EMSGSIZE", "Message too long"),
    (91, "EPROTOTYPE", "Protocol wrong type for socket"),
    (92, "ENOPROTOOPT", "Protocol not available"),
    (93, "EPROTONOSUPPORT", "Protocol not supported"),
    (95, "EOPNOTSUPP", "Operation not supported"),
    (
        97,
        "EAFNOSUPPORT",
        "Address family not supported by protocol",
    ),
    (98, "EADDRINUSE", "Address already in use"),
    (99, "EADDRNOTAVAIL", "Cannot assign requested address"),
    (100, "ENETDOWN", "Network is down"),
    (101, "ENETUNREACH", "Network is unreachable"),
    (102, "ENETRESET", "Network dropped connection on reset"),
    (103, "ECONNABORTED", "Software caused connection abort"),
    (104, "ECONNRESET", "Connection reset by peer"),
    (105, "ENOBUFS", "No buffer space available"),
    (106, "EISCONN", "Transport endpoint is already connected"),
    (107, "ENOTCONN", "Transport endpoint is not connected"),
    (
        108,
        "ESHUTDOWN",
        "Cannot send after transport endpoint shutdown",
    ),
    (110, "ETIMEDOUT", "Connection timed out"),
    (111, "ECONNREFUSED", "Connection refused"),
    (112, "EHOSTDOWN", "Host is down"),
    (113, "EHOSTUNREACH", "No route to host"),
    (114, "EALREADY", "Operation already in progress"),
    (115, "EINPROGRESS", "Operation now in progress"),
    (116, "ESTALE", "Stale file handle"),
    (122, "EDQUOT", "Disk quota exceeded"),
    (125, "ECANCELED", "Operation canceled"),
    (126, "ENOKEY", "Required key not available"),
    (130, "EOWNERDEAD", "Owner died"),
    (131, "ENOTRECOVERABLE", "State not recoverable"),
    (132, "ERFKILL", "Operation not possible due to RF-kill"),
    (133, "EHWPOISON", "Memory page has hardware error"),
];

/// Look up POSIX errno by code, name, list-all (`mode == 1`), or substring search (`mode == 2`).
#[must_use]
pub fn sys_errno_lookup(query: &str, mode: i64) -> String {
    if mode == 1 {
        let mut out = String::with_capacity(4096);
        for &(code, name, desc) in LINUX_ERRNOS {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{name} {code} {desc}\n"));
        }
        return out;
    }
    if mode == 2 {
        let q = query.to_ascii_lowercase();
        let mut out = String::new();
        for &(code, name, desc) in LINUX_ERRNOS {
            if name.to_ascii_lowercase().contains(&q) || desc.to_ascii_lowercase().contains(&q) {
                let _ =
                    std::fmt::Write::write_fmt(&mut out, format_args!("{name} {code} {desc}\n"));
            }
        }
        return out;
    }
    if let Ok(num) = query.trim().parse::<i32>() {
        for &(code, name, desc) in LINUX_ERRNOS {
            if code == num {
                return format!("{name} {code} {desc}\n");
            }
        }
        return String::new();
    }
    let up = query.trim().to_ascii_uppercase();
    for &(code, name, desc) in LINUX_ERRNOS {
        if name == up || (up == "EWOULDBLOCK" && code == 11) {
            return format!("{name} {code} {desc}\n");
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avx2_utf8_validation_catches_invalid_sequences_and_accepts_valid() {
        let valid_ascii = b"the quick brown fox jumps over the lazy dog 0123456789\n".repeat(100);
        assert_eq!(validate_utf8_simd(&valid_ascii), Ok(()));

        let valid_utf8 = "hello café naïve 日本語 🚀 world!\n".repeat(50);
        assert_eq!(validate_utf8_simd(valid_utf8.as_bytes()), Ok(()));

        // Invalid lone continuation byte after 140 ASCII bytes (crosses 128B SIMD unroll!)
        let mut bad = vec![b'a'; 140];
        bad.push(0x80);
        assert_eq!(validate_utf8_simd(&bad), Err(140));

        // Overlong 2-byte NUL (C0 80)
        assert_eq!(validate_utf8_simd(&[0xC0, 0x80]), Err(0));
        // UTF-16 surrogate (ED A0 80)
        assert_eq!(validate_utf8_simd(&[0xED, 0xA0, 0x80]), Err(0));
        // > U+10FFFF (F4 90 80 80)
        assert_eq!(validate_utf8_simd(&[0xF4, 0x90, 0x80, 0x80]), Err(0));
    }

    #[test]
    fn errno_and_ts_formatting_work() {
        assert_eq!(
            sys_errno_lookup("2", 0),
            "ENOENT 2 No such file or directory\n"
        );
        assert_eq!(
            sys_errno_lookup("ENOENT", 0),
            "ENOENT 2 No such file or directory\n"
        );
        assert!(sys_errno_lookup("permission", 2).contains("EACCES 13"));
        assert_eq!(
            format_ts_wall("%Y-%m-%d %H:%M:%S", 0, 0),
            "1970-01-01 00:00:00"
        );
        assert_eq!(format_ts_rel("%H:%M:%S", 3661, 0), "01:01:01");
    }
}
