//! Extended zero-dependency `tekbox` applets and flag-complete upgraded handlers:
//! - 12 system/container applets: `date`, `uname`, `df`, `id`, `whoami`, `hostname`, `nproc`,
//!   `uptime`, `readlink`, `mktemp`, `timeout`, `watch`
//! - 9 text/binary applets: `strings`, `diff`, `tree`, `shuf`, `rev`, `nl`, `paste`, `comm`, `split`
//! - 10 flag-complete upgraded handlers: `ls`, `grep`, `sort`, `wc`, `head`, `tail`, `uniq`,
//!   `cut`, `find`, `cp`
//! - Unified `swiss_dispatch(name, args_svec)` dispatcher (also routing `md5sum`, `sha1sum`,
//!   `sha512sum`, `cksum`, `sha256sum`, `nc`, `curl`).

#![cfg_attr(not(unix), allow(unused_variables))]

use crate::coreutils_core::{
    find_byte_simd, find_subslice_ascii_ci_simd, find_subslice_simd, fs_mode_str, fs_mtime_str,
    glob_match, io_isatty, stdout_buf, svec_to_vec, sys_groupname, sys_username,
};
use crate::toolbox_hash_net::{HashAlgo, run_cksum, run_curl, run_hashsum, run_nc};
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )
))]
#[repr(C)]
struct RawUtsName {
    sysname: [u8; 256],
    nodename: [u8; 256],
    release: [u8; 256],
    version: [u8; 256],
    machine: [u8; 256],
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
#[repr(C)]
struct RawUtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

#[cfg(all(unix, target_os = "macos"))]
#[repr(C)]
struct RawStatVfs {
    f_bsize: usize,
    f_frsize: usize,
    f_blocks: u32,
    f_bfree: u32,
    f_bavail: u32,
    _rest: [u64; 32],
}

#[cfg(all(unix, not(target_os = "macos")))]
#[repr(C)]
struct RawStatVfs {
    f_bsize: usize,
    f_frsize: usize,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    _rest: [u64; 32],
}

#[cfg(unix)]
unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgid() -> u32;
    fn gethostname(name: *mut u8, len: usize) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn uname(buf: *mut RawUtsName) -> i32;
    #[allow(clashing_extern_declarations)]
    fn statvfs(path: *const std::ffi::c_char, buf: *mut RawStatVfs) -> i32;
}

// ============================================================================
// Shared Utilities (civil calendar, human sizes, xorshift64*, mmap reader)
// ============================================================================

/// Howard Hinnant's exact civil-from-days algorithm (Gregorian UTC).
fn unix_to_utc(epoch_secs: i64) -> (i64, u32, u32, u32, u32, u32, u32, u32) {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    // Day of week: 1970-01-01 was Thursday (4, with Sunday = 0)
    let wday = (days + 4).rem_euclid(7) as u32;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + i64::from(m <= 2);

    // 1-based day of year
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    const MDAYS: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let yday = MDAYS[(m - 1) as usize] + d + u32::from(leap && m > 2);

    (year, m, d, hour, min, sec, wday, yday)
}

fn format_strftime_utc(fmt: &str, epoch_secs: i64) -> String {
    const WDAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const WDAYS_LONG: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS_SHORT: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const MONTHS_LONG: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let (y, m, d, hh, mm, ss, wday, yday) = unix_to_utc(epoch_secs);
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        match spec {
            'Y' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{y:04}"));
            }
            'y' => {
                let _ =
                    std::fmt::Write::write_fmt(&mut out, format_args!("{:02}", y.rem_euclid(100)));
            }
            'm' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{m:02}"));
            }
            'd' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{d:02}"));
            }
            'e' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{d:2}"));
            }
            'H' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{hh:02}"));
            }
            'M' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{mm:02}"));
            }
            'S' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{ss:02}"));
            }
            's' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{epoch_secs}"));
            }
            'F' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{y:04}-{m:02}-{d:02}"));
            }
            'T' => {
                let _ =
                    std::fmt::Write::write_fmt(&mut out, format_args!("{hh:02}:{mm:02}:{ss:02}"));
            }
            'Z' => out.push_str("UTC"),
            'z' => out.push_str("+0000"),
            'a' => out.push_str(WDAYS_SHORT[wday as usize]),
            'A' => out.push_str(WDAYS_LONG[wday as usize]),
            'b' | 'h' => out.push_str(MONTHS_SHORT[(m - 1) as usize]),
            'B' => out.push_str(MONTHS_LONG[(m - 1) as usize]),
            'j' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{yday:03}"));
            }
            'w' => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{wday}"));
            }
            'u' => {
                let iso_w = if wday == 0 { 7 } else { wday };
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{iso_w}"));
            }
            'n' => out.push('\n'),
            't' => out.push('\t'),
            '%' => out.push('%'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "K", "M", "G", "T", "P"];
    if bytes < 1024 {
        return format!("{bytes}");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if val < 10.0 {
        format!("{val:.1}{}", UNITS[idx])
    } else {
        format!("{:.0}{}", val, UNITS[idx])
    }
}

fn parse_byte_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, mult) = match last {
        b'b' => (&s[..s.len() - 1], 512u64),
        b'c' => (&s[..s.len() - 1], 1u64),
        b'k' | b'K' => (&s[..s.len() - 1], 1024u64),
        b'm' | b'M' => (&s[..s.len() - 1], 1024 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        b't' | b'T' => (&s[..s.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    num_str.parse::<u64>().ok().map(|n| n.saturating_mul(mult))
}

fn parse_duration_secs(s: &str) -> Option<f64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(ms) = s.strip_suffix("ms") {
        return ms
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v / 1000.0).min(86_400.0 * 365.0));
    }
    let (num, mult) = if let Some(v) = s.strip_suffix('s') {
        (v, 1.0)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60.0)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600.0)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400.0)
    } else {
        (s, 1.0)
    };
    num.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| (v * mult).min(86_400.0 * 365.0))
}

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn from_entropy() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        let pid = u64::from(std::process::id());
        let mut s = nanos ^ (pid.wrapping_mul(0xbf58_476d_1ce4_e5b9)) ^ 0x94d0_49bb_1331_11eb;
        if s == 0 {
            s = 0xdead_beef_cafe_babe;
        }
        Self { state: s }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[inline]
    fn gen_range(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as usize
    }
}

enum FastInput {
    Vec(Vec<u8>),
    #[cfg(unix)]
    Mmap(crate::coreutils_core::MmapBuf),
}

impl FastInput {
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

// ============================================================================
// 1. 12 System & Container Applets
// ============================================================================

pub fn run_date(args: &[String]) -> i64 {
    let mut epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut fmt = String::from("%a %b %e %T %Z %Y");

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-u" || a == "--utc" {
            // UTC is already default
        } else if a == "-I" || a == "--iso-8601" {
            fmt = "%Y-%m-%d".to_string();
        } else if a == "-Is" || a == "-Iseconds" || a == "--iso-8601=seconds" {
            fmt = "%Y-%m-%dT%H:%M:%S+00:00".to_string();
        } else if a == "-R" || a == "--rfc-email" || a == "--rfc-2822" {
            fmt = "%a, %d %b %Y %H:%M:%S +0000".to_string();
        } else if (a == "-d" || a == "--date") && i + 1 < args.len() {
            i += 1;
            let val = args[i].trim();
            if let Some(raw) = val.strip_prefix('@') {
                if let Ok(e) = raw.parse::<i64>() {
                    epoch = e;
                } else {
                    let _ = writeln!(io::stderr(), "date: invalid date '{val}'");
                    return 1;
                }
            } else if let Ok(e) = val.parse::<i64>() {
                epoch = e;
            } else {
                let _ = writeln!(
                    io::stderr(),
                    "date: unsupported date spec '{val}' (use @EPOCH)"
                );
                return 1;
            }
        } else if let Some(f) = a.strip_prefix('+') {
            fmt = f.to_string();
        }
        i += 1;
    }

    let rendered = format_strftime_utc(&fmt, epoch);
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "{rendered}");
    let _ = out.flush();
    0
}

pub fn run_uname(args: &[String]) -> i64 {
    let mut show_s = false;
    let mut show_n = false;
    let mut show_r = false;
    let mut show_v = false;
    let mut show_m = false;
    let mut show_o = false;

    for a in args {
        if let Some(rest) = a.strip_prefix('-') {
            if rest.starts_with('-') {
                match a.as_str() {
                    "--all" => {
                        show_s = true;
                        show_n = true;
                        show_r = true;
                        show_v = true;
                        show_m = true;
                        show_o = true;
                    }
                    "--kernel-name" => show_s = true,
                    "--nodename" => show_n = true,
                    "--kernel-release" => show_r = true,
                    "--kernel-version" => show_v = true,
                    "--machine" => show_m = true,
                    "--operating-system" => show_o = true,
                    _ => {}
                }
            } else {
                for ch in rest.chars() {
                    match ch {
                        'a' => {
                            show_s = true;
                            show_n = true;
                            show_r = true;
                            show_v = true;
                            show_m = true;
                            show_o = true;
                        }
                        's' => show_s = true,
                        'n' => show_n = true,
                        'r' => show_r = true,
                        'v' => show_v = true,
                        'm' => show_m = true,
                        'o' => show_o = true,
                        _ => {}
                    }
                }
            }
        }
    }
    if !(show_s || show_n || show_r || show_v || show_m || show_o) {
        show_s = true;
    }

    #[cfg(unix)]
    let (sysname, nodename, release, version, machine) = {
        // SAFETY: zero-initialized RawUtsName populated by uname(2).
        let mut uts: RawUtsName = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointer to RawUtsName.
        if unsafe { uname(&mut uts) } == 0 {
            let to_str = |buf: &[u8]| -> String {
                let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                String::from_utf8_lossy(&buf[..end]).into_owned()
            };
            (
                to_str(&uts.sysname),
                to_str(&uts.nodename),
                to_str(&uts.release),
                to_str(&uts.version),
                to_str(&uts.machine),
            )
        } else {
            (
                std::env::consts::OS.to_string(),
                "localhost".to_string(),
                "unknown".to_string(),
                "unknown".to_string(),
                std::env::consts::ARCH.to_string(),
            )
        }
    };
    #[cfg(not(unix))]
    let (sysname, nodename, release, version, machine) = (
        std::env::consts::OS.to_string(),
        "localhost".to_string(),
        "unknown".to_string(),
        "unknown".to_string(),
        std::env::consts::ARCH.to_string(),
    );

    let os_name = if cfg!(target_os = "linux") {
        "GNU/Linux"
    } else if cfg!(target_os = "macos") {
        "Darwin"
    } else {
        std::env::consts::OS
    };

    let mut parts: Vec<&str> = Vec::new();
    if show_s {
        parts.push(&sysname);
    }
    if show_n {
        parts.push(&nodename);
    }
    if show_r {
        parts.push(&release);
    }
    if show_v {
        parts.push(&version);
    }
    if show_m {
        parts.push(&machine);
    }
    if show_o {
        parts.push(os_name);
    }

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "{}", parts.join(" "));
    let _ = out.flush();
    0
}

pub fn run_df(args: &[String]) -> i64 {
    let mut human = false;
    let mut show_type = false;
    let mut paths = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'h' => human = true,
                    'T' => show_type = true,
                    _ => {}
                }
            }
        } else if a == "--human-readable" {
            human = true;
        } else if a == "--print-type" {
            show_type = true;
        } else {
            paths.push(a.clone());
        }
    }

    #[cfg(unix)]
    {
        let Ok(mut out) = stdout_buf().lock() else {
            return 1;
        };
        if show_type {
            let _ = writeln!(
                out,
                "{:<20} {:<10} {:>10} {:>10} {:>10} {:>5} Mounted on",
                "Filesystem",
                "Type",
                if human { "Size" } else { "1K-blocks" },
                "Used",
                "Avail",
                "Use%"
            );
        } else {
            let _ = writeln!(
                out,
                "{:<20} {:>10} {:>10} {:>10} {:>5} Mounted on",
                "Filesystem",
                if human { "Size" } else { "1K-blocks" },
                "Used",
                "Avail",
                "Use%"
            );
        }

        // Gather (device, mountpoint, fstype) entries
        let mut entries: Vec<(String, String, String)> = Vec::new();
        let mounts_text = fs::read_to_string("/proc/mounts").unwrap_or_default();
        if paths.is_empty() {
            let mut seen_mounts = std::collections::HashSet::new();
            for line in mounts_text.lines() {
                let mut cols = line.split_whitespace();
                let (Some(dev), Some(mnt), Some(fstype)) = (cols.next(), cols.next(), cols.next())
                else {
                    continue;
                };
                if matches!(
                    fstype,
                    "proc"
                        | "sysfs"
                        | "devpts"
                        | "cgroup"
                        | "cgroup2"
                        | "pstore"
                        | "securityfs"
                        | "debugfs"
                        | "tracefs"
                        | "configfs"
                        | "fusectl"
                        | "mqueue"
                        | "hugetlbfs"
                        | "autofs"
                        | "binfmt_misc"
                        | "bpf"
                        | "nsfs"
                ) {
                    continue;
                }
                if seen_mounts.insert(mnt.to_string()) {
                    entries.push((dev.to_string(), mnt.to_string(), fstype.to_string()));
                }
            }
            if entries.is_empty() {
                entries.push(("/".to_string(), "/".to_string(), "unknown".to_string()));
            }
        } else {
            // Find best matching mount for each requested path
            let parsed_mounts: Vec<(&str, &str, &str)> = mounts_text
                .lines()
                .filter_map(|l| {
                    let mut c = l.split_whitespace();
                    Some((c.next()?, c.next()?, c.next()?))
                })
                .collect();
            for p in &paths {
                let canon = fs::canonicalize(p)
                    .map(|pb| pb.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| p.clone());
                let best = parsed_mounts
                    .iter()
                    .filter(|(_, mnt, _)| {
                        canon == *mnt || canon.starts_with(&format!("{mnt}/")) || *mnt == "/"
                    })
                    .max_by_key(|(_, mnt, _)| mnt.len());
                if let Some((dev, mnt, fstype)) = best {
                    entries.push((
                        (*dev).to_string(),
                        (*mnt).to_string(),
                        (*fstype).to_string(),
                    ));
                } else {
                    entries.push((p.clone(), p.clone(), "unknown".to_string()));
                }
            }
        }

        let mut rc = 0i64;
        for (dev, mnt, fstype) in entries {
            let Ok(cpath) = std::ffi::CString::new(mnt.as_str()) else {
                continue;
            };
            // SAFETY: zero-initialized RawStatVfs passed to statvfs(2).
            let mut st: RawStatVfs = unsafe { std::mem::zeroed() };
            // SAFETY: valid CString and RawStatVfs pointer.
            if unsafe { statvfs(cpath.as_ptr(), &mut st) } != 0 {
                if !paths.is_empty() {
                    let _ = writeln!(io::stderr(), "df: {mnt}: No such file or directory");
                    rc = 1;
                }
                continue;
            }
            let frsize = if st.f_frsize > 0 {
                st.f_frsize as u64
            } else {
                st.f_bsize as u64
            };
            let total_bytes = (st.f_blocks as u64).saturating_mul(frsize);
            if total_bytes == 0 && paths.is_empty() {
                continue;
            }
            let free_bytes = (st.f_bfree as u64).saturating_mul(frsize);
            let avail_bytes = (st.f_bavail as u64).saturating_mul(frsize);
            let used_bytes = total_bytes.saturating_sub(free_bytes);
            let denom = used_bytes.saturating_add(avail_bytes);
            let pct = if denom == 0 {
                0u64
            } else {
                used_bytes.saturating_mul(100).div_ceil(denom)
            };
            let fmt_sz = |b: u64| {
                if human {
                    human_size(b)
                } else {
                    (b / 1024).to_string()
                }
            };
            if show_type {
                let _ = writeln!(
                    out,
                    "{:<20} {:<10} {:>10} {:>10} {:>10} {:>4}% {}",
                    dev,
                    fstype,
                    fmt_sz(total_bytes),
                    fmt_sz(used_bytes),
                    fmt_sz(avail_bytes),
                    pct,
                    mnt
                );
            } else {
                let _ = writeln!(
                    out,
                    "{:<20} {:>10} {:>10} {:>10} {:>4}% {}",
                    dev,
                    fmt_sz(total_bytes),
                    fmt_sz(used_bytes),
                    fmt_sz(avail_bytes),
                    pct,
                    mnt
                );
            }
        }
        let _ = out.flush();
        rc
    }
    #[cfg(not(unix))]
    {
        let _ = (human, show_type, paths);
        1
    }
}

pub fn run_id(args: &[String]) -> i64 {
    let mut only_u = false;
    let mut only_g = false;
    let mut name = false;
    for a in args {
        if let Some(rest) = a.strip_prefix('-') {
            for ch in rest.chars() {
                match ch {
                    'u' => only_u = true,
                    'g' => only_g = true,
                    'n' => name = true,
                    _ => {}
                }
            }
        }
    }
    #[cfg(unix)]
    let (uid, gid) = {
        // SAFETY: POSIX getuid/getgid are always safe.
        unsafe { (i64::from(getuid()), i64::from(getgid())) }
    };
    #[cfg(not(unix))]
    let (uid, gid) = (0i64, 0i64);

    let uname = sys_username(uid);
    let gname = sys_groupname(gid);
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    if only_u {
        if name {
            let _ = writeln!(out, "{uname}");
        } else {
            let _ = writeln!(out, "{uid}");
        }
    } else if only_g {
        if name {
            let _ = writeln!(out, "{gname}");
        } else {
            let _ = writeln!(out, "{gid}");
        }
    } else {
        let _ = writeln!(
            out,
            "uid={uid}({uname}) gid={gid}({gname}) groups={gid}({gname})"
        );
    }
    let _ = out.flush();
    0
}

pub fn run_whoami() -> i64 {
    #[cfg(unix)]
    // SAFETY: POSIX geteuid is always safe.
    let uid = unsafe { i64::from(geteuid()) };
    #[cfg(not(unix))]
    let uid = 0i64;
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "{}", sys_username(uid));
    let _ = out.flush();
    0
}

pub fn run_hostname(args: &[String]) -> i64 {
    let short = args.iter().any(|a| a == "-s" || a == "--short");
    let mut name = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    #[cfg(unix)]
    if name.is_empty() {
        let mut buf = [0u8; 256];
        // SAFETY: buf is valid writable memory of 256 bytes.
        if unsafe { gethostname(buf.as_mut_ptr(), buf.len()) } == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            name = String::from_utf8_lossy(&buf[..end]).into_owned();
        }
    }
    if short && let Some((first, _)) = name.split_once('.') {
        name = first.to_string();
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "{name}");
    let _ = out.flush();
    0
}

pub fn run_nproc() -> i64 {
    let n = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "{n}");
    let _ = out.flush();
    0
}

pub fn run_uptime(args: &[String]) -> i64 {
    let pretty = args.iter().any(|a| a == "-p" || a == "--pretty");
    let raw_up = fs::read_to_string("/proc/uptime").unwrap_or_else(|_| "0 0".to_string());
    let up_secs = raw_up
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    let days = up_secs / 86_400;
    let hours = (up_secs % 86_400) / 3600;
    let mins = (up_secs % 3600) / 60;

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    if pretty {
        let mut parts = Vec::new();
        if days > 0 {
            parts.push(format!("{days} {}", if days == 1 { "day" } else { "days" }));
        }
        if hours > 0 {
            parts.push(format!(
                "{hours} {}",
                if hours == 1 { "hour" } else { "hours" }
            ));
        }
        parts.push(format!(
            "{mins} {}",
            if mins == 1 { "minute" } else { "minutes" }
        ));
        let _ = writeln!(out, "up {}", parts.join(", "));
    } else {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let clock = format_strftime_utc("%H:%M:%S", now_secs);
        let load_raw =
            fs::read_to_string("/proc/loadavg").unwrap_or_else(|_| "0.00 0.00 0.00".to_string());
        let loads: Vec<&str> = load_raw.split_whitespace().take(3).collect();
        let load_str = loads.join(", ");
        if days > 0 {
            let _ = writeln!(
                out,
                " {clock} up {days} days, {hours:2}:{mins:02},  load average: {load_str}"
            );
        } else {
            let _ = writeln!(
                out,
                " {clock} up {hours:2}:{mins:02},  load average: {load_str}"
            );
        }
    }
    let _ = out.flush();
    0
}

fn canonicalize_missing(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    let mut existing = abs.clone();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        tail.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut base = fs::canonicalize(&existing).unwrap_or(existing);
    for comp in tail.into_iter().rev() {
        base.push(comp);
    }
    // Lexical cleanup of . and ..
    let mut out = PathBuf::new();
    for c in base.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn run_readlink(args: &[String]) -> i64 {
    let mut canon = false;
    let mut canon_existing = false;
    let mut canon_missing = false;
    let mut no_newline = false;
    let mut files = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'f' => canon = true,
                    'e' => canon_existing = true,
                    'm' => canon_missing = true,
                    'n' => no_newline = true,
                    _ => {}
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    if files.is_empty() {
        return 1;
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut rc = 0i64;
    for f in &files {
        let p = Path::new(f);
        let res = if canon_existing {
            fs::canonicalize(p).ok()
        } else if canon || canon_missing {
            Some(canonicalize_missing(p))
        } else {
            fs::read_link(p).ok()
        };
        if let Some(resolved) = res {
            let _ = write!(out, "{}", resolved.display());
            if !no_newline {
                let _ = writeln!(out);
            }
        } else {
            rc = 1;
        }
    }
    let _ = out.flush();
    rc
}

pub fn run_mktemp(args: &[String]) -> i64 {
    let mut make_dir = false;
    let mut base_dir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    let mut template = String::from("tmp.XXXXXXXXXX");
    let mut custom_template = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-d" || a == "--directory" {
            make_dir = true;
        } else if (a == "-p" || a == "--tmpdir") && i + 1 < args.len() {
            i += 1;
            base_dir = args[i].clone();
        } else if let Some(rest) = a.strip_prefix("-p") {
            base_dir = rest.to_string();
        } else if !a.starts_with('-') {
            template = a.clone();
            custom_template = true;
        }
        i += 1;
    }

    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = XorShift64::from_entropy();
    let mut urandom = File::open("/dev/urandom").ok();

    for _ in 0..128 {
        let mut rendered = String::with_capacity(template.len());
        let trailing_x = template.bytes().rev().take_while(|&b| b == b'X').count();
        let x_count = trailing_x.max(6);
        let prefix = if trailing_x > 0 {
            &template[..template.len() - trailing_x]
        } else {
            &template
        };
        rendered.push_str(prefix);
        let mut rand_bytes = vec![0u8; x_count];
        let got_csprng = urandom
            .as_mut()
            .is_some_and(|f| f.read_exact(&mut rand_bytes).is_ok());
        for &rb in &rand_bytes {
            let idx = if got_csprng {
                usize::from(rb) % ALPHABET.len()
            } else {
                rng.gen_range(ALPHABET.len())
            };
            rendered.push(ALPHABET[idx] as char);
        }
        let full = if custom_template && rendered.contains('/') {
            PathBuf::from(&rendered)
        } else {
            Path::new(&base_dir).join(&rendered)
        };
        let ok = if make_dir {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&full).is_ok()
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(&full).is_ok()
            }
        } else {
            let mut oo = OpenOptions::new();
            oo.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600);
            }
            oo.open(&full).is_ok()
        };
        if ok {
            let Ok(mut out) = stdout_buf().lock() else {
                return 1;
            };
            let _ = writeln!(out, "{}", full.display());
            let _ = out.flush();
            return 0;
        }
    }
    let _ = writeln!(io::stderr(), "mktemp: failed to create temporary path");
    1
}

fn parse_signal_num(s: &str) -> i32 {
    let n = crate::linux_sys::parse_signal_num(s);
    if n >= 0 { n } else { 15 }
}

pub fn run_timeout(args: &[String]) -> i64 {
    let mut sig = 15i32;
    let mut kill_after: Option<f64> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if (a == "-s" || a == "--signal") && i + 1 < args.len() {
            i += 1;
            sig = parse_signal_num(&args[i]);
        } else if let Some(rest) = a.strip_prefix("-s") {
            sig = parse_signal_num(rest);
        } else if (a == "-k" || a == "--kill-after") && i + 1 < args.len() {
            i += 1;
            kill_after = parse_duration_secs(&args[i]);
        } else if let Some(rest) = a.strip_prefix("-k") {
            kill_after = parse_duration_secs(rest);
        } else if !a.starts_with('-') {
            break;
        }
        i += 1;
    }
    if i + 1 >= args.len() {
        let _ = writeln!(
            io::stderr(),
            "usage: timeout [-s SIG] [-k DUR] DURATION COMMAND [ARGS...]"
        );
        return 125;
    }
    let Some(dur_secs) = parse_duration_secs(&args[i]) else {
        let _ = writeln!(io::stderr(), "timeout: invalid time interval '{}'", args[i]);
        return 125;
    };
    let cmd = &args[i + 1];
    let cmd_args = &args[i + 2..];

    let Ok(mut child) = Command::new(cmd).args(cmd_args).spawn() else {
        let _ = writeln!(io::stderr(), "timeout: failed to run command '{cmd}'");
        return 127;
    };

    let deadline = Instant::now() + Duration::from_secs_f64(dur_secs);
    let mut timed_out = false;
    let mut sent_kill = false;
    let mut kill_deadline: Option<Instant> = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if timed_out {
                    return 124;
                }
                return i64::from(status.code().unwrap_or(1));
            }
            Ok(None) => {
                let now = Instant::now();
                if !timed_out && now >= deadline {
                    timed_out = true;
                    #[cfg(unix)]
                    // SAFETY: child.id() is a live direct child PID.
                    unsafe {
                        kill(child.id() as i32, sig);
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = sig;
                        let _ = child.kill();
                    }
                    if let Some(ka) = kill_after {
                        kill_deadline = Some(now + Duration::from_secs_f64(ka));
                    }
                } else if timed_out
                    && !sent_kill
                    && let Some(kd) = kill_deadline
                    && now >= kd
                {
                    sent_kill = true;
                    let _ = child.kill();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return 125,
        }
    }
}

pub fn run_watch(args: &[String]) -> i64 {
    let mut interval = 2.0f64;
    let mut no_title = false;
    let mut max_count: Option<u64> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if (a == "-n" || a == "--interval") && i + 1 < args.len() {
            i += 1;
            if let Ok(v) = args[i].parse::<f64>()
                && v.is_finite()
            {
                interval = v.clamp(0.05, 86_400.0);
            }
        } else if let Some(rest) = a.strip_prefix("-n") {
            if let Ok(v) = rest.parse::<f64>()
                && v.is_finite()
            {
                interval = v.clamp(0.05, 86_400.0);
            }
        } else if a == "-t" || a == "--no-title" {
            no_title = true;
        } else if (a == "-c" || a == "--count") && i + 1 < args.len() {
            i += 1;
            max_count = args[i].parse::<u64>().ok();
        } else if let Some(rest) = a.strip_prefix("-c") {
            max_count = rest.parse::<u64>().ok();
        } else if !a.starts_with('-') {
            break;
        }
        i += 1;
    }
    if i >= args.len() {
        let _ = writeln!(
            io::stderr(),
            "usage: watch [-n SECS] [-t] [-c N] COMMAND [ARGS...]"
        );
        return 2;
    }
    let cmd_str = args[i..].join(" ");
    let is_tty = io_isatty(1) != 0;
    let mut iter = 0u64;
    loop {
        if is_tty {
            let _ = io::stdout().write_all(b"\x1b[2J\x1b[H");
        }
        if !no_title {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let ts = format_strftime_utc("%H:%M:%S", now);
            let _ = writeln!(io::stdout(), "Every {interval:.1}s: {cmd_str}    [{ts}]\n");
        }
        let _ = io::stdout().flush();
        let status = if args[i..].len() == 1 && cmd_str.contains(' ') {
            crate::moreutils_core::shell_command(&cmd_str).status()
        } else {
            Command::new(&args[i]).args(&args[i + 1..]).status()
        };
        let _ = status;
        iter += 1;
        if let Some(limit) = max_count
            && iter >= limit
        {
            return 0;
        }
        std::thread::sleep(Duration::from_secs_f64(interval));
    }
}

// ============================================================================
// 2. 9 Text & Binary Applets
// ============================================================================

#[inline]
fn is_strings_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

pub fn run_strings(args: &[String]) -> i64 {
    let mut min_len = 4usize;
    let mut radix: Option<char> = None;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if (a == "-n" || a == "--bytes") && i + 1 < args.len() {
            i += 1;
            min_len = args[i].parse::<usize>().unwrap_or(4).max(1);
        } else if let Some(rest) = a.strip_prefix("-n") {
            min_len = rest.parse::<usize>().unwrap_or(4).max(1);
        } else if a == "-t" && i + 1 < args.len() {
            i += 1;
            radix = args[i].chars().next();
        } else if let Some(rest) = a.strip_prefix("-t") {
            radix = rest.chars().next();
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
    let mut rc = 0i64;
    for path in files {
        let Ok(input) = FastInput::open(&path) else {
            let _ = writeln!(io::stderr(), "strings: '{path}': No such file");
            rc = 1;
            continue;
        };
        let data = input.as_slice();
        let n = data.len();
        let mut pos = 0usize;
        while pos < n {
            // Skip non-printable bytes quickly (8 bytes at a time when possible)
            while pos + 8 <= n {
                let w = u64::from_ne_bytes([
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                    data[pos + 4],
                    data[pos + 5],
                    data[pos + 6],
                    data[pos + 7],
                ]);
                // Quick check: if every byte < 0x20 and none is 0x09 (common in zero-padded ELF)
                if w == 0 {
                    pos += 8;
                    continue;
                }
                break;
            }
            while pos < n && !is_strings_printable(data[pos]) {
                pos += 1;
            }
            let start = pos;
            while pos < n && is_strings_printable(data[pos]) {
                pos += 1;
            }
            if pos - start >= min_len {
                match radix {
                    Some('x') => {
                        let _ = write!(out, "{start:7x} ");
                    }
                    Some('d') => {
                        let _ = write!(out, "{start:7} ");
                    }
                    Some('o') => {
                        let _ = write!(out, "{start:7o} ");
                    }
                    _ => {}
                }
                let _ = out.write_all(&data[start..pos]);
                let _ = out.write_all(b"\n");
            }
        }
    }
    let _ = out.flush();
    rc
}

/// Myers O(ND) edit script over hashed line slices -> produces unified diff hunks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EditOp {
    Eq(usize, usize),
    Del(usize),
    Ins(usize),
}

fn myers_diff_ops(a: &[&[u8]], b: &[&[u8]], ignore_case: bool) -> Vec<EditOp> {
    let lines_eq = |x: &[u8], y: &[u8]| -> bool {
        if ignore_case {
            x.eq_ignore_ascii_case(y)
        } else {
            x == y
        }
    };

    // Strip common prefix & suffix first (huge speedup on similar large files!)
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && lines_eq(a[prefix], b[prefix]) {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while prefix + suffix < a.len()
        && prefix + suffix < b.len()
        && lines_eq(a[a.len() - 1 - suffix], b[b.len() - 1 - suffix])
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let n = a_mid.len();
    let m = b_mid.len();

    let mut ops = Vec::with_capacity(a.len() + b.len());
    for i in 0..prefix {
        ops.push(EditOp::Eq(i, i));
    }

    if n == 0 {
        for j in 0..m {
            ops.push(EditOp::Ins(prefix + j));
        }
    } else if m == 0 {
        for i in 0..n {
            ops.push(EditOp::Del(prefix + i));
        }
    } else {
        // Myers shortest edit script storing ONLY the active diagonal window [-d..=d] per step,
        // capped at MAX_MYERS_D = 4096 so huge divergent inputs cannot OOM `trace`.
        const MAX_MYERS_D: usize = 4096;
        let max = n + m;
        let limit_d = max.min(MAX_MYERS_D);
        let offset = limit_d as isize;
        let mut v = vec![0isize; 2 * limit_d + 1];
        let mut trace: Vec<Vec<isize>> = Vec::with_capacity(64);
        let mut found_d: Option<usize> = None;

        'outer: for d in 0..=limit_d {
            let d_i = d as isize;
            for k in (-d_i..=d_i).step_by(2) {
                let idx = (k + offset) as usize;
                let mut x = if k == -d_i || (k != d_i && v[idx - 1] < v[idx + 1]) {
                    v[idx + 1]
                } else {
                    v[idx - 1] + 1
                };
                let mut y = x - k;
                while (x as usize) < n
                    && (y as usize) < m
                    && lines_eq(a_mid[x as usize], b_mid[y as usize])
                {
                    x += 1;
                    y += 1;
                }
                v[idx] = x;
                if (x as usize) >= n && (y as usize) >= m {
                    let lo = (offset - d_i) as usize;
                    let hi = (offset + d_i) as usize;
                    trace.push(v[lo..=hi].to_vec());
                    found_d = Some(d);
                    break 'outer;
                }
            }
            let lo = (offset - d_i) as usize;
            let hi = (offset + d_i) as usize;
            trace.push(v[lo..=hi].to_vec());
        }

        if let Some(found_d) = found_d {
            // Backtrack using compact per-d diagonal slices
            let mut mid_ops = Vec::new();
            let mut x = n as isize;
            let mut y = m as isize;
            for d in (1..=found_d).rev() {
                let prev = &trace[d - 1];
                let prev_d = (d - 1) as isize;
                let k = x - y;
                let d_i = d as isize;
                let prev_k = if k == -d_i
                    || (k != d_i
                        && prev[(k - 1 + prev_d) as usize] < prev[(k + 1 + prev_d) as usize])
                {
                    k + 1
                } else {
                    k - 1
                };
                let prev_x = prev[(prev_k + prev_d) as usize];
                let prev_y = prev_x - prev_k;
                while x > prev_x && y > prev_y {
                    x -= 1;
                    y -= 1;
                    mid_ops.push(EditOp::Eq(prefix + x as usize, prefix + y as usize));
                }
                if x == prev_x {
                    y -= 1;
                    mid_ops.push(EditOp::Ins(prefix + y as usize));
                } else {
                    x -= 1;
                    mid_ops.push(EditOp::Del(prefix + x as usize));
                }
            }
            while x > 0 && y > 0 {
                x -= 1;
                y -= 1;
                mid_ops.push(EditOp::Eq(prefix + x as usize, prefix + y as usize));
            }
            mid_ops.reverse();
            ops.extend(mid_ops);
        } else {
            for i in 0..n {
                ops.push(EditOp::Del(prefix + i));
            }
            for j in 0..m {
                ops.push(EditOp::Ins(prefix + j));
            }
        }
    }

    for k in 0..suffix {
        ops.push(EditOp::Eq(a.len() - suffix + k, b.len() - suffix + k));
    }
    ops
}

fn split_lines_bytes(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        if let Some(rel) = find_byte_simd(&data[start..], b'\n') {
            out.push(&data[start..start + rel]);
            start += rel + 1;
        } else {
            out.push(&data[start..]);
            break;
        }
    }
    out
}

pub fn run_diff(args: &[String]) -> i64 {
    let mut brief = false;
    let mut ignore_case = false;
    let mut files = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'q' => brief = true,
                    'i' => ignore_case = true,
                    'u' => {}
                    _ => {}
                }
            }
        } else if a == "--brief" {
            brief = true;
        } else if a == "--ignore-case" {
            ignore_case = true;
        } else if a == "--unified" {
            // default
        } else {
            files.push(a.clone());
        }
    }
    if files.len() < 2 {
        let _ = writeln!(io::stderr(), "usage: diff [-u] [-q] [-i] FILE1 FILE2");
        return 2;
    }
    let Ok(in1) = FastInput::open(&files[0]) else {
        let _ = writeln!(
            io::stderr(),
            "diff: {}: No such file or directory",
            files[0]
        );
        return 2;
    };
    let Ok(in2) = FastInput::open(&files[1]) else {
        let _ = writeln!(
            io::stderr(),
            "diff: {}: No such file or directory",
            files[1]
        );
        return 2;
    };
    let b1 = in1.as_slice();
    let b2 = in2.as_slice();
    let identical = if ignore_case {
        b1.eq_ignore_ascii_case(b2)
    } else {
        b1 == b2
    };
    if identical {
        return 0;
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 2;
    };
    if brief {
        let _ = writeln!(out, "Files {} and {} differ", files[0], files[1]);
        let _ = out.flush();
        return 1;
    }

    let a_lines = split_lines_bytes(b1);
    let b_lines = split_lines_bytes(b2);
    let ops = myers_diff_ops(&a_lines, &b_lines, ignore_case);

    // Group changes into unified diff hunks with 3 lines of context
    let ctx = 3usize;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, EditOp::Eq(_, _)) {
            let s = idx.saturating_sub(ctx);
            let e = (idx + ctx + 1).min(ops.len());
            if let Some(last) = ranges.last_mut()
                && s <= last.1
            {
                last.1 = e;
                continue;
            }
            ranges.push((s, e));
        }
    }
    if ranges.is_empty() {
        return 0;
    }
    let _ = writeln!(out, "--- {}", files[0]);
    let _ = writeln!(out, "+++ {}", files[1]);
    for (s, e) in ranges {
        let slice = &ops[s..e];
        let mut a_start = 0usize;
        let mut a_cnt = 0usize;
        let mut b_start = 0usize;
        let mut b_cnt = 0usize;
        let mut first_a = true;
        let mut first_b = true;
        for &op in slice {
            match op {
                EditOp::Eq(ai, bi) => {
                    if first_a {
                        a_start = ai + 1;
                        first_a = false;
                    }
                    if first_b {
                        b_start = bi + 1;
                        first_b = false;
                    }
                    a_cnt += 1;
                    b_cnt += 1;
                }
                EditOp::Del(ai) => {
                    if first_a {
                        a_start = ai + 1;
                        first_a = false;
                    }
                    a_cnt += 1;
                }
                EditOp::Ins(bi) => {
                    if first_b {
                        b_start = bi + 1;
                        first_b = false;
                    }
                    b_cnt += 1;
                }
            }
        }
        let _ = writeln!(out, "@@ -{a_start},{a_cnt} +{b_start},{b_cnt} @@");
        for &op in slice {
            match op {
                EditOp::Eq(ai, _) => {
                    let _ = out.write_all(b" ");
                    let _ = out.write_all(a_lines[ai]);
                    let _ = out.write_all(b"\n");
                }
                EditOp::Del(ai) => {
                    let _ = out.write_all(b"-");
                    let _ = out.write_all(a_lines[ai]);
                    let _ = out.write_all(b"\n");
                }
                EditOp::Ins(bi) => {
                    let _ = out.write_all(b"+");
                    let _ = out.write_all(b_lines[bi]);
                    let _ = out.write_all(b"\n");
                }
            }
        }
    }
    let _ = out.flush();
    1
}

struct TreeCfg {
    show_all: bool,
    dirs_only: bool,
    human: bool,
    max_depth: Option<usize>,
    dir_count: usize,
    file_count: usize,
}

fn walk_tree(dir: &Path, prefix: &str, depth: usize, cfg: &mut TreeCfg, out: &mut impl Write) {
    if let Some(limit) = cfg.max_depth
        && depth >= limit
    {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf, bool, u64)> = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !cfg.show_all && name.starts_with('.') {
            continue;
        }
        let path = ent.path();
        let meta = fs::symlink_metadata(&path).ok();
        let is_dir = meta.as_ref().is_some_and(|m| m.file_type().is_dir());
        if cfg.dirs_only && !is_dir {
            continue;
        }
        let size = meta.as_ref().map_or(0, std::fs::Metadata::len);
        entries.push((name, path, is_dir, size));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let total = entries.len();
    for (idx, (name, path, is_dir, size)) in entries.into_iter().enumerate() {
        let last = idx + 1 == total;
        let branch = if last { "└── " } else { "├── " };
        if cfg.human {
            let _ = writeln!(out, "{prefix}{branch}[{:>5}]  {name}", human_size(size));
        } else {
            let _ = writeln!(out, "{prefix}{branch}{name}");
        }
        if is_dir {
            cfg.dir_count += 1;
            let next_prefix = if last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}│   ")
            };
            walk_tree(&path, &next_prefix, depth + 1, cfg, out);
        } else {
            cfg.file_count += 1;
        }
    }
}

pub fn run_tree(args: &[String]) -> i64 {
    let mut cfg = TreeCfg {
        show_all: false,
        dirs_only: false,
        human: false,
        max_depth: None,
        dir_count: 0,
        file_count: 0,
    };
    let mut root = String::from(".");
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-L" && i + 1 < args.len() {
            i += 1;
            cfg.max_depth = args[i].parse::<usize>().ok();
        } else if let Some(rest) = a.strip_prefix("-L") {
            cfg.max_depth = rest.parse::<usize>().ok();
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'a' => cfg.show_all = true,
                    'd' => cfg.dirs_only = true,
                    'h' => cfg.human = true,
                    _ => {}
                }
            }
        } else {
            root = a.clone();
        }
        i += 1;
    }

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "{root}");
    walk_tree(Path::new(&root), "", 0, &mut cfg, &mut *out);
    if cfg.dirs_only {
        let _ = writeln!(out, "\n{} directories", cfg.dir_count);
    } else {
        let _ = writeln!(
            out,
            "\n{} directories, {} files",
            cfg.dir_count, cfg.file_count
        );
    }
    let _ = out.flush();
    0
}

pub fn run_shuf(args: &[String]) -> i64 {
    let mut head_count: Option<usize> = None;
    let mut range: Option<(i64, i64)> = None;
    let mut echo_mode = false;
    let mut pos = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if (a == "-n" || a == "--head-count") && i + 1 < args.len() {
            i += 1;
            head_count = args[i].parse::<usize>().ok();
        } else if let Some(rest) = a.strip_prefix("-n") {
            head_count = rest.parse::<usize>().ok();
        } else if (a == "-i" || a == "--input-range") && i + 1 < args.len() {
            i += 1;
            if let Some((lo_s, hi_s)) = args[i].split_once('-')
                && let (Ok(lo), Ok(hi)) = (lo_s.parse::<i64>(), hi_s.parse::<i64>())
            {
                range = Some((lo, hi));
            }
        } else if let Some(rest) = a.strip_prefix("-i") {
            if let Some((lo_s, hi_s)) = rest.split_once('-')
                && let (Ok(lo), Ok(hi)) = (lo_s.parse::<i64>(), hi_s.parse::<i64>())
            {
                range = Some((lo, hi));
            }
        } else if a == "-e" || a == "--echo" {
            echo_mode = true;
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }

    let mut rng = XorShift64::from_entropy();
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };

    if let Some((lo, hi)) = range {
        if hi < lo {
            return 0;
        }
        let span = (i128::from(hi) - i128::from(lo) + 1) as u128;
        let k_u128 = head_count.map_or(span, |h| (h as u128).min(span));
        if span <= 1_000_000 {
            let len = span as usize;
            let k = k_u128 as usize;
            let mut nums: Vec<i64> = (lo..=hi).collect();
            for idx in 0..k {
                let j = idx + rng.gen_range(len - idx);
                nums.swap(idx, j);
                let _ = writeln!(out, "{}", nums[idx]);
            }
        } else {
            if k_u128 > 10_000_000 {
                let _ = writeln!(io::stderr(), "shuf: range too large without -n limit");
                return 1;
            }
            let k = k_u128 as usize;
            let mut swaps: std::collections::HashMap<u128, u128> =
                std::collections::HashMap::with_capacity(k.min(65536));
            for idx in 0..(k as u128) {
                let rem = span - idx;
                let r = ((u128::from(rng.next_u64()) << 64) | u128::from(rng.next_u64())) % rem;
                let j = idx + r;
                let val_i = swaps.get(&idx).copied().unwrap_or(idx);
                let val_j = swaps.get(&j).copied().unwrap_or(j);
                swaps.insert(j, val_i);
                let num = (i128::from(lo) + val_j as i128) as i64;
                let _ = writeln!(out, "{num}");
            }
        }
        let _ = out.flush();
        return 0;
    }

    if echo_mode {
        let len = pos.len();
        let k = head_count.unwrap_or(len).min(len);
        for idx in 0..k {
            let j = idx + rng.gen_range(len - idx);
            pos.swap(idx, j);
            let _ = writeln!(out, "{}", pos[idx]);
        }
        let _ = out.flush();
        return 0;
    }

    let path = pos.first().map_or("-", String::as_str);
    let Ok(input) = FastInput::open(path) else {
        let _ = writeln!(io::stderr(), "shuf: {path}: No such file or directory");
        return 1;
    };
    let mut lines = split_lines_bytes(input.as_slice());
    let len = lines.len();
    let k = head_count.unwrap_or(len).min(len);
    for idx in 0..k {
        let j = idx + rng.gen_range(len - idx);
        lines.swap(idx, j);
        let _ = out.write_all(lines[idx]);
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
    0
}

pub fn run_rev(args: &[String]) -> i64 {
    let files: Vec<String> = if args.is_empty() {
        vec!["-".to_string()]
    } else {
        args.to_vec()
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut rc = 0i64;
    for path in files {
        let Ok(input) = FastInput::open(&path) else {
            let _ = writeln!(io::stderr(), "rev: cannot open {path}");
            rc = 1;
            continue;
        };
        let data = input.as_slice();
        let mut start = 0usize;
        while start < data.len() {
            let (line, next) = if let Some(rel) = find_byte_simd(&data[start..], b'\n') {
                (&data[start..start + rel], start + rel + 1)
            } else {
                (&data[start..], data.len())
            };
            buf.clear();
            if line.is_ascii() {
                buf.extend(line.iter().rev().copied());
            } else if let Ok(s) = std::str::from_utf8(line) {
                for ch in s.chars().rev() {
                    let mut tmp = [0u8; 4];
                    buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
            } else {
                buf.extend(line.iter().rev().copied());
            }
            let _ = out.write_all(&buf);
            if next <= data.len() && next > start && data[next - 1] == b'\n' {
                let _ = out.write_all(b"\n");
            }
            start = next;
        }
    }
    let _ = out.flush();
    rc
}

pub fn run_nl(args: &[String]) -> i64 {
    let mut number_all = false;
    let mut sep = String::from("\t");
    let mut width = 6usize;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-b" && i + 1 < args.len() {
            i += 1;
            number_all = args[i] == "a";
        } else if let Some(rest) = a.strip_prefix("-b") {
            number_all = rest == "a";
        } else if a == "-s" && i + 1 < args.len() {
            i += 1;
            sep = args[i].clone();
        } else if let Some(rest) = a.strip_prefix("-s") {
            sep = rest.to_string();
        } else if a == "-w" && i + 1 < args.len() {
            i += 1;
            width = args[i].parse::<usize>().unwrap_or(6).clamp(1, 1024);
        } else if let Some(rest) = a.strip_prefix("-w") {
            width = rest.parse::<usize>().unwrap_or(6).clamp(1, 1024);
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
    let mut line_no = 1u64;
    let mut rc = 0i64;
    let sep_bytes = sep.as_bytes();
    let empty_pad = format!("{:width$} \n", "");
    let empty_pad_bytes = empty_pad.as_bytes();
    let mut num_buf = [b' '; 32];
    for path in files {
        let Ok(input) = FastInput::open(&path) else {
            let _ = writeln!(io::stderr(), "nl: {path}: No such file or directory");
            rc = 1;
            continue;
        };
        let data = input.as_slice();
        let mut start = 0usize;
        while start < data.len() {
            let (line, next) = if let Some(rel) = find_byte_simd(&data[start..], b'\n') {
                (&data[start..start + rel], start + rel + 1)
            } else {
                (&data[start..], data.len())
            };
            if number_all || !line.is_empty() {
                let mut v = line_no;
                let mut pos = 32usize;
                while v > 0 {
                    pos -= 1;
                    num_buf[pos] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
                let digits = 32 - pos;
                let w = width.min(32);
                let slice_start = if digits < w {
                    let s = 32 - w;
                    num_buf[s..pos].fill(b' ');
                    s
                } else {
                    pos
                };
                let _ = out.write_all(&num_buf[slice_start..32]);
                let _ = out.write_all(sep_bytes);
                let _ = out.write_all(line);
                let _ = out.write_all(b"\n");
                line_no += 1;
            } else {
                let _ = out.write_all(empty_pad_bytes);
            }
            start = next;
        }
    }
    let _ = out.flush();
    rc
}

pub fn run_paste(args: &[String]) -> i64 {
    let mut delims: Vec<u8> = vec![b'\t'];
    let mut serial = false;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-d" && i + 1 < args.len() {
            i += 1;
            delims = args[i].as_bytes().to_vec();
            if delims.is_empty() {
                delims.push(b'\t');
            }
        } else if let Some(rest) = a.strip_prefix("-d") {
            delims = rest.as_bytes().to_vec();
            if delims.is_empty() {
                delims.push(b'\t');
            }
        } else if a == "-s" || a == "--serial" {
            serial = true;
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut inputs = Vec::with_capacity(files.len());
    for f in &files {
        match FastInput::open(f) {
            Ok(inp) => inputs.push(inp),
            Err(_) => {
                let _ = writeln!(io::stderr(), "paste: {f}: No such file or directory");
                return 1;
            }
        }
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    if serial {
        for inp in &inputs {
            let lines = split_lines_bytes(inp.as_slice());
            for (idx, line) in lines.iter().enumerate() {
                if idx > 0 {
                    let _ = out.write_all(&[delims[(idx - 1) % delims.len()]]);
                }
                let _ = out.write_all(line);
            }
            let _ = out.write_all(b"\n");
        }
    } else {
        let per_file: Vec<Vec<&[u8]>> = inputs
            .iter()
            .map(|inp| split_lines_bytes(inp.as_slice()))
            .collect();
        let max_lines = per_file.iter().map(Vec::len).max().unwrap_or(0);
        for row in 0..max_lines {
            for (col, lines) in per_file.iter().enumerate() {
                if col > 0 {
                    let _ = out.write_all(&[delims[(col - 1) % delims.len()]]);
                }
                if let Some(l) = lines.get(row) {
                    let _ = out.write_all(l);
                }
            }
            let _ = out.write_all(b"\n");
        }
    }
    let _ = out.flush();
    0
}

pub fn run_comm(args: &[String]) -> i64 {
    let mut hide1 = false;
    let mut hide2 = false;
    let mut hide3 = false;
    let mut files = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    '1' => hide1 = true,
                    '2' => hide2 = true,
                    '3' => hide3 = true,
                    _ => {}
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    if files.len() < 2 {
        let _ = writeln!(io::stderr(), "usage: comm [-123] FILE1 FILE2");
        return 1;
    }
    let Ok(in1) = FastInput::open(&files[0]) else {
        let _ = writeln!(
            io::stderr(),
            "comm: {}: No such file or directory",
            files[0]
        );
        return 1;
    };
    let Ok(in2) = FastInput::open(&files[1]) else {
        let _ = writeln!(
            io::stderr(),
            "comm: {}: No such file or directory",
            files[1]
        );
        return 1;
    };
    let l1 = split_lines_bytes(in1.as_slice());
    let l2 = split_lines_bytes(in2.as_slice());
    let pref2: &[u8] = if hide1 { b"" } else { b"\t" };
    let pref3: &[u8] = match (hide1, hide2) {
        (true, true) => b"",
        (true, false) | (false, true) => b"\t",
        (false, false) => b"\t\t",
    };

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let (mut i, mut j) = (0usize, 0usize);
    while i < l1.len() && j < l2.len() {
        match l1[i].cmp(l2[j]) {
            Ordering::Less => {
                if !hide1 {
                    let _ = out.write_all(l1[i]);
                    let _ = out.write_all(b"\n");
                }
                i += 1;
            }
            Ordering::Greater => {
                if !hide2 {
                    let _ = out.write_all(pref2);
                    let _ = out.write_all(l2[j]);
                    let _ = out.write_all(b"\n");
                }
                j += 1;
            }
            Ordering::Equal => {
                if !hide3 {
                    let _ = out.write_all(pref3);
                    let _ = out.write_all(l1[i]);
                    let _ = out.write_all(b"\n");
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < l1.len() {
        if !hide1 {
            let _ = out.write_all(l1[i]);
            let _ = out.write_all(b"\n");
        }
        i += 1;
    }
    while j < l2.len() {
        if !hide2 {
            let _ = out.write_all(pref2);
            let _ = out.write_all(l2[j]);
            let _ = out.write_all(b"\n");
        }
        j += 1;
    }
    let _ = out.flush();
    0
}

fn split_suffix(idx: usize, numeric: bool) -> String {
    if numeric {
        format!("{idx:02}")
    } else {
        let hi = b'a' + ((idx / 26) % 26) as u8;
        let lo = b'a' + (idx % 26) as u8;
        format!("{}{}", hi as char, lo as char)
    }
}

pub fn run_split(args: &[String]) -> i64 {
    let mut lines_per: Option<usize> = None;
    let mut bytes_per: Option<usize> = None;
    let mut numeric = false;
    let mut pos = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-l" && i + 1 < args.len() {
            i += 1;
            lines_per = args[i].parse::<usize>().ok().filter(|&n| n > 0);
        } else if let Some(rest) = a.strip_prefix("-l") {
            lines_per = rest.parse::<usize>().ok().filter(|&n| n > 0);
        } else if a == "-b" && i + 1 < args.len() {
            i += 1;
            bytes_per = parse_byte_size(&args[i]).map(|b| (b as usize).max(1));
        } else if let Some(rest) = a.strip_prefix("-b") {
            bytes_per = parse_byte_size(rest).map(|b| (b as usize).max(1));
        } else if a == "-d" || a == "--numeric-suffixes" {
            numeric = true;
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }
    let src = pos.first().map_or("-", String::as_str);
    let prefix = pos.get(1).map_or("x", String::as_str);
    let Ok(input) = FastInput::open(src) else {
        let _ = writeln!(io::stderr(), "split: cannot open '{src}'");
        return 1;
    };
    let data = input.as_slice();
    if let Some(chunk_bytes) = bytes_per {
        for (idx, chunk) in data.chunks(chunk_bytes).enumerate() {
            let name = format!("{prefix}{}", split_suffix(idx, numeric));
            if fs::write(&name, chunk).is_err() {
                return 1;
            }
        }
        return 0;
    }
    let max_lines = lines_per.unwrap_or(1000);
    let mut start = 0usize;
    let mut chunk_idx = 0usize;
    while start < data.len() {
        let mut end = start;
        let mut count = 0usize;
        while end < data.len() && count < max_lines {
            if let Some(rel) = find_byte_simd(&data[end..], b'\n') {
                end += rel + 1;
            } else {
                end = data.len();
            }
            count += 1;
        }
        let name = format!("{prefix}{}", split_suffix(chunk_idx, numeric));
        if fs::write(&name, &data[start..end]).is_err() {
            return 1;
        }
        start = end;
        chunk_idx += 1;
    }
    0
}

// ============================================================================
// 3. Flag-Complete Upgraded Handlers for Existing Applets
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorMode {
    Never,
    Auto,
    Always,
}

impl ColorMode {
    fn enabled(self) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::Auto => io_isatty(1) != 0,
        }
    }
}

struct LsOpts {
    show_all: bool,
    long_fmt: bool,
    one_per_line: bool,
    human: bool,
    sort_size: bool,
    sort_time: bool,
    reverse: bool,
    recursive: bool,
    color: bool,
}

fn format_ls_name(name: &str, mode: u32, color: bool) -> String {
    if !color {
        return name.to_string();
    }
    let ftype = mode & 0o170_000;
    if ftype == 0o040_000 {
        format!("\x1b[1;34m{name}\x1b[0m")
    } else if ftype == 0o120_000 {
        format!("\x1b[1;36m{name}\x1b[0m")
    } else if (mode & 0o111) != 0 {
        format!("\x1b[1;32m{name}\x1b[0m")
    } else {
        name.to_string()
    }
}

fn list_dir_ext(dir: &Path, opts: &LsOpts, print_header: bool, out: &mut impl Write) -> i64 {
    if print_header {
        let _ = writeln!(out, "{}:", dir.display());
    }
    let Ok(rd) = fs::read_dir(dir) else {
        let _ = writeln!(io::stderr(), "ls: cannot access '{}'", dir.display());
        return 2;
    };
    struct Entry {
        name: String,
        path: PathBuf,
        mode: u32,
        nlink: u64,
        uid: i64,
        gid: i64,
        size: u64,
        mtime: i64,
        is_dir: bool,
    }
    let mut items = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !opts.show_all && name.starts_with('.') {
            continue;
        }
        let path = ent.path();
        #[cfg(unix)]
        let (mode, nlink, uid, gid, size, mtime, is_dir) = {
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = fs::symlink_metadata(&path) {
                (
                    m.mode(),
                    m.nlink(),
                    i64::from(m.uid()),
                    i64::from(m.gid()),
                    m.len(),
                    m.mtime(),
                    m.file_type().is_dir(),
                )
            } else {
                (0, 1, 0, 0, 0, 0, false)
            }
        };
        #[cfg(not(unix))]
        let (mode, nlink, uid, gid, size, mtime, is_dir) =
            (0u32, 1u64, 0i64, 0i64, 0u64, 0i64, path.is_dir());
        items.push(Entry {
            name,
            path,
            mode,
            nlink,
            uid,
            gid,
            size,
            mtime,
            is_dir,
        });
    }
    if opts.sort_size {
        items.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    } else if opts.sort_time {
        items.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.name.cmp(&b.name)));
    } else {
        items.sort_by(|a, b| a.name.cmp(&b.name));
    }
    if opts.reverse {
        items.reverse();
    }

    let mut subdirs = Vec::new();
    for e in &items {
        if opts.recursive && e.is_dir {
            subdirs.push(e.path.clone());
        }
        let colored = format_ls_name(&e.name, e.mode, opts.color);
        if opts.long_fmt {
            let mode_s = fs_mode_str(i64::from(e.mode));
            let uname = sys_username(e.uid);
            let gname = sys_groupname(e.gid);
            let sz_s = if opts.human {
                human_size(e.size)
            } else {
                e.size.to_string()
            };
            let mt_s = fs_mtime_str(e.mtime);
            let _ = writeln!(
                out,
                "{mode_s} {:>2} {:<8} {:<8} {:>8} {mt_s} {colored}",
                e.nlink, uname, gname, sz_s
            );
        } else {
            let _ = writeln!(out, "{colored}");
        }
    }
    if opts.recursive {
        for sd in subdirs {
            let _ = writeln!(out);
            let _ = list_dir_ext(&sd, opts, true, out);
        }
    }
    let _ = opts.one_per_line;
    0
}

pub fn run_ls_ext(args: &[String]) -> i64 {
    let mut color_mode = ColorMode::Never;
    let mut opts = LsOpts {
        show_all: false,
        long_fmt: false,
        one_per_line: false,
        human: false,
        sort_size: false,
        sort_time: false,
        reverse: false,
        recursive: false,
        color: false,
    };
    let mut paths = Vec::new();
    for a in args {
        if a == "--color" || a == "--color=always" {
            color_mode = ColorMode::Always;
        } else if a == "--color=auto" {
            color_mode = ColorMode::Auto;
        } else if a == "--color=never" {
            color_mode = ColorMode::Never;
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'a' => opts.show_all = true,
                    'l' => opts.long_fmt = true,
                    '1' => opts.one_per_line = true,
                    'h' => opts.human = true,
                    'S' => opts.sort_size = true,
                    't' => opts.sort_time = true,
                    'r' => opts.reverse = true,
                    'R' => opts.recursive = true,
                    _ => {}
                }
            }
        } else {
            paths.push(a.clone());
        }
    }
    opts.color = color_mode.enabled();
    if paths.is_empty() {
        paths.push(".".to_string());
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let multi = paths.len() > 1 || opts.recursive;
    let mut rc = 0i64;
    for (idx, p) in paths.iter().enumerate() {
        let path = Path::new(p);
        if path.is_dir() {
            if idx > 0 {
                let _ = writeln!(out);
            }
            let r = list_dir_ext(path, &opts, multi, &mut *out);
            if r != 0 {
                rc = r;
            }
        } else if path.exists() {
            let _ = writeln!(out, "{p}");
        } else {
            let _ = writeln!(
                io::stderr(),
                "ls: cannot access '{p}': No such file or directory"
            );
            rc = 2;
        }
    }
    let _ = out.flush();
    rc
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_match_pos(
    line: &[u8],
    pat: &[u8],
    lower_pat: &[u8],
    ignore_case: bool,
    word: bool,
) -> Option<usize> {
    if pat.is_empty() {
        return Some(0);
    }
    let mut offset = 0usize;
    while offset <= line.len() {
        let rel = if ignore_case {
            find_subslice_ascii_ci_simd(&line[offset..], lower_pat)?
        } else {
            find_subslice_simd(&line[offset..], pat)?
        };
        let pos = offset + rel;
        if !word {
            return Some(pos);
        }
        let left_ok = pos == 0 || !is_word_byte(line[pos - 1]);
        let end = pos + pat.len();
        let right_ok = end >= line.len() || !is_word_byte(line[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

fn collect_recursive_files(root: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_dir() {
                collect_recursive_files(&p, out);
            } else if m.file_type().is_file() {
                out.push(p.to_string_lossy().into_owned());
            }
        }
    }
}

pub fn run_grep_ext(args: &[String]) -> i64 {
    let mut ignore_case = false;
    let mut invert = false;
    let mut line_num = false;
    let mut count_only = false;
    let mut files_with = false;
    let mut files_without = false;
    let mut quiet = false;
    let mut word = false;
    let mut recursive = false;
    let mut always_prefix = false;
    let mut color_mode = ColorMode::Never;
    let mut pos = Vec::new();

    for a in args {
        if a == "--color" || a == "--color=always" {
            color_mode = ColorMode::Always;
        } else if a == "--color=auto" {
            color_mode = ColorMode::Auto;
        } else if a == "--color=never" {
            color_mode = ColorMode::Never;
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'i' => ignore_case = true,
                    'v' => invert = true,
                    'n' => line_num = true,
                    'c' => count_only = true,
                    'l' => files_with = true,
                    'L' => files_without = true,
                    'q' => quiet = true,
                    'w' => word = true,
                    'r' | 'R' => recursive = true,
                    'H' => always_prefix = true,
                    _ => {}
                }
            }
        } else {
            pos.push(a.clone());
        }
    }
    if pos.is_empty() {
        let _ = writeln!(io::stderr(), "usage: grep [OPTIONS] PATTERN [FILE...]");
        return 2;
    }
    let pat_str = pos.remove(0);
    let pat = pat_str.as_bytes();
    let lower_pat: Vec<u8> = pat.iter().map(u8::to_ascii_lowercase).collect();

    let mut files = Vec::new();
    if pos.is_empty() {
        if recursive {
            collect_recursive_files(Path::new("."), &mut files);
        } else {
            files.push("-".to_string());
        }
    } else {
        for p in pos {
            let path = Path::new(&p);
            if recursive && path.is_dir() {
                collect_recursive_files(path, &mut files);
            } else {
                files.push(p);
            }
        }
    }

    let show_prefix = always_prefix || files.len() > 1 || recursive;
    let color = color_mode.enabled();
    let Ok(mut out) = stdout_buf().lock() else {
        return 2;
    };
    let mut total_matches = 0u64;

    for f in &files {
        let Ok(input) = FastInput::open(f) else {
            if !quiet {
                let _ = writeln!(io::stderr(), "grep: {f}: No such file or directory");
            }
            continue;
        };
        let mut f_matches = 0u64;
        for (idx, line) in split_lines_bytes(input.as_slice()).into_iter().enumerate() {
            let hit_pos = find_match_pos(line, pat, &lower_pat, ignore_case, word);
            let matched = if invert {
                hit_pos.is_none()
            } else {
                hit_pos.is_some()
            };
            if !matched {
                continue;
            }
            f_matches += 1;
            total_matches += 1;
            if quiet {
                return 0;
            }
            if files_with {
                let _ = writeln!(out, "{f}");
                break;
            }
            if count_only || files_without {
                continue;
            }
            if show_prefix {
                let _ = write!(out, "{f}:");
            }
            if line_num {
                let _ = write!(out, "{}:", idx + 1);
            }
            if color
                && !invert
                && !pat.is_empty()
                && let Some(p) = hit_pos
            {
                let _ = out.write_all(&line[..p]);
                let _ = out.write_all(b"\x1b[1;31m");
                let _ = out.write_all(&line[p..p + pat.len()]);
                let _ = out.write_all(b"\x1b[0m");
                let _ = out.write_all(&line[p + pat.len()..]);
                let _ = out.write_all(b"\n");
                continue;
            }
            let _ = out.write_all(line);
            let _ = out.write_all(b"\n");
        }
        if count_only && !files_with && !files_without {
            if show_prefix {
                let _ = writeln!(out, "{f}:{f_matches}");
            } else {
                let _ = writeln!(out, "{f_matches}");
            }
        } else if files_without && f_matches == 0 {
            let _ = writeln!(out, "{f}");
        }
    }
    let _ = out.flush();
    if total_matches > 0 { 0 } else { 1 }
}

fn extract_sort_field(line: &[u8], sep: Option<u8>, field_1based: usize) -> &[u8] {
    if field_1based == 0 {
        return line;
    }
    if let Some(d) = sep {
        line.split(|&b| b == d).nth(field_1based - 1).unwrap_or(b"")
    } else {
        // Whitespace-separated fields
        let mut idx = 0usize;
        let mut f = 0usize;
        while idx < line.len() {
            while idx < line.len() && (line[idx] == b' ' || line[idx] == b'\t') {
                idx += 1;
            }
            if idx >= line.len() {
                break;
            }
            let start = idx;
            while idx < line.len() && line[idx] != b' ' && line[idx] != b'\t' {
                idx += 1;
            }
            f += 1;
            if f == field_1based {
                return &line[start..idx];
            }
        }
        b""
    }
}

fn parse_sort_num(s: &[u8]) -> f64 {
    let Ok(txt) = std::str::from_utf8(s) else {
        return 0.0;
    };
    let t = txt.trim_start();
    let end = t
        .bytes()
        .enumerate()
        .take_while(|&(i, b)| {
            b.is_ascii_digit() || b == b'.' || (i == 0 && (b == b'-' || b == b'+'))
        })
        .count();
    t[..end].parse::<f64>().unwrap_or(0.0)
}

pub fn run_sort_ext(args: &[String]) -> i64 {
    let mut numeric = false;
    let mut reverse = false;
    let mut unique = false;
    let mut fold_case = false;
    let mut check_only = false;
    let mut sep: Option<u8> = None;
    let mut key_field: usize = 0;
    let mut out_file: Option<String> = None;
    let mut files = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-t" && i + 1 < args.len() {
            i += 1;
            sep = args[i].as_bytes().first().copied();
        } else if let Some(rest) = a.strip_prefix("-t") {
            sep = rest.as_bytes().first().copied();
        } else if a == "-k" && i + 1 < args.len() {
            i += 1;
            let spec = &args[i];
            let num_end = spec.bytes().take_while(u8::is_ascii_digit).count();
            key_field = spec[..num_end].parse::<usize>().unwrap_or(0);
            if spec.contains('n') {
                numeric = true;
            }
            if spec.contains('r') {
                reverse = true;
            }
            if spec.contains('f') {
                fold_case = true;
            }
        } else if let Some(rest) = a.strip_prefix("-k") {
            let num_end = rest.bytes().take_while(u8::is_ascii_digit).count();
            key_field = rest[..num_end].parse::<usize>().unwrap_or(0);
            if rest.contains('n') {
                numeric = true;
            }
            if rest.contains('r') {
                reverse = true;
            }
        } else if a == "-o" && i + 1 < args.len() {
            i += 1;
            out_file = Some(args[i].clone());
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'n' => numeric = true,
                    'r' => reverse = true,
                    'u' => unique = true,
                    'f' => fold_case = true,
                    'c' => check_only = true,
                    _ => {}
                }
            }
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut inputs = Vec::new();
    for f in &files {
        match FastInput::open(f) {
            Ok(inp) => inputs.push(inp),
            Err(_) => {
                let _ = writeln!(io::stderr(), "sort: cannot read: {f}");
                return 2;
            }
        }
    }
    let mut lines: Vec<&[u8]> = Vec::new();
    for inp in &inputs {
        lines.extend(split_lines_bytes(inp.as_slice()));
    }

    let cmp_lines = |a: &&[u8], b: &&[u8]| -> Ordering {
        let ka = extract_sort_field(a, sep, key_field);
        let kb = extract_sort_field(b, sep, key_field);
        let ord = if numeric {
            parse_sort_num(ka)
                .partial_cmp(&parse_sort_num(kb))
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.cmp(b))
        } else if fold_case {
            ka.iter()
                .map(u8::to_ascii_lowercase)
                .cmp(kb.iter().map(u8::to_ascii_lowercase))
        } else {
            ka.cmp(kb)
        };
        if reverse { ord.reverse() } else { ord }
    };

    if check_only {
        for w in lines.windows(2) {
            let ord = cmp_lines(&w[0], &w[1]);
            if ord == Ordering::Greater || (unique && ord == Ordering::Equal) {
                return 1;
            }
        }
        return 0;
    }

    lines.sort_by(cmp_lines);
    if unique {
        lines.dedup_by(|a, b| cmp_lines(a, b) == Ordering::Equal);
    }

    if let Some(out_path) = out_file {
        let Ok(mut f) = File::create(&out_path) else {
            let _ = writeln!(io::stderr(), "sort: cannot create '{out_path}'");
            return 2;
        };
        for l in lines {
            let _ = f.write_all(l);
            let _ = f.write_all(b"\n");
        }
        return 0;
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 2;
    };
    for l in lines {
        let _ = out.write_all(l);
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
    0
}

pub fn run_wc_ext(args: &[String]) -> i64 {
    let mut show_l = false;
    let mut show_w = false;
    let mut show_c = false;
    let mut show_max_line = false;
    let mut files = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'l' => show_l = true,
                    'w' => show_w = true,
                    'c' => show_c = true,
                    'L' => show_max_line = true,
                    _ => {}
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    if !(show_l || show_w || show_c || show_max_line) {
        show_l = true;
        show_w = true;
        show_c = true;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let (mut tot_l, mut tot_w, mut tot_c, mut tot_max) = (0u64, 0u64, 0u64, 0u64);
    let mut rc = 0i64;
    for f in &files {
        let Ok(inp) = FastInput::open(f) else {
            let _ = writeln!(io::stderr(), "wc: {f}: No such file or directory");
            rc = 1;
            continue;
        };
        let d = inp.as_slice();
        let bytes = d.len() as u64;
        let mut lines = 0u64;
        let mut words = 0u64;
        let mut in_word = false;
        let mut cur_len = 0u64;
        let mut max_len = 0u64;
        for &b in d {
            if b == b'\n' {
                lines += 1;
                if cur_len > max_len {
                    max_len = cur_len;
                }
                cur_len = 0;
            } else {
                cur_len += 1;
            }
            if b.is_ascii_whitespace() {
                in_word = false;
            } else if !in_word {
                words += 1;
                in_word = true;
            }
        }
        if cur_len > max_len {
            max_len = cur_len;
        }
        tot_l += lines;
        tot_w += words;
        tot_c += bytes;
        tot_max = tot_max.max(max_len);

        let mut cols = Vec::new();
        if show_l {
            cols.push(format!("{lines:>8}"));
        }
        if show_w {
            cols.push(format!("{words:>8}"));
        }
        if show_c {
            cols.push(format!("{bytes:>8}"));
        }
        if show_max_line {
            cols.push(format!("{max_len:>8}"));
        }
        if f == "-" {
            let _ = writeln!(out, "{}", cols.join(" "));
        } else {
            let _ = writeln!(out, "{} {f}", cols.join(" "));
        }
    }
    if files.len() > 1 {
        let mut cols = Vec::new();
        if show_l {
            cols.push(format!("{tot_l:>8}"));
        }
        if show_w {
            cols.push(format!("{tot_w:>8}"));
        }
        if show_c {
            cols.push(format!("{tot_c:>8}"));
        }
        if show_max_line {
            cols.push(format!("{tot_max:>8}"));
        }
        let _ = writeln!(out, "{} total", cols.join(" "));
    }
    let _ = out.flush();
    rc
}

pub fn run_head_ext(args: &[String]) -> i64 {
    let mut lines_n: Option<usize> = Some(10);
    let mut bytes_n: Option<usize> = None;
    let mut quiet = false;
    let mut verbose = false;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-n" && i + 1 < args.len() {
            i += 1;
            lines_n = args[i].parse::<usize>().ok();
            bytes_n = None;
        } else if let Some(rest) = a.strip_prefix("-n") {
            lines_n = rest.parse::<usize>().ok();
            bytes_n = None;
        } else if a == "-c" && i + 1 < args.len() {
            i += 1;
            bytes_n = parse_byte_size(&args[i]).map(|b| b as usize);
            lines_n = None;
        } else if let Some(rest) = a.strip_prefix("-c") {
            bytes_n = parse_byte_size(rest).map(|b| b as usize);
            lines_n = None;
        } else if a == "-q" || a == "--quiet" {
            quiet = true;
            verbose = false;
        } else if a == "-v" || a == "--verbose" {
            verbose = true;
            quiet = false;
        } else if a.starts_with('-') && a.len() > 1 && a[1..].bytes().all(|b| b.is_ascii_digit()) {
            lines_n = a[1..].parse::<usize>().ok();
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let show_header = verbose || (!quiet && files.len() > 1);
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut rc = 0i64;
    for (idx, f) in files.iter().enumerate() {
        if f == "-" {
            if show_header {
                if idx > 0 {
                    let _ = writeln!(out);
                }
                let _ = writeln!(out, "==> standard input <==");
            }
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            if let Some(bn) = bytes_n {
                let mut rem = bn;
                let mut buf = [0u8; 8192];
                while rem > 0 {
                    let want = rem.min(buf.len());
                    match reader.read(&mut buf[..want]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = out.write_all(&buf[..n]);
                            rem -= n;
                        }
                    }
                }
            } else {
                use std::io::BufRead;
                let limit = lines_n.unwrap_or(10);
                let mut line = Vec::with_capacity(256);
                for _ in 0..limit {
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let _ = out.write_all(&line);
                        }
                    }
                }
            }
            continue;
        }
        let Ok(inp) = FastInput::open(f) else {
            let _ = writeln!(io::stderr(), "head: cannot open '{f}'");
            rc = 1;
            continue;
        };
        if show_header {
            if idx > 0 {
                let _ = writeln!(out);
            }
            let _ = writeln!(out, "==> {f} <==");
        }
        let d = inp.as_slice();
        if let Some(bn) = bytes_n {
            let _ = out.write_all(&d[..bn.min(d.len())]);
        } else {
            let limit = lines_n.unwrap_or(10);
            let mut end = 0usize;
            let mut cnt = 0usize;
            while end < d.len() && cnt < limit {
                if let Some(rel) = find_byte_simd(&d[end..], b'\n') {
                    end += rel + 1;
                } else {
                    end = d.len();
                }
                cnt += 1;
            }
            let _ = out.write_all(&d[..end]);
        }
    }
    let _ = out.flush();
    rc
}

pub fn run_tail_ext(args: &[String]) -> i64 {
    let mut lines_n: Option<usize> = Some(10);
    let mut bytes_n: Option<usize> = None;
    let mut follow = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-n" && i + 1 < args.len() {
            i += 1;
            lines_n = args[i].parse::<usize>().ok();
            bytes_n = None;
        } else if let Some(rest) = a.strip_prefix("-n") {
            lines_n = rest.parse::<usize>().ok();
            bytes_n = None;
        } else if a == "-c" && i + 1 < args.len() {
            i += 1;
            bytes_n = parse_byte_size(&args[i]).map(|b| b as usize);
            lines_n = None;
        } else if let Some(rest) = a.strip_prefix("-c") {
            bytes_n = parse_byte_size(rest).map(|b| b as usize);
            lines_n = None;
        } else if a == "-f" || a == "--follow" {
            follow = true;
        } else if a == "-q" || a == "--quiet" {
            quiet = true;
            verbose = false;
        } else if a == "-v" || a == "--verbose" {
            verbose = true;
            quiet = false;
        } else if a.starts_with('-') && a.len() > 1 && a[1..].bytes().all(|b| b.is_ascii_digit()) {
            lines_n = a[1..].parse::<usize>().ok();
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let show_header = verbose || (!quiet && files.len() > 1);
    let mut last_pos = 0u64;
    {
        let Ok(mut out) = stdout_buf().lock() else {
            return 1;
        };
        for (idx, f) in files.iter().enumerate() {
            let Ok(inp) = FastInput::open(f) else {
                let _ = writeln!(io::stderr(), "tail: cannot open '{f}'");
                return 1;
            };
            if show_header {
                if idx > 0 {
                    let _ = writeln!(out);
                }
                let _ = writeln!(out, "==> {f} <==");
            }
            let d = inp.as_slice();
            last_pos = d.len() as u64;
            if let Some(bn) = bytes_n {
                let start = d.len().saturating_sub(bn);
                let _ = out.write_all(&d[start..]);
            } else {
                let limit = lines_n.unwrap_or(10);
                let lines = split_lines_bytes(d);
                let start_l = lines.len().saturating_sub(limit);
                for l in &lines[start_l..] {
                    let _ = out.write_all(l);
                    let _ = out.write_all(b"\n");
                }
            }
        }
        let _ = out.flush();
    }

    if follow && !files.is_empty() && files[0] != "-" {
        let path = &files[0];
        let mut buf = [0u8; 8192];
        loop {
            std::thread::sleep(Duration::from_millis(100));
            if let Ok(mut f) = File::open(path) {
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                if len < last_pos {
                    last_pos = 0; // truncated/rotated
                }
                if len > last_pos && f.seek(SeekFrom::Start(last_pos)).is_ok() {
                    while let Ok(n) = f.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        let _ = io::stdout().write_all(&buf[..n]);
                        last_pos += n as u64;
                    }
                    let _ = io::stdout().flush();
                }
            }
        }
    }
    0
}

pub fn run_uniq_ext(args: &[String]) -> i64 {
    let mut count = false;
    let mut only_dups = false;
    let mut only_unique = false;
    let mut ignore_case = false;
    let mut pos = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'c' => count = true,
                    'd' => only_dups = true,
                    'u' => only_unique = true,
                    'i' => ignore_case = true,
                    _ => {}
                }
            }
        } else {
            pos.push(a.clone());
        }
    }
    let in_path = pos.first().map_or("-", String::as_str);
    let Ok(inp) = FastInput::open(in_path) else {
        let _ = writeln!(io::stderr(), "uniq: {in_path}: No such file or directory");
        return 1;
    };
    let lines = split_lines_bytes(inp.as_slice());
    let mut writer: Box<dyn Write> = if let Some(out_p) = pos.get(1) {
        let Ok(f) = File::create(out_p) else {
            return 1;
        };
        Box::new(io::BufWriter::new(f))
    } else {
        Box::new(io::BufWriter::with_capacity(64 * 1024, io::stdout()))
    };

    let mut i = 0usize;
    while i < lines.len() {
        let cur = lines[i];
        let mut run = 1u64;
        while i + (run as usize) < lines.len() {
            let nxt = lines[i + run as usize];
            let same = if ignore_case {
                cur.eq_ignore_ascii_case(nxt)
            } else {
                cur == nxt
            };
            if same {
                run += 1;
            } else {
                break;
            }
        }
        let emit = if only_dups && only_unique {
            false
        } else if only_dups {
            run > 1
        } else if only_unique {
            run == 1
        } else {
            true
        };
        if emit {
            if count {
                let _ = write!(writer, "{run:>7} ");
            }
            let _ = writer.write_all(cur);
            let _ = writer.write_all(b"\n");
        }
        i += run as usize;
    }
    let _ = writer.flush();
    0
}

fn parse_cut_ranges(spec: &str) -> Vec<(usize, Option<usize>)> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = if a.is_empty() {
                1usize
            } else {
                a.parse::<usize>().unwrap_or(1).max(1)
            };
            let end = if b.is_empty() {
                None
            } else {
                Some(b.parse::<usize>().unwrap_or(start).max(1))
            };
            ranges.push((start, end));
        } else if let Ok(n) = p.parse::<usize>()
            && n >= 1
        {
            ranges.push((n, Some(n)));
        }
    }
    ranges
}

fn idx_in_ranges(idx_1based: usize, ranges: &[(usize, Option<usize>)]) -> bool {
    ranges
        .iter()
        .any(|&(s, e)| idx_1based >= s && e.is_none_or(|end| idx_1based <= end))
}

pub fn run_cut_ext(args: &[String]) -> i64 {
    let mut delim: u8 = b'\t';
    let mut field_spec: Option<String> = None;
    let mut char_spec: Option<String> = None;
    let mut only_delimited = false;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-d" && i + 1 < args.len() {
            i += 1;
            delim = args[i].as_bytes().first().copied().unwrap_or(b'\t');
        } else if let Some(rest) = a.strip_prefix("-d") {
            delim = rest.as_bytes().first().copied().unwrap_or(b'\t');
        } else if a == "-f" && i + 1 < args.len() {
            i += 1;
            field_spec = Some(args[i].clone());
        } else if let Some(rest) = a.strip_prefix("-f") {
            field_spec = Some(rest.to_string());
        } else if (a == "-c" || a == "-b") && i + 1 < args.len() {
            i += 1;
            char_spec = Some(args[i].clone());
        } else if let Some(rest) = a.strip_prefix("-c").or_else(|| a.strip_prefix("-b")) {
            char_spec = Some(rest.to_string());
        } else if a == "-s" {
            only_delimited = true;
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
    let mut rc = 0i64;

    if let Some(cspec) = char_spec {
        let ranges = parse_cut_ranges(&cspec);
        for f in &files {
            let Ok(inp) = FastInput::open(f) else {
                rc = 1;
                continue;
            };
            for line in split_lines_bytes(inp.as_slice()) {
                for (idx, &b) in line.iter().enumerate() {
                    if idx_in_ranges(idx + 1, &ranges) {
                        let _ = out.write_all(&[b]);
                    }
                }
                let _ = out.write_all(b"\n");
            }
        }
    } else if let Some(fspec) = field_spec {
        let ranges = parse_cut_ranges(&fspec);
        for f in &files {
            let Ok(inp) = FastInput::open(f) else {
                rc = 1;
                continue;
            };
            for line in split_lines_bytes(inp.as_slice()) {
                if !line.contains(&delim) {
                    if !only_delimited {
                        let _ = out.write_all(line);
                        let _ = out.write_all(b"\n");
                    }
                    continue;
                }
                let mut first = true;
                for (idx, field) in line.split(|&b| b == delim).enumerate() {
                    if idx_in_ranges(idx + 1, &ranges) {
                        if !first {
                            let _ = out.write_all(&[delim]);
                        }
                        let _ = out.write_all(field);
                        first = false;
                    }
                }
                let _ = out.write_all(b"\n");
            }
        }
    } else {
        let _ = writeln!(
            io::stderr(),
            "cut: you must specify a list of bytes, characters, or fields"
        );
        return 1;
    }
    let _ = out.flush();
    rc
}

struct FindOpts {
    name: Option<String>,
    iname: Option<String>,
    ftype: Option<char>,
    maxdepth: Option<usize>,
    mindepth: usize,
    size_cmp: Option<(i8, u64)>, // -1 = <, 0 = ==, 1 = >
}

fn walk_find(path: &Path, depth: usize, opts: &FindOpts, out: &mut impl Write) {
    let meta = fs::symlink_metadata(path).ok();
    let is_dir = meta.as_ref().is_some_and(|m| m.file_type().is_dir());
    let is_file = meta.as_ref().is_some_and(|m| m.file_type().is_file());
    let is_link = meta.as_ref().is_some_and(|m| m.file_type().is_symlink());

    if depth >= opts.mindepth {
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let mut ok = true;
        if let Some(ref pat) = opts.name
            && !glob_match(pat, &fname)
        {
            ok = false;
        }
        if ok
            && let Some(ref ipat) = opts.iname
            && !glob_match(&ipat.to_ascii_lowercase(), &fname.to_ascii_lowercase())
        {
            ok = false;
        }
        if ok && let Some(ft) = opts.ftype {
            ok = match ft {
                'f' => is_file,
                'd' => is_dir,
                'l' => is_link,
                _ => true,
            };
        }
        if ok && let Some((dir_cmp, target)) = opts.size_cmp {
            let sz = meta.as_ref().map_or(0, std::fs::Metadata::len);
            ok = match dir_cmp {
                1 => sz > target,
                -1 => sz < target,
                _ => sz == target,
            };
        }
        if ok {
            let _ = writeln!(out, "{}", path.display());
        }
    }

    if !is_dir {
        return;
    }
    if let Some(maxd) = opts.maxdepth
        && depth >= maxd
    {
        return;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for ch in children {
        walk_find(&ch, depth + 1, opts, out);
    }
}

pub fn run_find_ext(args: &[String]) -> i64 {
    let mut opts = FindOpts {
        name: None,
        iname: None,
        ftype: None,
        maxdepth: None,
        mindepth: 0,
        size_cmp: None,
    };
    let mut roots = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-name" && i + 1 < args.len() {
            i += 1;
            opts.name = Some(args[i].clone());
        } else if a == "-iname" && i + 1 < args.len() {
            i += 1;
            opts.iname = Some(args[i].clone());
        } else if a == "-type" && i + 1 < args.len() {
            i += 1;
            opts.ftype = args[i].chars().next();
        } else if a == "-maxdepth" && i + 1 < args.len() {
            i += 1;
            opts.maxdepth = args[i].parse::<usize>().ok();
        } else if a == "-mindepth" && i + 1 < args.len() {
            i += 1;
            opts.mindepth = args[i].parse::<usize>().unwrap_or(0);
        } else if a == "-size" && i + 1 < args.len() {
            i += 1;
            let spec = &args[i];
            let (cmp, rest) = if let Some(r) = spec.strip_prefix('+') {
                (1i8, r)
            } else if let Some(r) = spec.strip_prefix('-') {
                (-1i8, r)
            } else {
                (0i8, spec.as_str())
            };
            if let Some(sz) = parse_byte_size(rest) {
                opts.size_cmp = Some((cmp, sz));
            }
        } else if !a.starts_with('-') {
            roots.push(a.clone());
        }
        i += 1;
    }
    if roots.is_empty() {
        roots.push(".".to_string());
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    for r in roots {
        walk_find(Path::new(&r), 0, &opts, &mut *out);
    }
    let _ = out.flush();
    0
}

fn copy_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if dst.exists() || fs::symlink_metadata(dst).is_ok() {
            let _ = fs::remove_file(dst);
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, dst)?;
        return Ok(());
    }
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for ent in fs::read_dir(src)? {
            let ent = ent?;
            copy_recursive(&ent.path(), &dst.join(ent.file_name()))?;
        }
        return Ok(());
    }
    fs::copy(src, dst)?;
    let _ = fs::set_permissions(dst, meta.permissions());
    Ok(())
}

pub fn run_cp_ext(args: &[String]) -> i64 {
    let mut recursive = false;
    let mut pos = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                if matches!(ch, 'r' | 'R' | 'a') {
                    recursive = true;
                }
            }
        } else if a == "--recursive" || a == "--archive" {
            recursive = true;
        } else {
            pos.push(a.clone());
        }
    }
    if pos.len() < 2 {
        let _ = writeln!(io::stderr(), "usage: cp [-r|-R|-a] SOURCE... DEST");
        return 1;
    }
    let dst_str = pos.pop().unwrap_or_default();
    let dst = Path::new(&dst_str);
    let dst_is_dir = dst.is_dir();
    if pos.len() > 1 && !dst_is_dir {
        let _ = writeln!(io::stderr(), "cp: target '{dst_str}' is not a directory");
        return 1;
    }
    let mut rc = 0i64;
    for src_s in &pos {
        let src = Path::new(src_s);
        let target = if dst_is_dir {
            dst.join(
                src.file_name()
                    .unwrap_or_else(|| std::ffi::OsStr::new(src_s)),
            )
        } else {
            dst.to_path_buf()
        };
        let res = if src.is_dir() {
            if !recursive {
                let _ = writeln!(
                    io::stderr(),
                    "cp: -r not specified; omitting directory '{src_s}'"
                );
                rc = 1;
                continue;
            }
            copy_recursive(src, &target)
        } else {
            fs::copy(src, &target).map(|_| ())
        };
        if let Err(e) = res {
            let _ = writeln!(io::stderr(), "cp: '{src_s}' -> '{}': {e}", target.display());
            rc = 1;
        }
    }
    rc
}

// ============================================================================
// 4. Unified Dispatcher (`swiss_dispatch`)
// ============================================================================

/// Unified runtime dispatcher for all extended `tekbox` applets and upgraded handlers.
pub fn swiss_dispatch(name: &str, args_svec: i64) -> i64 {
    let args = svec_to_vec(args_svec);
    match name {
        // 12 System/Container applets
        "date" => run_date(&args),
        "uname" => run_uname(&args),
        "df" => run_df(&args),
        "id" => run_id(&args),
        "whoami" => run_whoami(),
        "hostname" => run_hostname(&args),
        "nproc" => run_nproc(),
        "uptime" => run_uptime(&args),
        "readlink" => run_readlink(&args),
        "mktemp" => run_mktemp(&args),
        "timeout" => run_timeout(&args),
        "watch" => run_watch(&args),
        // 9 Text/Binary applets
        "strings" => run_strings(&args),
        "diff" => run_diff(&args),
        "tree" => run_tree(&args),
        "shuf" => run_shuf(&args),
        "rev" => run_rev(&args),
        "nl" => run_nl(&args),
        "paste" => run_paste(&args),
        "comm" => run_comm(&args),
        "split" => run_split(&args),
        // 6 Hashing & Networking applets + sha256sum -c
        "md5sum" => run_hashsum(HashAlgo::Md5, &args),
        "sha1sum" => run_hashsum(HashAlgo::Sha1, &args),
        "sha512sum" => run_hashsum(HashAlgo::Sha512, &args),
        "sha256sum" => run_hashsum(HashAlgo::Sha256, &args),
        "cksum" => run_cksum(&args),
        "nc" => run_nc(&args),
        "curl" => run_curl(&args),
        "jq" => crate::toolbox_jq::run_jq(&args),
        // 4 Archive & Compression applets
        "gzip" => crate::toolbox_archive::run_gzip(&args, false, false),
        "gunzip" => crate::toolbox_archive::run_gzip(&args, true, false),
        "zcat" => crate::toolbox_archive::run_gzip(&args, true, true),
        "tar" => crate::toolbox_archive::run_tar(&args),
        // 4 Container & Process Inspection applets
        "ss" => crate::toolbox_extra::run_ss(&args),
        "free" => crate::toolbox_extra::run_free(&args),
        "pgrep" => crate::toolbox_extra::run_pgrep_pkill(&args, false),
        "pkill" => crate::toolbox_extra::run_pgrep_pkill(&args, true),
        // 5 Shell-Scripting & DevOps applets
        "column" => crate::toolbox_extra::run_column(&args),
        "envsubst" => crate::toolbox_extra::run_envsubst(&args),
        "printf" => crate::toolbox_extra::run_printf(&args),
        "sed" => crate::toolbox_extra::run_sed(&args),
        "awk" => crate::toolbox_extra::run_awk(&args),
        // 4 Modern QoL applets
        "uuid" => crate::toolbox_extra::run_uuid(&args),
        "jwt" => crate::toolbox_extra::run_jwt(&args),
        "serve" => crate::toolbox_extra::run_serve(&args),
        "b3sum" => crate::toolbox_extra::run_b3sum(&args),
        // 6 Shell & POSIX Scripting Core applets
        "sh" => crate::toolbox_sh::run_sh(&args),
        "test" => crate::toolbox_sh::run_test(&args, false),
        "[" => crate::toolbox_sh::run_test(&args, true),
        "expr" => crate::toolbox_sh::run_expr(&args),
        "clear" => crate::toolbox_sh::run_clear(&args),
        "tty" => crate::toolbox_sh::run_tty(&args),
        // 6 Networking & Routing Diagnostic applets
        "ping" => crate::toolbox_net_sys::run_ping(&args),
        "route" => crate::toolbox_net_sys::run_route(&args),
        "ip" => crate::toolbox_net_sys::run_ip(&args),
        "arp" => crate::toolbox_net_sys::run_arp(&args),
        "traceroute" => crate::toolbox_net_sys::run_traceroute(&args),
        "netstat" => crate::toolbox_net_sys::run_netstat(&args),
        // 13 Container, Filesystem & System Rescue applets
        "dd" => crate::toolbox_net_sys::run_dd(&args),
        "mount" => crate::toolbox_net_sys::run_mount(&args),
        "umount" => crate::toolbox_net_sys::run_umount(&args),
        "lsof" => crate::toolbox_net_sys::run_lsof(&args),
        "top" => crate::toolbox_net_sys::run_top(&args),
        "chown" => crate::toolbox_net_sys::run_chown(&args),
        "rmdir" => crate::toolbox_net_sys::run_rmdir(&args),
        "cmp" => crate::toolbox_net_sys::run_cmp(&args),
        "sysctl" => crate::toolbox_net_sys::run_sysctl(&args),
        "dmesg" => crate::toolbox_net_sys::run_dmesg(&args),
        "chroot" => crate::toolbox_net_sys::run_chroot(&args),
        "nohup" => crate::toolbox_net_sys::run_nohup(&args),
        "od" => crate::toolbox_net_sys::run_od(&args),
        // Rich per-applet shell completions (bash/zsh/fish)
        "completions" => {
            let shell = args.first().map_or("bash", String::as_str);
            let csv = args.get(1).map_or("", String::as_str);
            let script = crate::toolbox_help::generate_tekbox_completions(shell, csv);
            if let Ok(mut out) = stdout_buf().lock() {
                let _ = out.write_all(script.as_bytes());
                let _ = out.flush();
            }
            0
        }
        // Upgraded flag-complete handlers for existing applets
        "ls_ext" => run_ls_ext(&args),
        "grep_ext" => run_grep_ext(&args),
        "sort_ext" => run_sort_ext(&args),
        "wc_ext" => run_wc_ext(&args),
        "head_ext" => run_head_ext(&args),
        "tail_ext" => run_tail_ext(&args),
        "uniq_ext" => run_uniq_ext(&args),
        "cut_ext" => run_cut_ext(&args),
        "find_ext" => run_find_ext(&args),
        "cp_ext" => run_cp_ext(&args),
        _ => {
            let _ = writeln!(io::stderr(), "tekbox: unknown extended applet `{name}`");
            127
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolbox_help::applet_help;

    #[test]
    fn utc_strftime_matches_epoch_and_leap_year() {
        assert_eq!(
            format_strftime_utc("%Y-%m-%d %H:%M:%S %Z", 0),
            "1970-01-01 00:00:00 UTC"
        );
        assert_eq!(
            format_strftime_utc("%Y-%m-%d %a", 1_709_251_200),
            "2024-03-01 Fri"
        );
        assert_eq!(format_strftime_utc("%F", 1_709_164_800), "2024-02-29");
    }

    #[test]
    fn myers_diff_and_cut_ranges_work() {
        let a: Vec<&[u8]> = vec![b"one", b"two", b"three", b"four"];
        let b: Vec<&[u8]> = vec![b"one", b"TWO", b"three", b"five"];
        let ops = myers_diff_ops(&a, &b, false);
        assert!(ops.iter().any(|op| matches!(op, EditOp::Del(1))));
        assert!(ops.iter().any(|op| matches!(op, EditOp::Ins(1))));
        assert!(ops.iter().any(|op| matches!(op, EditOp::Del(3))));
        assert!(ops.iter().any(|op| matches!(op, EditOp::Ins(3))));

        let ranges = parse_cut_ranges("1,3-4,7-");
        assert!(idx_in_ranges(1, &ranges));
        assert!(!idx_in_ranges(2, &ranges));
        assert!(idx_in_ranges(3, &ranges));
        assert!(idx_in_ranges(4, &ranges));
        assert!(!idx_in_ranges(5, &ranges));
        assert!(idx_in_ranges(9, &ranges));
    }

    #[test]
    fn all_125_applets_have_help_text() {
        let all = crate::toolbox_sh::ALL_TEKBOX_APPLETS;
        assert_eq!(all.len(), 125);
        for &name in all {
            let h = applet_help(name);
            assert!(
                h.starts_with("Usage:"),
                "missing help text for `{name}`: {h}"
            );
        }
        let bash = crate::toolbox_help::generate_tekbox_completions("bash", &all.join(","));
        assert!(bash.contains("'jq') COMPREPLY="));
        assert!(bash.contains("--raw-output"));
        assert!(bash.contains("'tar') COMPREPLY="));
        assert!(bash.contains("'sh') COMPREPLY="));
        assert!(bash.contains("'ping') COMPREPLY="));
        assert!(bash.contains("compgen -d"));
        assert!(bash.contains("compgen -f"));
    }
}
