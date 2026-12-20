//! Additional zero-dependency `tekbox` applets (bringing `tekbox` to 100 applets!):
//! - Container & process inspection: `ss`, `free`, `pgrep`, `pkill`
//! - Shell-scripting & DevOps: `column`, `envsubst`, `printf`, `sed`, `awk`
//! - Modern quality-of-life: `uuid` (v4/v7), `jwt`, `serve` (static HTTP server), `b3sum` (pure-Rust BLAKE3)

#![cfg_attr(not(unix), allow(unused_mut, unused_variables))]

use crate::coreutils_core::{stdout_buf, sys_username};
use crate::swiss_core::base64_decode;
use crate::toolbox_jq::parse_json_str;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn human_iec(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "Ki", "Mi", "Gi", "Ti", "Pi"];
    if bytes < 1024 {
        return format!("{bytes}B");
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

fn read_input_bytes(path: &str) -> io::Result<Vec<u8>> {
    if path.is_empty() || path == "-" {
        let mut v = Vec::new();
        io::stdin().lock().read_to_end(&mut v)?;
        return Ok(v);
    }
    fs::read(path)
}

// ============================================================================
// 1. `ss` — Pure `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` Socket Inspector
// ============================================================================

fn decode_proc_ipv4(hex: &str) -> String {
    let Ok(v) = u32::from_str_radix(hex, 16) else {
        return hex.to_string();
    };
    let ip = Ipv4Addr::from(v.to_le_bytes());
    ip.to_string()
}

fn decode_proc_ipv6(hex: &str) -> String {
    if hex.len() != 32 {
        return hex.to_string();
    }
    let mut bytes = [0u8; 16];
    for w in 0..4 {
        let Ok(word) = u32::from_str_radix(&hex[w * 8..(w + 1) * 8], 16) else {
            return hex.to_string();
        };
        bytes[w * 4..(w + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    format!("[{}]", Ipv6Addr::from(bytes))
}

fn decode_tcp_state(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTAB",
        "02" => "SYN-SENT",
        "03" => "SYN-RECV",
        "04" => "FIN-WAIT-1",
        "05" => "FIN-WAIT-2",
        "06" => "TIME-WAIT",
        "07" => "UNCONN",
        "08" => "CLOSE-WAIT",
        "09" => "LAST-ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

fn build_inode_pid_map() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return map;
    };
    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut comm: Option<String> = None;
        for fd in fds.flatten() {
            if let Ok(link) = fs::read_link(fd.path())
                && let Some(s) = link.to_str()
                && let Some(rest) = s.strip_prefix("socket:[")
                && let Some(ino_s) = rest.strip_suffix(']')
                && let Ok(ino) = ino_s.parse::<u64>()
            {
                let cname = comm.get_or_insert_with(|| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .map(|c| c.trim().to_string())
                        .unwrap_or_else(|_| "?".to_string())
                });
                map.entry(ino).or_insert_with(|| (pid, cname.clone()));
            }
        }
    }
    map
}

pub fn run_ss(args: &[String]) -> i64 {
    let mut want_tcp = false;
    let mut want_udp = false;
    let mut listening_only = false;
    let mut all_states = false;
    let mut show_procs = false;

    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    't' => want_tcp = true,
                    'u' => want_udp = true,
                    'l' => listening_only = true,
                    'a' => all_states = true,
                    'p' => show_procs = true,
                    'n' => {}
                    _ => {}
                }
            }
        }
    }
    if !want_tcp && !want_udp {
        want_tcp = true;
        want_udp = true;
    }

    let pid_map = if show_procs {
        build_inode_pid_map()
    } else {
        HashMap::new()
    };

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(
        out,
        "{:<6} {:<11} {:<26} {:<26} {}",
        "Netid",
        "State",
        "Local Address:Port",
        "Peer Address:Port",
        if show_procs { "Process" } else { "" }
    );

    let mut tables: Vec<(&str, &str, bool)> = Vec::new();
    if want_tcp {
        tables.push(("tcp", "/proc/net/tcp", false));
        tables.push(("tcp", "/proc/net/tcp6", true));
    }
    if want_udp {
        tables.push(("udp", "/proc/net/udp", false));
        tables.push(("udp", "/proc/net/udp6", true));
    }

    for (proto, path, is_v6) in tables {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let st_hex = cols[3];
            let state = decode_tcp_state(st_hex);
            let is_listen = (proto == "tcp" && st_hex == "0A")
                || (proto == "udp" && (st_hex == "07" || st_hex == "0A"));
            if listening_only && !is_listen {
                continue;
            }
            if !listening_only && !all_states && st_hex == "0A" {
                continue;
            }
            let fmt_ep = |raw: &str| -> String {
                let Some((ip_h, port_h)) = raw.split_once(':') else {
                    return raw.to_string();
                };
                let port = u16::from_str_radix(port_h, 16).unwrap_or(0);
                let ip = if is_v6 {
                    decode_proc_ipv6(ip_h)
                } else {
                    decode_proc_ipv4(ip_h)
                };
                if port == 0 {
                    format!("{ip}:*")
                } else {
                    format!("{ip}:{port}")
                }
            };
            let local = fmt_ep(cols[1]);
            let peer = fmt_ep(cols[2]);
            let ino = cols[9].parse::<u64>().unwrap_or(0);
            if show_procs {
                let proc_info = pid_map
                    .get(&ino)
                    .map(|(pid, comm)| format!("users:((\"{comm}\",pid={pid}))"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "{proto:<6} {state:<11} {local:<26} {peer:<26} {proc_info}"
                );
            } else {
                let _ = writeln!(out, "{proto:<6} {state:<11} {local:<26} {peer:<26}");
            }
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 2. `free` — Memory & Swap Report from `/proc/meminfo`
// ============================================================================

pub fn run_free(args: &[String]) -> i64 {
    let mut human = false;
    let mut divisor: u64 = 1024; // default KiB (matches `free`)
    for a in args {
        match a.as_str() {
            "-h" | "--human" => human = true,
            "-b" | "--bytes" => divisor = 1,
            "-k" | "--kibi" => divisor = 1024,
            "-m" | "--mebi" => divisor = 1024 * 1024,
            "-g" | "--gibi" => divisor = 1024 * 1024 * 1024,
            _ => {}
        }
    }
    let Ok(txt) = fs::read_to_string("/proc/meminfo") else {
        let _ = writeln!(io::stderr(), "free: cannot read /proc/meminfo");
        return 1;
    };
    let mut kb: HashMap<&str, u64> = HashMap::new();
    for line in txt.lines() {
        if let Some((k, rest)) = line.split_once(':')
            && let Some(num) = rest.split_whitespace().next()
            && let Ok(v) = num.parse::<u64>()
        {
            kb.insert(k.trim(), v);
        }
    }
    let get_b = |k: &str| kb.get(k).copied().unwrap_or(0).saturating_mul(1024);
    let mem_total = get_b("MemTotal");
    let mem_free = get_b("MemFree");
    let mem_avail = kb.get("MemAvailable").map_or(mem_free, |v| v * 1024);
    let buffers = get_b("Buffers");
    let cached = get_b("Cached") + get_b("SReclaimable");
    let buff_cache = buffers + cached;
    let shared = get_b("Shmem");
    let mem_used = mem_total
        .saturating_sub(mem_free)
        .saturating_sub(buff_cache);
    let swap_total = get_b("SwapTotal");
    let swap_free = get_b("SwapFree");
    let swap_used = swap_total.saturating_sub(swap_free);

    let fmt_v = |b: u64| {
        if human {
            human_iec(b)
        } else {
            (b / divisor).to_string()
        }
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(
        out,
        "               {:>11} {:>11} {:>11} {:>11} {:>11} {:>11}",
        "total", "used", "free", "shared", "buff/cache", "available"
    );
    let _ = writeln!(
        out,
        "Mem:           {:>11} {:>11} {:>11} {:>11} {:>11} {:>11}",
        fmt_v(mem_total),
        fmt_v(mem_used),
        fmt_v(mem_free),
        fmt_v(shared),
        fmt_v(buff_cache),
        fmt_v(mem_avail)
    );
    let _ = writeln!(
        out,
        "Swap:          {:>11} {:>11} {:>11}",
        fmt_v(swap_total),
        fmt_v(swap_used),
        fmt_v(swap_free)
    );
    let _ = out.flush();
    0
}

// ============================================================================
// 3. `pgrep` & `pkill` — Process Matcher & Signaler over `/proc`
// ============================================================================

fn parse_sig_str(s: &str) -> Option<i32> {
    let up = s.trim().to_ascii_uppercase();
    let stripped = up.strip_prefix("SIG").unwrap_or(&up);
    if let Ok(n) = stripped.parse::<i32>() {
        return Some(n);
    }
    match stripped {
        "HUP" => Some(1),
        "INT" => Some(2),
        "QUIT" => Some(3),
        "ABRT" => Some(6),
        "KILL" => Some(9),
        "USR1" => Some(10),
        "USR2" => Some(12),
        "PIPE" => Some(13),
        "ALRM" => Some(14),
        "TERM" => Some(15),
        "CONT" => Some(18),
        "STOP" => Some(19),
        _ => None,
    }
}

pub fn run_pgrep_pkill(args: &[String], is_pkill: bool) -> i64 {
    let mut full = false;
    let mut ignore_case = false;
    let mut list_name = false;
    let mut list_full = false;
    let mut count_only = false;
    let mut exact = false;
    let mut invert = false;
    let mut newest = false;
    let mut oldest = false;
    let mut filter_user: Option<String> = None;
    let mut sig = 15i32;
    let mut pattern: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-u" && i + 1 < args.len() {
            i += 1;
            filter_user = Some(args[i].clone());
        } else if is_pkill && a == "-s" && i + 1 < args.len() {
            i += 1;
            if let Some(n) = parse_sig_str(&args[i]) {
                sig = n;
            }
        } else if is_pkill
            && a.starts_with('-')
            && a.len() > 1
            && let Some(n) = parse_sig_str(&a[1..])
        {
            sig = n;
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'f' => full = true,
                    'i' => ignore_case = true,
                    'l' => list_name = true,
                    'a' => list_full = true,
                    'c' => count_only = true,
                    'x' => exact = true,
                    'v' => invert = true,
                    'n' => newest = true,
                    'o' => oldest = true,
                    _ => {}
                }
            }
        } else {
            pattern = Some(a.clone());
        }
        i += 1;
    }

    if pattern.is_none() && filter_user.is_none() {
        let cmd = if is_pkill { "pkill" } else { "pgrep" };
        let _ = writeln!(io::stderr(), "usage: {cmd} [-filacxvon] [-u USER] PATTERN");
        return 2;
    }

    let my_pid = std::process::id();
    let Ok(rd) = fs::read_dir("/proc") else {
        return 1;
    };
    let mut pids: Vec<u32> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&p| p != my_pid)
        .collect();
    pids.sort_unstable();

    let pat_cmp = pattern.as_ref().map(|p| {
        if ignore_case {
            p.to_ascii_lowercase()
        } else {
            p.clone()
        }
    });

    let mut matched: Vec<(u32, String, String)> = Vec::new();
    for pid in pids {
        let dir = format!("/proc/{pid}");
        if let Some(ref want_u) = filter_user {
            #[cfg(unix)]
            let uid = {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(&dir).map_or(u32::MAX, |m| m.uid())
            };
            #[cfg(not(unix))]
            let uid = 0u32;
            let uname = sys_username(i64::from(uid));
            if &uname != want_u && want_u != &uid.to_string() {
                continue;
            }
        }
        let Ok(comm_raw) = fs::read_to_string(format!("{dir}/comm")) else {
            continue;
        };
        let comm = comm_raw.trim().to_string();
        let cmdline = if full || list_full {
            fs::read(format!("{dir}/cmdline"))
                .ok()
                .filter(|b| !b.is_empty())
                .map(|b| {
                    let mut s = String::with_capacity(b.len());
                    for byte in b {
                        s.push(if byte == 0 { ' ' } else { byte as char });
                    }
                    s.trim().to_string()
                })
                .unwrap_or_else(|| comm.clone())
        } else {
            comm.clone()
        };

        let hay_raw = if full { &cmdline } else { &comm };
        let ok = if let Some(ref p) = pat_cmp {
            let hay = if ignore_case {
                hay_raw.to_ascii_lowercase()
            } else {
                hay_raw.clone()
            };
            let hit = if exact {
                hay == *p
            } else {
                hay.contains(p.as_str())
            };
            if invert { !hit } else { hit }
        } else {
            true
        };
        if ok {
            matched.push((pid, comm, cmdline));
        }
    }

    if newest && matched.len() > 1 {
        let last = matched.pop().unwrap();
        matched.clear();
        matched.push(last);
    } else if oldest && matched.len() > 1 {
        matched.truncate(1);
    }

    if is_pkill {
        let mut any = false;
        for (pid, _, _) in matched {
            #[cfg(unix)]
            // SAFETY: signaling matched PID with validated signal number.
            if unsafe { kill(pid as i32, sig) } == 0 {
                any = true;
            }
            #[cfg(not(unix))]
            let _ = (pid, sig);
        }
        return i64::from(!any);
    }

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    if count_only {
        let _ = writeln!(out, "{}", matched.len());
        let _ = out.flush();
        return i64::from(matched.is_empty());
    }
    for (pid, comm, cmdline) in &matched {
        if list_full {
            let _ = writeln!(out, "{pid} {cmdline}");
        } else if list_name {
            let _ = writeln!(out, "{pid} {comm}");
        } else {
            let _ = writeln!(out, "{pid}");
        }
    }
    let _ = out.flush();
    i64::from(matched.is_empty())
}

// ============================================================================
// 4. `column` (`-t`, `-s SEP`, `-o OSEP`)
// ============================================================================

pub fn run_column(args: &[String]) -> i64 {
    let mut table = false;
    let mut sep: Option<String> = None;
    let mut out_sep = String::from("  ");
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-t" || a == "--table" {
            table = true;
        } else if (a == "-s" || a == "--separator") && i + 1 < args.len() {
            i += 1;
            sep = Some(args[i].clone());
        } else if let Some(rest) = a.strip_prefix("-s") {
            sep = Some(rest.to_string());
        } else if (a == "-o" || a == "--output-separator") && i + 1 < args.len() {
            i += 1;
            out_sep = args[i].clone();
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    let _ = table;
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut widths: Vec<usize> = Vec::new();
    for f in &files {
        let Ok(bytes) = read_input_bytes(f) else {
            let _ = writeln!(io::stderr(), "column: cannot open {f}");
            return 1;
        };
        let txt = String::from_utf8_lossy(&bytes);
        for line in txt.lines() {
            let cells: Vec<String> = if let Some(ref s) = sep {
                let seps: Vec<char> = s.chars().collect();
                line.split(|c| seps.contains(&c))
                    .map(str::to_string)
                    .collect()
            } else {
                line.split_whitespace().map(str::to_string).collect()
            };
            for (idx, cell) in cells.iter().enumerate() {
                let w = cell.chars().count();
                if idx >= widths.len() {
                    widths.push(w);
                } else if w > widths[idx] {
                    widths[idx] = w;
                }
            }
            rows.push(cells);
        }
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            if idx + 1 == row.len() {
                let _ = write!(out, "{cell}");
            } else {
                let pad = widths[idx].saturating_sub(cell.chars().count());
                let _ = write!(out, "{cell}{:pad$}{out_sep}", "");
            }
        }
        let _ = writeln!(out);
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 5. `envsubst` (GNU gettext compatible `$VAR` / `${VAR}` + optional whitelist)
// ============================================================================

pub fn envsubst_str(
    input: &str,
    allowed: Option<&HashSet<String>>,
    lookup: &dyn Fn(&str) -> String,
) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'$' && i + 1 < b.len() {
            if b[i + 1] == b'{' {
                let start = i + 2;
                let mut j = start;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j > start && j < b.len() && b[j] == b'}' {
                    let var = &input[start..j];
                    if allowed.is_none_or(|s| s.contains(var)) {
                        out.push_str(&lookup(var));
                        i = j + 1;
                        continue;
                    }
                }
            } else if b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_' {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                let var = &input[start..j];
                if allowed.is_none_or(|s| s.contains(var)) {
                    out.push_str(&lookup(var));
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn run_envsubst(args: &[String]) -> i64 {
    let allowed: Option<HashSet<String>> = args.first().map(|spec| {
        let mut set = HashSet::new();
        let b = spec.as_bytes();
        let mut i = 0usize;
        while i < b.len() {
            if b[i] == b'$' && i + 1 < b.len() {
                if b[i + 1] == b'{' {
                    let s = i + 2;
                    let mut j = s;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                    if j > s && j < b.len() && b[j] == b'}' {
                        set.insert(spec[s..j].to_string());
                        i = j + 1;
                        continue;
                    }
                } else if b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_' {
                    let s = i + 1;
                    let mut j = s;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                    set.insert(spec[s..j].to_string());
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
        set
    });

    let Ok(raw) = read_input_bytes("-") else {
        return 1;
    };
    let text = String::from_utf8_lossy(&raw);
    let rendered = envsubst_str(&text, allowed.as_ref(), &|k| {
        std::env::var(k).unwrap_or_default()
    });
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = out.write_all(rendered.as_bytes());
    let _ = out.flush();
    0
}

// ============================================================================
// 6. `printf` — POSIX Formatted Printer
// ============================================================================

fn format_printf_once(fmt: &str, vals: &[String], arg_idx: &mut usize) -> String {
    let mut out = String::with_capacity(fmt.len() + 32);
    let b = fmt.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 1;
            match b[i] {
                b'n' => out.push('\n'),
                b't' => out.push('\t'),
                b'r' => out.push('\r'),
                b'\\' => out.push('\\'),
                b'"' => out.push('"'),
                b'a' => out.push('\x07'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0C'),
                b'v' => out.push('\x0B'),
                b'x' => {
                    let end = (i + 3).min(b.len());
                    if fmt.is_char_boundary(i + 1)
                        && fmt.is_char_boundary(end)
                        && let Ok(v) = u8::from_str_radix(&fmt[i + 1..end], 16)
                    {
                        out.push(v as char);
                        i = end - 1;
                    }
                }
                c if (b'0'..=b'7').contains(&c) => {
                    let mut val = u32::from(c - b'0');
                    for _ in 0..2 {
                        if i + 1 < b.len() && (b'0'..=b'7').contains(&b[i + 1]) {
                            i += 1;
                            val = val * 8 + u32::from(b[i] - b'0');
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xff) as u8 as char);
                }
                other => {
                    out.push('\\');
                    out.push(other as char);
                }
            }
            i += 1;
            continue;
        }
        if b[i] == b'%' {
            if i + 1 < b.len() && b[i + 1] == b'%' {
                out.push('%');
                i += 2;
                continue;
            }
            i += 1;
            let mut left = false;
            let mut zero = false;
            let mut plus = false;
            while i < b.len() {
                match b[i] {
                    b'-' => left = true,
                    b'0' => zero = true,
                    b'+' => plus = true,
                    b' ' | b'#' => {}
                    _ => break,
                }
                i += 1;
            }
            let mut width = 0usize;
            while i < b.len() && b[i].is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add(usize::from(b[i] - b'0'))
                    .min(4096);
                i += 1;
            }
            let mut prec: Option<usize> = None;
            if i < b.len() && b[i] == b'.' {
                i += 1;
                let mut p = 0usize;
                while i < b.len() && b[i].is_ascii_digit() {
                    p = p
                        .saturating_mul(10)
                        .saturating_add(usize::from(b[i] - b'0'))
                        .min(4096);
                    i += 1;
                }
                prec = Some(p);
            }
            if i >= b.len() {
                break;
            }
            let spec = b[i];
            i += 1;
            let val = vals.get(*arg_idx).map_or("", String::as_str);
            *arg_idx += 1;

            let formatted = match spec {
                b's' => {
                    if let Some(p) = prec {
                        val.chars().take(p).collect()
                    } else {
                        val.to_string()
                    }
                }
                b'c' => val
                    .chars()
                    .next()
                    .map_or_else(String::new, |c| c.to_string()),
                b'd' | b'i' => {
                    let n = val.trim().parse::<i64>().unwrap_or(0);
                    if plus && n >= 0 {
                        format!("+{n}")
                    } else {
                        n.to_string()
                    }
                }
                b'u' => val.trim().parse::<u64>().unwrap_or(0).to_string(),
                b'x' => format!("{:x}", val.trim().parse::<u64>().unwrap_or(0)),
                b'X' => format!("{:X}", val.trim().parse::<u64>().unwrap_or(0)),
                b'o' => format!("{:o}", val.trim().parse::<u64>().unwrap_or(0)),
                b'f' | b'F' => {
                    let f = val.trim().parse::<f64>().unwrap_or(0.0);
                    let p = prec.unwrap_or(6);
                    format!("{f:.p$}")
                }
                _ => val.to_string(),
            };
            let len = formatted.chars().count();
            if width > len {
                let pad = width - len;
                if left {
                    out.push_str(&formatted);
                    for _ in 0..pad {
                        out.push(' ');
                    }
                } else if zero && !matches!(spec, b's' | b'c') {
                    if let Some(rest) = formatted.strip_prefix('-') {
                        out.push('-');
                        for _ in 0..pad {
                            out.push('0');
                        }
                        out.push_str(rest);
                    } else {
                        for _ in 0..pad {
                            out.push('0');
                        }
                        out.push_str(&formatted);
                    }
                } else {
                    for _ in 0..pad {
                        out.push(' ');
                    }
                    out.push_str(&formatted);
                }
            } else {
                out.push_str(&formatted);
            }
            continue;
        }
        let ch = fmt[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn run_printf(args: &[String]) -> i64 {
    if args.is_empty() {
        let _ = writeln!(io::stderr(), "usage: printf FORMAT [ARGUMENT...]");
        return 1;
    }
    let fmt = &args[0];
    let vals = &args[1..];
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut idx = 0usize;
    loop {
        let before = idx;
        let chunk = format_printf_once(fmt, vals, &mut idx);
        let _ = out.write_all(chunk.as_bytes());
        if idx >= vals.len() || idx == before {
            break;
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 7. `sed` — Focused Drop-In Stream Editor (`s///`, `/pat/d`, `/pat/p`, `N,Mp`, `y///`, `-n`, `-e`, `-i`)
// ============================================================================

#[derive(Clone)]
enum SedAddr {
    Any,
    Line(usize),
    LastLine,
    Range(usize, usize),
    Pattern(String),
}

#[derive(Clone)]
enum SedCmd {
    Subst {
        addr: SedAddr,
        pat: String,
        rep: String,
        global: bool,
        ignore_case: bool,
        print: bool,
    },
    Delete(SedAddr),
    Print(SedAddr),
    Quit(SedAddr),
    Translit {
        addr: SedAddr,
        src: Vec<char>,
        dst: Vec<char>,
    },
}

fn split_delimited(s: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(nxt) = chars.next() {
                if nxt == delim {
                    cur.push(delim);
                } else if nxt == 'n' {
                    cur.push('\n');
                } else if nxt == 't' {
                    cur.push('\t');
                } else {
                    cur.push('\\');
                    cur.push(nxt);
                }
            }
        } else if c == delim {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    parts.push(cur);
    parts
}

fn parse_sed_script(script: &str) -> Result<Vec<SedCmd>, String> {
    let mut cmds = Vec::new();
    for raw_stmt in script.split([';', '\n']) {
        let mut s = raw_stmt.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        // Parse optional address
        let addr = if let Some(rest) = s.strip_prefix('$') {
            s = rest.trim_start();
            SedAddr::LastLine
        } else if let Some(rest) = s.strip_prefix('/') {
            let Some(end) = rest.find('/') else {
                return Err(format!("unterminated /pattern/ in `{raw_stmt}`"));
            };
            let pat = rest[..end].to_string();
            s = rest[end + 1..].trim_start();
            SedAddr::Pattern(pat)
        } else if s.as_bytes()[0].is_ascii_digit() {
            let n1_end = s.bytes().take_while(u8::is_ascii_digit).count();
            let n1 = s[..n1_end].parse::<usize>().unwrap_or(1);
            s = &s[n1_end..];
            if let Some(after_comma) = s.strip_prefix(',') {
                let n2_end = after_comma.bytes().take_while(u8::is_ascii_digit).count();
                let n2 = if let Some(rest_dollar) = after_comma.strip_prefix('$') {
                    s = rest_dollar.trim_start();
                    usize::MAX
                } else {
                    let v = after_comma[..n2_end].parse::<usize>().unwrap_or(n1);
                    s = after_comma[n2_end..].trim_start();
                    v
                };
                SedAddr::Range(n1, n2)
            } else {
                s = s.trim_start();
                SedAddr::Line(n1)
            }
        } else {
            SedAddr::Any
        };

        if let Some(rest) = s.strip_prefix('s') {
            let Some(delim) = rest.chars().next() else {
                return Err("missing delimiter after s".to_string());
            };
            let parts = split_delimited(&rest[delim.len_utf8()..], delim);
            if parts.len() < 2 {
                return Err(format!("malformed s command `{raw_stmt}`"));
            }
            let flags = parts.get(2).map_or("", String::as_str);
            cmds.push(SedCmd::Subst {
                addr,
                pat: parts[0].clone(),
                rep: parts[1].clone(),
                global: flags.contains('g'),
                ignore_case: flags.contains('i') || flags.contains('I'),
                print: flags.contains('p'),
            });
        } else if let Some(rest) = s.strip_prefix('y') {
            let Some(delim) = rest.chars().next() else {
                return Err("missing delimiter after y".to_string());
            };
            let parts = split_delimited(&rest[delim.len_utf8()..], delim);
            if parts.len() < 2 {
                return Err(format!("malformed y command `{raw_stmt}`"));
            }
            cmds.push(SedCmd::Translit {
                addr,
                src: parts[0].chars().collect(),
                dst: parts[1].chars().collect(),
            });
        } else if s == "d" {
            cmds.push(SedCmd::Delete(addr));
        } else if s == "p" {
            cmds.push(SedCmd::Print(addr));
        } else if s == "q" {
            cmds.push(SedCmd::Quit(addr));
        } else {
            return Err(format!("unsupported sed command `{raw_stmt}`"));
        }
    }
    Ok(cmds)
}

fn sed_addr_matches(addr: &SedAddr, line_no: usize, is_last: bool, line: &str) -> bool {
    match addr {
        SedAddr::Any => true,
        SedAddr::Line(n) => line_no == *n,
        SedAddr::LastLine => is_last,
        SedAddr::Range(a, b) => line_no >= *a && line_no <= *b,
        SedAddr::Pattern(pat) => sed_match_str(line, pat, false),
    }
}

fn sed_match_str(line: &str, pat: &str, ci: bool) -> bool {
    let h = if ci {
        line.to_ascii_lowercase()
    } else {
        line.to_string()
    };
    let p = if ci {
        pat.to_ascii_lowercase()
    } else {
        pat.to_string()
    };
    let start = p.starts_with('^');
    let end = p.ends_with('$');
    let core = p.trim_start_matches('^').trim_end_matches('$');
    match (start, end) {
        (true, true) => h == core,
        (true, false) => h.starts_with(core),
        (false, true) => h.ends_with(core),
        (false, false) => h.contains(core),
    }
}

fn sed_subst_line(line: &str, pat: &str, rep: &str, global: bool, ci: bool) -> (String, bool) {
    if pat == "^" {
        return (format!("{rep}{line}"), true);
    }
    if pat == "$" {
        return (format!("{line}{rep}"), true);
    }
    let anchored_start = pat.starts_with('^');
    let anchored_end = pat.ends_with('$');
    let core = pat.trim_start_matches('^').trim_end_matches('$');
    if core.is_empty() {
        return (line.to_string(), false);
    }

    let expand_rep = |matched: &str| rep.replace('&', matched);

    if anchored_start && anchored_end {
        let eq = if ci {
            line.eq_ignore_ascii_case(core)
        } else {
            line == core
        };
        return if eq {
            (expand_rep(line), true)
        } else {
            (line.to_string(), false)
        };
    }
    if anchored_start {
        let matched = if ci {
            line.len() >= core.len()
                && line.is_char_boundary(core.len())
                && line[..core.len()].eq_ignore_ascii_case(core)
        } else {
            line.starts_with(core)
        };
        return if matched {
            let m = &line[..core.len()];
            (format!("{}{}", expand_rep(m), &line[core.len()..]), true)
        } else {
            (line.to_string(), false)
        };
    }
    if anchored_end {
        let matched = if ci {
            line.len() >= core.len()
                && line.is_char_boundary(line.len() - core.len())
                && line[line.len() - core.len()..].eq_ignore_ascii_case(core)
        } else {
            line.ends_with(core)
        };
        return if matched {
            let split = line.len() - core.len();
            let m = &line[split..];
            (format!("{}{}", &line[..split], expand_rep(m)), true)
        } else {
            (line.to_string(), false)
        };
    }

    if !ci && !anchored_start && !anchored_end && !rep.contains('&') {
        if !line.contains(core) {
            return (line.to_string(), false);
        }
        return if global {
            (line.replace(core, rep), true)
        } else {
            (line.replacen(core, rep, 1), true)
        };
    }

    let hay_search = if ci {
        line.to_ascii_lowercase()
    } else {
        line.to_string()
    };
    let needle = if ci {
        core.to_ascii_lowercase()
    } else {
        core.to_string()
    };
    let mut out = String::with_capacity(line.len());
    let mut pos = 0usize;
    let mut changed = false;
    while pos <= hay_search.len() {
        if let Some(rel) = hay_search[pos..].find(&needle) {
            let hit = pos + rel;
            out.push_str(&line[pos..hit]);
            out.push_str(&expand_rep(&line[hit..hit + core.len()]));
            pos = hit + core.len();
            changed = true;
            if !global {
                break;
            }
        } else {
            break;
        }
    }
    out.push_str(&line[pos..]);
    (out, changed)
}

pub fn run_sed(args: &[String]) -> i64 {
    let mut quiet = false;
    let mut in_place = false;
    let mut scripts: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-n" || a == "--quiet" || a == "--silent" {
            quiet = true;
        } else if a == "-i" || a.starts_with("-i") {
            in_place = true;
        } else if a == "-E" || a == "-r" {
            // accepted
        } else if a == "-e" && i + 1 < args.len() {
            i += 1;
            scripts.push(args[i].clone());
        } else if scripts.is_empty() && !a.starts_with('-') {
            scripts.push(a.clone());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    if scripts.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "usage: sed [-n] [-i] [-e SCRIPT] SCRIPT [FILE...]"
        );
        return 1;
    }
    let full_script = scripts.join("\n");
    let cmds = match parse_sed_script(&full_script) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(io::stderr(), "sed: {e}");
            return 1;
        }
    };
    if files.is_empty() {
        files.push("-".to_string());
    }

    let process_text = |text: &str| -> String {
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let mut res = String::with_capacity(text.len());
        for (idx, raw_line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let is_last = line_no == total;
            let mut cur = (*raw_line).to_string();
            let mut deleted = false;
            let mut quit = false;
            for cmd in &cmds {
                match cmd {
                    SedCmd::Subst {
                        addr,
                        pat,
                        rep,
                        global,
                        ignore_case,
                        print,
                    } => {
                        if sed_addr_matches(addr, line_no, is_last, &cur) {
                            let (next, changed) =
                                sed_subst_line(&cur, pat, rep, *global, *ignore_case);
                            cur = next;
                            if changed && *print {
                                res.push_str(&cur);
                                res.push('\n');
                            }
                        }
                    }
                    SedCmd::Delete(addr) => {
                        if sed_addr_matches(addr, line_no, is_last, &cur) {
                            deleted = true;
                            break;
                        }
                    }
                    SedCmd::Print(addr) => {
                        if sed_addr_matches(addr, line_no, is_last, &cur) {
                            res.push_str(&cur);
                            res.push('\n');
                        }
                    }
                    SedCmd::Quit(addr) => {
                        if sed_addr_matches(addr, line_no, is_last, &cur) {
                            quit = true;
                            break;
                        }
                    }
                    SedCmd::Translit { addr, src, dst } => {
                        if sed_addr_matches(addr, line_no, is_last, &cur) {
                            let mut mapped = String::with_capacity(cur.len());
                            for ch in cur.chars() {
                                if let Some(pos) = src.iter().position(|&c| c == ch)
                                    && let Some(&rep_c) = dst.get(pos)
                                {
                                    mapped.push(rep_c);
                                    continue;
                                }
                                mapped.push(ch);
                            }
                            cur = mapped;
                        }
                    }
                }
            }
            if !deleted && !quiet {
                res.push_str(&cur);
                res.push('\n');
            }
            if quit {
                break;
            }
        }
        res
    };

    if in_place {
        for f in &files {
            if f == "-" {
                continue;
            }
            let Ok(raw) = fs::read_to_string(f) else {
                let _ = writeln!(io::stderr(), "sed: cannot read {f}");
                return 1;
            };
            let out_txt = process_text(&raw);
            if fs::write(f, out_txt).is_err() {
                return 1;
            }
        }
        return 0;
    }

    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    for f in &files {
        let Ok(raw) = read_input_bytes(f) else {
            let _ = writeln!(io::stderr(), "sed: cannot open {f}");
            return 1;
        };
        let txt = String::from_utf8_lossy(&raw);
        let rendered = process_text(&txt);
        let _ = out.write_all(rendered.as_bytes());
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 8. `awk` — Focused Drop-In AWK Engine (`-F`, `-v`, BEGIN/END, patterns, $0..$N, NR/NF, arrays)
// ============================================================================

#[derive(Clone, Default)]
struct AwkVal {
    s: String,
    n: f64,
    is_num: bool,
}

impl AwkVal {
    fn from_num(n: f64) -> Self {
        let s = if n.fract() == 0.0 && n.abs() < 1e15 {
            format!("{n:.0}")
        } else {
            format!("{n}")
        };
        Self { s, n, is_num: true }
    }

    fn from_str(s: String) -> Self {
        let n = s.trim().parse::<f64>().unwrap_or(0.0);
        Self {
            s,
            n,
            is_num: false,
        }
    }

    fn as_num(&self) -> f64 {
        if self.is_num {
            self.n
        } else {
            self.s.trim().parse::<f64>().unwrap_or(0.0)
        }
    }

    fn truthy(&self) -> bool {
        if self.is_num {
            self.n != 0.0
        } else {
            !self.s.is_empty() && self.s != "0"
        }
    }
}

struct AwkState {
    vars: HashMap<String, AwkVal>,
    arrays: HashMap<String, BTreeMap<String, AwkVal>>,
    fs: String,
    ofs: String,
    nr: usize,
    fields: Vec<String>,
    line: String,
}

impl AwkState {
    fn field(&self, idx: usize) -> AwkVal {
        if idx == 0 {
            AwkVal::from_str(self.line.clone())
        } else {
            AwkVal::from_str(self.fields.get(idx - 1).cloned().unwrap_or_default())
        }
    }

    fn get_var(&self, name: &str) -> AwkVal {
        match name {
            "NR" => AwkVal::from_num(self.nr as f64),
            "NF" => AwkVal::from_num(self.fields.len() as f64),
            "FS" => AwkVal::from_str(self.fs.clone()),
            "OFS" => AwkVal::from_str(self.ofs.clone()),
            _ => self.vars.get(name).cloned().unwrap_or_default(),
        }
    }

    fn eval_expr(&self, raw: &str) -> AwkVal {
        let s = raw.trim();
        if s.is_empty() {
            return AwkVal::default();
        }
        // Quoted string literal
        if s.starts_with('"')
            && s.ends_with('"')
            && s.len() >= 2
            && !s[1..s.len() - 1].contains('"')
        {
            return AwkVal::from_str(
                s[1..s.len() - 1]
                    .replace("\\n", "\n")
                    .replace("\\t", "\t")
                    .replace("\\\"", "\""),
            );
        }
        // Comparison operators (lowest precedence here)
        for op in ["==", "!=", ">=", "<=", ">", "<"] {
            if let Some(pos) = find_top_level(s, op) {
                let l = self.eval_expr(&s[..pos]);
                let r = self.eval_expr(&s[pos + op.len()..]);
                let both_num = (l.is_num || l.s.trim().parse::<f64>().is_ok())
                    && (r.is_num || r.s.trim().parse::<f64>().is_ok())
                    && !l.s.is_empty()
                    && !r.s.is_empty();
                let res = if both_num {
                    let (a, b) = (l.as_num(), r.as_num());
                    match op {
                        "==" => a == b,
                        "!=" => a != b,
                        ">=" => a >= b,
                        "<=" => a <= b,
                        ">" => a > b,
                        _ => a < b,
                    }
                } else {
                    match op {
                        "==" => l.s == r.s,
                        "!=" => l.s != r.s,
                        ">=" => l.s >= r.s,
                        "<=" => l.s <= r.s,
                        ">" => l.s > r.s,
                        _ => l.s < r.s,
                    }
                };
                return AwkVal::from_num(if res { 1.0 } else { 0.0 });
            }
        }
        // Additive + / -
        if let Some((pos, op)) = find_top_level_last(s, &['+', '-'])
            && pos > 0
        {
            let l = self.eval_expr(&s[..pos]).as_num();
            let r = self.eval_expr(&s[pos + 1..]).as_num();
            return AwkVal::from_num(if op == '+' { l + r } else { l - r });
        }
        // Multiplicative * / %
        if let Some((pos, op)) = find_top_level_last(s, &['*', '/', '%'])
            && pos > 0
        {
            let l = self.eval_expr(&s[..pos]).as_num();
            let r = self.eval_expr(&s[pos + 1..]).as_num();
            let v = match op {
                '*' => l * r,
                '/' => {
                    if r == 0.0 {
                        0.0
                    } else {
                        l / r
                    }
                }
                _ => {
                    if r == 0.0 {
                        0.0
                    } else {
                        l % r
                    }
                }
            };
            return AwkVal::from_num(v);
        }
        // Parentheses
        if s.starts_with('(') && s.ends_with(')') {
            return self.eval_expr(&s[1..s.len() - 1]);
        }
        // Builtin calls: length(...), tolower(...), toupper(...), substr(s, i[, n])
        if let Some(lp) = s.find('(')
            && s.ends_with(')')
        {
            let fname = s[..lp].trim();
            let inner = &s[lp + 1..s.len() - 1];
            let args = split_top_level(inner, ',');
            match fname {
                "length" => {
                    let target = if args.is_empty() || inner.trim().is_empty() {
                        self.line.clone()
                    } else {
                        self.eval_expr(&args[0]).s
                    };
                    return AwkVal::from_num(target.chars().count() as f64);
                }
                "tolower" if !args.is_empty() => {
                    return AwkVal::from_str(self.eval_expr(&args[0]).s.to_ascii_lowercase());
                }
                "toupper" if !args.is_empty() => {
                    return AwkVal::from_str(self.eval_expr(&args[0]).s.to_ascii_uppercase());
                }
                "substr" if args.len() >= 2 => {
                    let st = self.eval_expr(&args[0]).s;
                    let start = (self.eval_expr(&args[1]).as_num() as usize).saturating_sub(1);
                    let chars: Vec<char> = st.chars().collect();
                    let sub: String = if args.len() >= 3 {
                        let len = self.eval_expr(&args[2]).as_num().max(0.0) as usize;
                        chars.into_iter().skip(start).take(len).collect()
                    } else {
                        chars.into_iter().skip(start).collect()
                    };
                    return AwkVal::from_str(sub);
                }
                _ => {}
            }
        }
        // Field reference `$0`, `$1`, `$NF`
        if let Some(rest) = s.strip_prefix('$') {
            let idx = self.eval_expr(rest).as_num().max(0.0) as usize;
            return self.field(idx);
        }
        // Array subscript `arr[k]`
        if let Some(lb) = s.find('[')
            && s.ends_with(']')
        {
            let aname = s[..lb].trim();
            let key = self.eval_expr(&s[lb + 1..s.len() - 1]).s;
            return self
                .arrays
                .get(aname)
                .and_then(|m| m.get(&key))
                .cloned()
                .unwrap_or_default();
        }
        // Numeric literal
        if let Ok(n) = s.parse::<f64>() {
            return AwkVal::from_num(n);
        }
        // Variable
        self.get_var(s)
    }

    fn exec_block(&mut self, block: &str, out: &mut impl Write) {
        for raw_stmt in split_top_level(block, ';') {
            let stmt = raw_stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            if let Some(rest) = stmt.strip_prefix("print")
                && (rest.is_empty()
                    || rest.starts_with(' ')
                    || rest.starts_with('\t')
                    || rest.starts_with('$')
                    || rest.starts_with('"')
                    || rest.starts_with('('))
            {
                let args_s = rest.trim();
                if args_s.is_empty() {
                    let _ = writeln!(out, "{}", self.line);
                } else {
                    let parts: Vec<String> = split_top_level(args_s, ',')
                        .into_iter()
                        .map(|a| self.eval_expr(&a).s)
                        .collect();
                    let _ = writeln!(out, "{}", parts.join(&self.ofs));
                }
            } else if let Some(rest) = stmt.strip_prefix("printf")
                && (rest.starts_with(' ') || rest.starts_with('\t') || rest.starts_with('('))
            {
                let parts = split_top_level(rest.trim(), ',');
                if !parts.is_empty() {
                    let fmt = self.eval_expr(&parts[0]).s;
                    let vals: Vec<String> =
                        parts[1..].iter().map(|a| self.eval_expr(a).s).collect();
                    let mut idx = 0usize;
                    let rendered = format_printf_once(&fmt, &vals, &mut idx);
                    let _ = out.write_all(rendered.as_bytes());
                }
            } else if let Some(target) = stmt.strip_suffix("++") {
                self.bump_lvalue(target.trim(), 1.0);
            } else if let Some(target) = stmt.strip_suffix("--") {
                self.bump_lvalue(target.trim(), -1.0);
            } else if let Some(pos) = find_top_level(stmt, "+=") {
                let lhs = stmt[..pos].trim();
                let rhs = self.eval_expr(&stmt[pos + 2..]).as_num();
                self.bump_lvalue(lhs, rhs);
            } else if let Some(pos) = find_top_level(stmt, "-=") {
                let lhs = stmt[..pos].trim();
                let rhs = self.eval_expr(&stmt[pos + 2..]).as_num();
                self.bump_lvalue(lhs, -rhs);
            } else if let Some(pos) = find_top_level(stmt, "=")
                && !stmt[..pos].ends_with(['=', '!', '<', '>'])
                && !stmt[pos + 1..].starts_with('=')
            {
                let lhs = stmt[..pos].trim();
                let val = self.eval_expr(&stmt[pos + 1..]);
                self.set_lvalue(lhs, val);
            }
        }
    }

    fn set_lvalue(&mut self, lhs: &str, val: AwkVal) {
        if lhs == "FS" {
            self.fs = val.s;
            return;
        }
        if lhs == "OFS" {
            self.ofs = val.s;
            return;
        }
        if let Some(lb) = lhs.find('[')
            && lhs.ends_with(']')
        {
            let aname = lhs[..lb].trim().to_string();
            let key = self.eval_expr(&lhs[lb + 1..lhs.len() - 1]).s;
            self.arrays.entry(aname).or_default().insert(key, val);
            return;
        }
        self.vars.insert(lhs.to_string(), val);
    }

    fn bump_lvalue(&mut self, lhs: &str, delta: f64) {
        let cur = self.eval_expr(lhs).as_num();
        self.set_lvalue(lhs, AwkVal::from_num(cur + delta));
    }
}

fn find_top_level(s: &str, pat: &str) -> Option<usize> {
    let b = s.as_bytes();
    let pb = pat.as_bytes();
    let mut depth = 0usize;
    let mut in_q = false;
    let mut i = 0usize;
    while i + pb.len() <= b.len() {
        let c = b[i];
        if in_q {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_q = false;
            }
        } else {
            match c {
                b'"' => in_q = true,
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                _ if depth == 0 && &b[i..i + pb.len()] == pb => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_top_level_last(s: &str, ops: &[char]) -> Option<(usize, char)> {
    let b = s.as_bytes();
    let mut depth = 0usize;
    let mut in_q = false;
    let mut found = None;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if in_q {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_q = false;
            }
        } else {
            match c {
                b'"' => in_q = true,
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                _ if depth == 0 && ops.contains(&(c as char)) => {
                    found = Some((i, c as char));
                }
                _ => {}
            }
        }
        i += 1;
    }
    found
}

fn split_top_level(s: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_q = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if in_q {
            cur.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else if c == '"' {
                in_q = false;
            }
        } else if c == '"' {
            in_q = true;
            cur.push(c);
        } else if c == '(' || c == '[' {
            depth += 1;
            cur.push(c);
        } else if c == ')' || c == ']' {
            depth = depth.saturating_sub(1);
            cur.push(c);
        } else if depth == 0 && c == delim {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

enum AwkRuleKind {
    Begin,
    End,
    Always,
    Regex(String),
    Expr(String),
}

fn parse_awk_program(prog: &str) -> Vec<(AwkRuleKind, String)> {
    let mut rules = Vec::new();
    let b = prog.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let pat_start = i;
        let mut in_q = false;
        while i < b.len() {
            let c = b[i];
            if in_q {
                if c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == b'"' {
                    in_q = false;
                }
            } else if c == b'"' {
                in_q = true;
            } else if c == b'{' || c == b'\n' {
                break;
            }
            i += 1;
        }
        let pat_end = i.min(b.len());
        let pat = prog[pat_start..pat_end].trim();
        let action = if i < b.len() && b[i] == b'{' {
            i += 1;
            let act_start = i;
            let mut depth = 1usize;
            let mut aq = false;
            while i < b.len() && depth > 0 {
                let c = b[i];
                if aq {
                    if c == b'\\' {
                        i = (i + 2).min(b.len());
                        continue;
                    }
                    if c == b'"' {
                        aq = false;
                    }
                } else {
                    match c {
                        b'"' => aq = true,
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                }
                i += 1;
            }
            let act_end = if depth == 0 {
                i.saturating_sub(1).min(b.len())
            } else {
                b.len()
            };
            prog[act_start..act_end.max(act_start)].trim().to_string()
        } else {
            "print $0".to_string()
        };

        let kind = if pat.is_empty() {
            AwkRuleKind::Always
        } else if pat == "BEGIN" {
            AwkRuleKind::Begin
        } else if pat == "END" {
            AwkRuleKind::End
        } else if pat.starts_with('/') && pat.ends_with('/') && pat.len() >= 2 {
            AwkRuleKind::Regex(pat[1..pat.len() - 1].to_string())
        } else {
            AwkRuleKind::Expr(pat.to_string())
        };
        rules.push((kind, action));
    }
    rules
}

pub fn run_awk(args: &[String]) -> i64 {
    let mut fs_str = String::from(" ");
    let mut vars: HashMap<String, AwkVal> = HashMap::new();
    let mut prog: Option<String> = None;
    let mut files: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-F" && i + 1 < args.len() {
            i += 1;
            fs_str = args[i].clone();
        } else if let Some(rest) = a.strip_prefix("-F") {
            fs_str = rest.to_string();
        } else if a == "-v" && i + 1 < args.len() {
            i += 1;
            if let Some((k, v)) = args[i].split_once('=') {
                vars.insert(k.to_string(), AwkVal::from_str(v.to_string()));
            }
        } else if prog.is_none() {
            prog = Some(a.clone());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }
    let Some(program) = prog else {
        let _ = writeln!(
            io::stderr(),
            "usage: awk [-F SEP] [-v K=V] 'PROGRAM' [FILE...]"
        );
        return 2;
    };
    let rules = parse_awk_program(&program);
    let has_non_begin = rules.iter().any(|(k, _)| !matches!(k, AwkRuleKind::Begin));
    if files.is_empty() && has_non_begin {
        files.push("-".to_string());
    }

    let mut state = AwkState {
        vars,
        arrays: HashMap::new(),
        fs: fs_str,
        ofs: String::from(" "),
        nr: 0,
        fields: Vec::new(),
        line: String::new(),
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };

    for (kind, act) in &rules {
        if matches!(kind, AwkRuleKind::Begin) {
            state.exec_block(act, &mut *out);
        }
    }

    for f in &files {
        let Ok(raw) = read_input_bytes(f) else {
            let _ = writeln!(io::stderr(), "awk: cannot open {f}");
            return 1;
        };
        let txt = String::from_utf8_lossy(&raw);
        for line in txt.lines() {
            state.nr += 1;
            state.line = line.to_string();
            state.fields = if state.fs == " " {
                line.split_whitespace().map(str::to_string).collect()
            } else {
                line.split(&state.fs).map(str::to_string).collect()
            };
            for (kind, act) in &rules {
                let run = match kind {
                    AwkRuleKind::Always => true,
                    AwkRuleKind::Regex(pat) => sed_match_str(&state.line, pat, false),
                    AwkRuleKind::Expr(expr) => state.eval_expr(expr).truthy(),
                    AwkRuleKind::Begin | AwkRuleKind::End => false,
                };
                if run {
                    state.exec_block(act, &mut *out);
                }
            }
        }
    }

    for (kind, act) in &rules {
        if matches!(kind, AwkRuleKind::End) {
            state.exec_block(act, &mut *out);
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 9. `uuid` — RFC 9562 UUIDv4 (random) & UUIDv7 (time-ordered)
// ============================================================================

fn fill_random_bytes(dst: &mut [u8]) {
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(dst).is_ok()
    {
        return;
    }
    let mut s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x9e37_79b9_7f4a_7c15, |d| d.as_nanos() as u64)
        ^ u64::from(std::process::id()).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    for b in dst {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        *b = (s.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 24) as u8;
    }
}

pub fn generate_uuid(v7: bool, upper: bool) -> String {
    let mut bytes = [0u8; 16];
    fill_random_bytes(&mut bytes);
    if v7 {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u64, |d| d.as_millis() as u64);
        bytes[0] = ((ms >> 40) & 0xff) as u8;
        bytes[1] = ((ms >> 32) & 0xff) as u8;
        bytes[2] = ((ms >> 24) & 0xff) as u8;
        bytes[3] = ((ms >> 16) & 0xff) as u8;
        bytes[4] = ((ms >> 8) & 0xff) as u8;
        bytes[5] = (ms & 0xff) as u8;
        bytes[6] = (bytes[6] & 0x0f) | 0x70; // version 7
    } else {
        bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    }
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC variant 10xx

    let s = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    );
    if upper { s.to_ascii_uppercase() } else { s }
}

pub fn run_uuid(args: &[String]) -> i64 {
    let mut v7 = false;
    let mut upper = false;
    let mut count = 1usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-7" | "--v7" => v7 = true,
            "-4" | "--v4" => v7 = false,
            "-u" | "--upper" => upper = true,
            "-n" if i + 1 < args.len() => {
                i += 1;
                count = args[i].parse::<usize>().unwrap_or(1).max(1);
            }
            _ => {}
        }
        i += 1;
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    for _ in 0..count {
        let _ = writeln!(out, "{}", generate_uuid(v7, upper));
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 10. `jwt` — Decode JWT Header & Payload + Expiry Countdown
// ============================================================================

pub fn run_jwt(args: &[String]) -> i64 {
    let token = if let Some(tok) = args.iter().find(|a| !a.starts_with('-')) {
        tok.trim().to_string()
    } else {
        let mut s = String::new();
        let _ = io::stdin().lock().read_to_string(&mut s);
        s.trim().to_string()
    };
    let token = token.strip_prefix("Bearer ").unwrap_or(&token).trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        let _ = writeln!(
            io::stderr(),
            "jwt: invalid JWT (expected header.payload[.sig])"
        );
        return 1;
    }
    let decode_part = |p: &str| -> Result<String, String> {
        let std_b64 = p.replace('-', "+").replace('_', "/");
        let raw = base64_decode(std_b64.as_bytes(), true).map_err(str::to_string)?;
        Ok(String::from_utf8_lossy(&raw).into_owned())
    };
    let Ok(hdr_str) = decode_part(parts[0]) else {
        let _ = writeln!(io::stderr(), "jwt: failed to decode base64url header");
        return 1;
    };
    let Ok(pay_str) = decode_part(parts[1]) else {
        let _ = writeln!(io::stderr(), "jwt: failed to decode base64url payload");
        return 1;
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let _ = writeln!(out, "Header:\n  {hdr_str}");
    let _ = writeln!(out, "Payload:\n  {pay_str}");
    if let Ok(crate::toolbox_jq::JVal::Obj(pairs)) = parse_json_str(&pay_str)
        && let Some((_, exp_v)) = pairs.iter().find(|(k, _)| k == "exp")
    {
        let exp = match exp_v {
            crate::toolbox_jq::JVal::Int(n) => Some(*n),
            crate::toolbox_jq::JVal::Float(f) => Some(*f as i64),
            _ => None,
        };
        if let Some(exp_ts) = exp {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0i64, |d| d.as_secs() as i64);
            let diff = i128::from(exp_ts) - i128::from(now);
            if diff >= 0 {
                let _ = writeln!(out, "Status: VALID (expires in {diff}s)");
            } else {
                let _ = writeln!(out, "Status: EXPIRED ({}s ago)", -diff);
            }
        }
    }
    let _ = out.flush();
    0
}

// ============================================================================
// 11. `serve` — Zero-Dep Instant Static HTTP/1.1 File Server
// ============================================================================

fn mime_for_ext(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "xml" => "application/xml; charset=utf-8",
        "wasm" => "application/wasm",
        "txt" | "md" | "tek" | "rs" | "toml" | "yaml" | "yml" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn html_escape_serve(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn handle_serve_conn(mut stream: TcpStream, canon_root: &Path) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(15)));
    let mut req_buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut req_buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&req_buf[..n]);
    let mut first_line_parts = req.lines().next().unwrap_or("").split_whitespace();
    let method = first_line_parts.next().unwrap_or("");
    if !matches!(method, "GET" | "HEAD") {
        let body = "405 Method Not Allowed\n";
        let resp = format!(
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }
    let raw_path = first_line_parts.next().unwrap_or("/");
    let clean_url_raw = raw_path.split('?').next().unwrap_or("/");
    let clean_url_norm = format!("/{}", clean_url_raw.trim_start_matches('/'));
    let clean_url = clean_url_norm.as_str();
    let mut rel = std::path::PathBuf::new();
    for seg in clean_url.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if seg == ".." || seg.contains('\0') || seg.contains('\\') {
            let body = "403 Forbidden\n";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        }
        rel.push(seg);
    }
    // Strictly confine resolved path beneath `canon_root` (blocks both `..` and symlink escapes!)
    let Ok(mut target) = crate::linux_sys::resolve_beneath(canon_root, &rel) else {
        let body = "403 Forbidden\n";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    };
    if target.is_dir() {
        let index = target.join("index.html");
        if index.is_file() && fs::canonicalize(&index).is_ok_and(|ci| ci.starts_with(canon_root)) {
            target = index;
        } else {
            let esc_url = html_escape_serve(clean_url);
            let mut html = format!("<!doctype html><html><body><h1>Index of {esc_url}</h1><ul>");
            if let Ok(rd) = fs::read_dir(&target) {
                let mut names: Vec<String> = rd
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                for name in names {
                    let esc_name = html_escape_serve(&name);
                    let href = if clean_url.ends_with('/') {
                        format!("{esc_url}{esc_name}")
                    } else {
                        format!("{esc_url}/{esc_name}")
                    };
                    html.push_str(&format!("<li><a href=\"{href}\">{esc_name}</a></li>"));
                }
            }
            html.push_str("</ul></body></html>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        }
    }
    // Clean-URL fallback (VitePress / SSG `cleanUrls: true`): `/foo` -> `/foo.html`
    if !target.exists()
        && let Some(fname) = rel.file_name().and_then(|s| s.to_str())
        && !fname.contains('.')
    {
        let mut html_rel = rel.clone();
        html_rel.set_file_name(format!("{fname}.html"));
        if let Ok(cand) = crate::linux_sys::resolve_beneath(canon_root, &html_rel)
            && cand.is_file()
        {
            target = cand;
        }
    }
    match File::open(&target).and_then(|f| {
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not a regular file",
            ));
        }
        Ok((meta.len(), f))
    }) {
        Ok((len, mut file)) => {
            let ext = target.extension().and_then(|e| e.to_str()).unwrap_or("");
            let mime = mime_for_ext(ext);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {len}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(hdr.as_bytes());
            if method == "GET" {
                let _ = io::copy(&mut file, &mut stream);
            }
        }
        Err(_) => {
            let custom_404 = canon_root.join("404.html");
            if custom_404.is_file()
                && fs::canonicalize(&custom_404).is_ok_and(|c| c.starts_with(canon_root))
                && let Ok(bytes) = fs::read(&custom_404)
            {
                let hdr = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&bytes);
                return;
            }
            let body = "404 Not Found\n";
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    }
}

pub fn run_serve(args: &[String]) -> i64 {
    let mut dir = String::from(".");
    let mut addr = String::from("127.0.0.1");
    let mut port: u16 = 8080;
    let mut max_reqs: Option<usize> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if (a == "-p" || a == "--port") && i + 1 < args.len() {
            i += 1;
            port = args[i].parse().unwrap_or(8080);
        } else if (a == "-l" || a == "--listen") && i + 1 < args.len() {
            i += 1;
            addr = args[i].clone();
        } else if (a == "-n" || a == "--max-requests") && i + 1 < args.len() {
            i += 1;
            max_reqs = args[i].parse().ok();
        } else if !a.starts_with('-') {
            dir = a.clone();
        }
        i += 1;
    }
    let bind = format!("{addr}:{port}");
    let Ok(listener) = TcpListener::bind(&bind) else {
        let _ = writeln!(io::stderr(), "serve: failed to bind {bind}");
        return 1;
    };
    let _ = writeln!(
        io::stderr(),
        "tekbox serve: serving `{dir}` on http://{bind}"
    );
    let canon_root = fs::canonicalize(&dir).unwrap_or_else(|_| Path::new(&dir).to_path_buf());
    let mut served = 0usize;
    for stream in listener.incoming().flatten() {
        let r = canon_root.clone();
        if max_reqs.is_some() {
            handle_serve_conn(stream, &r);
        } else {
            let _ = std::thread::spawn(move || handle_serve_conn(stream, &r));
        }
        served += 1;
        if let Some(limit) = max_reqs
            && served >= limit
        {
            break;
        }
    }
    0
}

// ============================================================================
// 12. `b3sum` — Pure-Rust Zero-Dep Official BLAKE3 Implementation + Parallel Multi-File
// ============================================================================

const B3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

#[inline]
fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn b3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(state, 0, 4, 8, 12, m[0], m[1]);
    b3_g(state, 1, 5, 9, 13, m[2], m[3]);
    b3_g(state, 2, 6, 10, 14, m[4], m[5]);
    b3_g(state, 3, 7, 11, 15, m[6], m[7]);
    b3_g(state, 0, 5, 10, 15, m[8], m[9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7, 8, 13, m[12], m[13]);
    b3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        b3_round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[B3_MSG_PERM[i]];
            }
            m = next;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[inline]
fn words_from_le_bytes(block: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    w
}

struct B3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Output {
    fn chaining_value(&self) -> [u32; 8] {
        let out = b3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&out[..8]);
        cv
    }

    fn root_bytes(&self, out_slice: &mut [u8]) {
        for (ctr, chunk) in out_slice.chunks_mut(64).enumerate() {
            let words = b3_compress(
                &self.input_cv,
                &self.block_words,
                ctr as u64,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, dst) in words.iter().zip(chunk.chunks_mut(4)) {
                let b = word.to_le_bytes();
                dst.copy_from_slice(&b[..dst.len()]);
            }
        }
    }
}

fn b3_chunk_output(chunk: &[u8], chunk_counter: u64) -> B3Output {
    let mut cv = B3_IV;
    if chunk.is_empty() {
        return B3Output {
            input_cv: cv,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: CHUNK_START | CHUNK_END,
        };
    }
    let mut off = 0usize;
    let mut blocks_compressed = 0usize;
    while chunk.len() - off > 64 {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&chunk[off..off + 64]);
        let flags = if blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        };
        let out = b3_compress(&cv, &words_from_le_bytes(&blk), chunk_counter, 64, flags);
        cv.copy_from_slice(&out[..8]);
        off += 64;
        blocks_compressed += 1;
    }
    let rem = &chunk[off..];
    let mut blk = [0u8; 64];
    blk[..rem.len()].copy_from_slice(rem);
    let mut flags = CHUNK_END;
    if blocks_compressed == 0 {
        flags |= CHUNK_START;
    }
    B3Output {
        input_cv: cv,
        block_words: words_from_le_bytes(&blk),
        counter: chunk_counter,
        block_len: rem.len() as u32,
        flags,
    }
}

fn b3_parent_output(left: [u32; 8], right: [u32; 8]) -> B3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..].copy_from_slice(&right);
    B3Output {
        input_cv: B3_IV,
        block_words,
        counter: 0,
        block_len: 64,
        flags: PARENT,
    }
}

#[must_use]
pub fn blake3_bytes_hex(data: &[u8], out_len: usize) -> String {
    let root = if data.len() <= 1024 {
        b3_chunk_output(data, 0)
    } else {
        // Compute all 1 KiB chunk CVs (parallelized for large inputs >= 128 KiB!)
        let num_chunks = data.len().div_ceil(1024);
        let threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(8);
        let cvs: Vec<[u32; 8]> = if data.len() >= 131_072 && threads > 1 {
            let per_t = num_chunks.div_ceil(threads);
            std::thread::scope(|sc| {
                let mut handles = Vec::new();
                for t in 0..threads {
                    let c_start = t * per_t;
                    let c_end = ((t + 1) * per_t).min(num_chunks);
                    if c_start >= c_end {
                        break;
                    }
                    handles.push(sc.spawn(move || {
                        let mut local = Vec::with_capacity(c_end - c_start);
                        for idx in c_start..c_end {
                            let s = idx * 1024;
                            let e = (s + 1024).min(data.len());
                            local.push(b3_chunk_output(&data[s..e], idx as u64).chaining_value());
                        }
                        local
                    }));
                }
                let mut all = Vec::with_capacity(num_chunks);
                for h in handles {
                    all.extend(h.join().unwrap_or_default());
                }
                all
            })
        } else {
            (0..num_chunks)
                .map(|idx| {
                    let s = idx * 1024;
                    let e = (s + 1024).min(data.len());
                    b3_chunk_output(&data[s..e], idx as u64).chaining_value()
                })
                .collect()
        };

        // Standard BLAKE3 left-balanced binary Merkle tree reduction
        let mut stack: Vec<[u32; 8]> = Vec::with_capacity(64);
        for (idx, mut cv) in cvs.into_iter().enumerate() {
            let mut total_chunks = (idx + 1) as u64;
            while (total_chunks & 1) == 0 && idx + 1 < num_chunks {
                if let Some(left) = stack.pop() {
                    cv = b3_parent_output(left, cv).chaining_value();
                }
                total_chunks >>= 1;
            }
            stack.push(cv);
        }
        while stack.len() > 2 {
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            stack.push(b3_parent_output(left, right).chaining_value());
        }
        let right = stack.pop().unwrap();
        let left = stack.pop().unwrap();
        b3_parent_output(left, right)
    };

    let mut digest = vec![0u8; out_len];
    root.root_bytes(&mut digest);
    let mut hex = String::with_capacity(out_len * 2);
    for b in digest {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
    }
    hex
}

fn b3_hash_file(path: &str, out_len: usize) -> io::Result<String> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin().lock().read_to_end(&mut buf)?;
        return Ok(blake3_bytes_hex(&buf, out_len));
    }
    let f = File::open(path)?;
    #[cfg(unix)]
    if let Some(mm) = crate::coreutils_core::MmapBuf::map_file(&f) {
        return Ok(blake3_bytes_hex(mm.as_slice(), out_len));
    }
    let data = fs::read(path)?;
    Ok(blake3_bytes_hex(&data, out_len))
}

pub fn run_b3sum(args: &[String]) -> i64 {
    let mut check = false;
    let mut out_len = 32usize;
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-c" || a == "--check" {
            check = true;
        } else if (a == "-l" || a == "--length") && i + 1 < args.len() {
            i += 1;
            out_len = args[i].parse::<usize>().unwrap_or(32).clamp(1, 64 * 1024);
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
    if check {
        let mut failed = 0i64;
        for m in &files {
            let Ok(f) = File::open(m) else {
                let _ = writeln!(io::stderr(), "b3sum: {m}: No such file or directory");
                return 1;
            };
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let Some((exp, rest)) = t.split_once(char::is_whitespace) else {
                    continue;
                };
                let target = rest.trim_start();
                let expect_bytes = (exp.len() / 2).clamp(1, 64 * 1024);
                match b3_hash_file(target, expect_bytes) {
                    Ok(act) if act.eq_ignore_ascii_case(exp) => {
                        let _ = writeln!(out, "{target}: OK");
                    }
                    _ => {
                        failed += 1;
                        let _ = writeln!(out, "{target}: FAILED");
                    }
                }
            }
        }
        let _ = out.flush();
        return i64::from(failed > 0);
    }

    let n = files.len();
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(16)
        .min(n);
    let results: Vec<io::Result<String>> =
        if n > 1 && threads > 1 && !files.iter().any(|p| p == "-") {
            let slots: Vec<Mutex<Option<io::Result<String>>>> =
                (0..n).map(|_| Mutex::new(None)).collect();
            let next = AtomicUsize::new(0);
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    sc.spawn(|| {
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= n {
                                break;
                            }
                            let r = b3_hash_file(&files[idx], out_len);
                            if let Ok(mut s) = slots[idx].lock() {
                                *s = Some(r);
                            }
                        }
                    });
                }
            });
            slots
                .into_iter()
                .map(|m| {
                    m.into_inner()
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| Err(io::Error::other("lock")))
                })
                .collect()
        } else {
            files.iter().map(|p| b3_hash_file(p, out_len)).collect()
        };

    let mut rc = 0i64;
    for (p, res) in files.iter().zip(results) {
        match res {
            Ok(hex) => {
                if p == "-" {
                    let _ = writeln!(out, "{hex}  -");
                } else {
                    let _ = writeln!(out, "{hex}  {p}");
                }
            }
            Err(_) => {
                let _ = writeln!(io::stderr(), "b3sum: {p}: No such file or directory");
                rc = 1;
            }
        }
    }
    let _ = out.flush();
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_matches_official_test_vectors() {
        // Official BLAKE3 spec vectors (empty, "abc", 1025 bytes = 2 chunks)
        assert_eq!(
            blake3_bytes_hex(b"", 32),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            blake3_bytes_hex(b"abc", 32),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        let seq: Vec<u8> = (0..1025).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_bytes_hex(&seq, 32),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
    }

    #[test]
    fn envsubst_printf_uuid_and_sed_work() {
        let sub = envsubst_str("hi $NAME from ${HOST}", None, &|k| match k {
            "NAME" => "jacobi".to_string(),
            "HOST" => "tektite".to_string(),
            _ => String::new(),
        });
        assert_eq!(sub, "hi jacobi from tektite");

        let mut idx = 0;
        let p = format_printf_once(
            "%04d:%-5s:%.2f",
            &["7".into(), "ok".into(), "3.14159".into()],
            &mut idx,
        );
        assert_eq!(p, "0007:ok   :3.14");

        let u4 = generate_uuid(false, false);
        assert_eq!(u4.len(), 36);
        assert_eq!(&u4[14..15], "4");

        let u7 = generate_uuid(true, false);
        assert_eq!(u7.len(), 36);
        assert_eq!(&u7[14..15], "7");

        let (s, changed) = sed_subst_line("foo bar foo", "foo", "baz", true, false);
        assert!(changed);
        assert_eq!(s, "baz bar baz");
    }
}
