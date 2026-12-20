//! Zero-dependency networking diagnostics & Linux system/container rescue applets for `tekbox`:
//! - Networking & Routing (6): `ping`, `route`, `ip`, `arp`, `traceroute`, `netstat`
//! - System, Container & Rescue (13): `dd`, `mount`, `umount`, `lsof`, `top`, `chown`, `rmdir`,
//!   `cmp`, `sysctl`, `dmesg`, `chroot`, `nohup`, `od`

#![cfg_attr(
    not(unix),
    allow(
        dead_code,
        unused_imports,
        unused_variables,
        unused_assignments,
        unused_mut
    )
)]

use crate::coreutils_core::{io_isatty, stdout_buf, sys_username};
use crate::linux_sys::{tty_cols, tty_rows};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static NET_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn net_sigint_handler(_sig: i32) {
    NET_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(all(unix, target_os = "linux"))]
#[repr(C)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[cfg(unix)]
#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct IoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct MsgHdr {
    msg_name: *mut core::ffi::c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut core::ffi::c_void,
    msg_controllen: usize,
    msg_flags: i32,
}

#[cfg(all(unix, target_os = "linux"))]
#[repr(C)]
struct RtEntry {
    rt_pad1: usize,
    rt_dst: SockAddrIn,
    rt_gateway: SockAddrIn,
    rt_genmask: SockAddrIn,
    rt_flags: u16,
    rt_pad2: i16,
    rt_pad3: usize,
    rt_tos: u8,
    rt_class: u8,
    rt_pad4: [i16; 3],
    rt_metric: i16,
    rt_dev: *mut core::ffi::c_char,
    rt_mtu: usize,
    rt_window: usize,
    rt_irtt: u16,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: i16,
    _pad: [u8; 22],
}

#[cfg(unix)]
#[allow(clashing_extern_declarations)]
unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn bind(fd: i32, addr: *const core::ffi::c_void, addrlen: u32) -> i32;
    fn sendto(
        fd: i32,
        buf: *const u8,
        len: usize,
        flags: i32,
        dest_addr: *const core::ffi::c_void,
        addrlen: u32,
    ) -> isize;
    fn recvfrom(
        fd: i32,
        buf: *mut u8,
        len: usize,
        flags: i32,
        src_addr: *mut core::ffi::c_void,
        addrlen: *mut u32,
    ) -> isize;
    #[cfg(target_os = "linux")]
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const core::ffi::c_void,
        optlen: u32,
    ) -> i32;
    fn close(fd: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn getpid() -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn chown(path: *const core::ffi::c_char, owner: u32, group: u32) -> i32;
    fn lchown(path: *const core::ffi::c_char, owner: u32, group: u32) -> i32;
    fn chroot(path: *const core::ffi::c_char) -> i32;
    fn chdir(path: *const core::ffi::c_char) -> i32;
    fn execvp(file: *const core::ffi::c_char, argv: *const *const core::ffi::c_char) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn mount(
        source: *const core::ffi::c_char,
        target: *const core::ffi::c_char,
        filesystemtype: *const core::ffi::c_char,
        mountflags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
    #[cfg(target_os = "linux")]
    fn umount2(target: *const core::ffi::c_char, flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn klogctl(type_: i32, bufp: *mut u8, len: i32) -> i32;
}

fn write_out(s: &str) {
    if let Ok(mut out) = stdout_buf().lock() {
        let _ = out.write_all(s.as_bytes());
        let _ = out.flush();
    } else {
        let _ = io::stdout().write_all(s.as_bytes());
        let _ = io::stdout().flush();
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addrs = format!("{host}:0")
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve `{host}`: {e}"))?;
    for a in addrs {
        if let IpAddr::V4(v4) = a.ip() {
            return Ok(v4);
        }
    }
    Err(format!("no IPv4 address found for `{host}`"))
}

// ============================================================================
// 1. `ping` — ICMP Echo (unprivileged DGRAM + RAW fallback) & TCP Ping (`-T`)
// ============================================================================

pub fn run_ping(args: &[String]) -> i64 {
    let mut count: Option<u64> = None;
    let mut interval_secs = 1.0f64;
    let mut timeout_secs = 2.0f64;
    let mut payload_size = 56usize;
    let mut ttl: Option<i32> = None;
    let mut quiet = false;
    let mut tcp_port: Option<u16> = None;
    let mut target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" if i + 1 < args.len() => {
                count = args[i + 1].parse().ok();
                i += 2;
            }
            "-i" if i + 1 < args.len() => {
                interval_secs = args[i + 1].parse::<f64>().unwrap_or(1.0).max(0.01);
                i += 2;
            }
            "-W" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse::<f64>().unwrap_or(2.0).max(0.1);
                i += 2;
            }
            "-s" if i + 1 < args.len() => {
                payload_size = args[i + 1].parse().unwrap_or(56).clamp(8, 1400);
                i += 2;
            }
            "-t" if i + 1 < args.len() => {
                ttl = args[i + 1].parse().ok();
                i += 2;
            }
            "-T" if i + 1 < args.len() => {
                tcp_port = args[i + 1].parse().ok();
                i += 2;
            }
            "-q" => {
                quiet = true;
                i += 1;
            }
            "-4" | "-n" => {
                i += 1;
            }
            a if a.starts_with('-') => {
                let _ = writeln!(io::stderr(), "ping: unknown option `{a}`");
                return 2;
            }
            a => {
                target = Some(a.to_string());
                i += 1;
            }
        }
    }

    let Some(host) = target else {
        let _ = writeln!(
            io::stderr(),
            "ping: usage: ping [-c COUNT] [-i SECS] [-W SECS] [-s SIZE] [-t TTL] [-T PORT] [-q] HOST"
        );
        return 2;
    };

    let dst_ip = match resolve_ipv4(&host) {
        Ok(ip) => ip,
        Err(e) => {
            let _ = writeln!(io::stderr(), "ping: {e}");
            return 2;
        }
    };

    NET_STOP.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        signal(2, net_sigint_handler as *const () as usize);
    }

    if let Some(port) = tcp_port {
        return run_tcp_ping(
            &host,
            dst_ip,
            port,
            count,
            interval_secs,
            timeout_secs,
            quiet,
        );
    }

    #[cfg(unix)]
    {
        const AF_INET: i32 = 2;
        const SOCK_DGRAM: i32 = 2;
        const SOCK_RAW: i32 = 3;
        const IPPROTO_ICMP: i32 = 1;
        const SOL_SOCKET: i32 = 1;
        const SO_RCVTIMEO: i32 = 20;
        const IPPROTO_IP: i32 = 0;
        const IP_TTL: i32 = 2;

        // Try unprivileged ICMP datagram socket first, fall back to raw ICMP socket
        let mut is_raw = false;
        let mut fd = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) };
        if fd < 0 {
            fd = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) };
            is_raw = true;
        }
        if fd < 0 {
            let err = io::Error::last_os_error();
            let _ = writeln!(
                io::stderr(),
                "ping: cannot open ICMP socket ({err}). Hint: enable net.ipv4.ping_group_range, grant CAP_NET_RAW, or use `ping -T 80 {host}` for TCP ping."
            );
            return 1;
        }

        let tv = TimeVal {
            tv_sec: timeout_secs.trunc() as i64,
            tv_usec: ((timeout_secs.fract()) * 1_000_000.0) as i64,
        };
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<TimeVal>() as u32,
            );
        }
        if let Some(t) = ttl {
            let v = t.clamp(1, 255);
            unsafe {
                setsockopt(
                    fd,
                    IPPROTO_IP,
                    IP_TTL,
                    (&raw const v).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }

        let ident = (unsafe { getpid() } & 0xffff) as u16;
        let dest = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: u32::from_ne_bytes(dst_ip.octets()),
            sin_zero: [0; 8],
        };

        write_out(&format!(
            "PING {host} ({dst_ip}) {payload_size}({}) bytes of data.\n",
            payload_size + 28
        ));

        let start_all = Instant::now();
        let mut sent = 0u64;
        let mut recv_ok = 0u64;
        let mut rtts: Vec<f64> = Vec::new();
        let max_seq = count.unwrap_or(u64::MAX);

        for seq in 1..=max_seq {
            if NET_STOP.load(Ordering::SeqCst) {
                break;
            }
            let pkt_len = 8 + payload_size;
            let mut pkt = vec![0u8; pkt_len];
            pkt[0] = 8; // ICMP Echo Request
            pkt[1] = 0; // code 0
            pkt[4..6].copy_from_slice(&ident.to_be_bytes());
            pkt[6..8].copy_from_slice(&(seq as u16).to_be_bytes());
            for (idx, b) in pkt[8..].iter_mut().enumerate() {
                *b = (idx & 0xff) as u8;
            }
            let cksum = internet_checksum(&pkt);
            pkt[2..4].copy_from_slice(&cksum.to_be_bytes());

            let t0 = Instant::now();
            let sret = unsafe {
                sendto(
                    fd,
                    pkt.as_ptr(),
                    pkt.len(),
                    0,
                    (&raw const dest).cast(),
                    std::mem::size_of::<SockAddrIn>() as u32,
                )
            };
            sent += 1;
            if sret < 0 {
                if !quiet {
                    let _ = writeln!(io::stderr(), "ping: sendto: {}", io::Error::last_os_error());
                }
            } else {
                let deadline = t0 + Duration::from_secs_f64(timeout_secs);
                let mut rbuf = [0u8; 2048];
                while Instant::now() < deadline && !NET_STOP.load(Ordering::SeqCst) {
                    let mut from: SockAddrIn = unsafe { std::mem::zeroed() };
                    let mut fromlen = std::mem::size_of::<SockAddrIn>() as u32;
                    let n = unsafe {
                        recvfrom(
                            fd,
                            rbuf.as_mut_ptr(),
                            rbuf.len(),
                            0,
                            (&raw mut from).cast(),
                            &raw mut fromlen,
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                    let n = n as usize;
                    let (icmp_off, reply_ttl) = if is_raw && n >= 20 {
                        let ihl = usize::from(rbuf[0] & 0x0f) * 4;
                        (ihl, Some(rbuf[8]))
                    } else {
                        (0, None)
                    };
                    if icmp_off + 8 <= n && rbuf[icmp_off] == 0 {
                        let r_ident = u16::from_be_bytes([rbuf[icmp_off + 4], rbuf[icmp_off + 5]]);
                        let r_seq = u16::from_be_bytes([rbuf[icmp_off + 6], rbuf[icmp_off + 7]]);
                        if (!is_raw || r_ident == ident) && r_seq == (seq as u16) {
                            let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            recv_ok += 1;
                            rtts.push(rtt_ms);
                            if !quiet {
                                let from_ip = Ipv4Addr::from(from.sin_addr.to_ne_bytes());
                                let bytes_shown = n - icmp_off;
                                if let Some(t) = reply_ttl {
                                    write_out(&format!(
                                        "{bytes_shown} bytes from {from_ip}: icmp_seq={seq} ttl={t} time={rtt_ms:.2} ms\n"
                                    ));
                                } else {
                                    write_out(&format!(
                                        "{bytes_shown} bytes from {from_ip}: icmp_seq={seq} time={rtt_ms:.2} ms\n"
                                    ));
                                }
                            }
                            break;
                        }
                    }
                }
            }

            if seq < max_seq && !NET_STOP.load(Ordering::SeqCst) {
                let elapsed = t0.elapsed();
                let target_int = Duration::from_secs_f64(interval_secs);
                if elapsed < target_int {
                    std::thread::sleep(target_int - elapsed);
                }
            }
        }

        unsafe {
            close(fd);
        }
        print_ping_stats(&host, sent, recv_ok, start_all.elapsed(), &rtts);
        if recv_ok > 0 { 0 } else { 1 }
    }
    #[cfg(not(unix))]
    {
        run_tcp_ping(&host, dst_ip, 80, count, interval_secs, timeout_secs, quiet)
    }
}

fn run_tcp_ping(
    host: &str,
    dst_ip: Ipv4Addr,
    port: u16,
    count: Option<u64>,
    interval_secs: f64,
    timeout_secs: f64,
    quiet: bool,
) -> i64 {
    write_out(&format!("TCP PING {host} ({dst_ip}:{port})\n"));
    let start_all = Instant::now();
    let mut sent = 0u64;
    let mut recv_ok = 0u64;
    let mut rtts = Vec::new();
    let max_seq = count.unwrap_or(u64::MAX);
    let addr = SocketAddr::new(IpAddr::V4(dst_ip), port);
    let to = Duration::from_secs_f64(timeout_secs);

    for seq in 1..=max_seq {
        if NET_STOP.load(Ordering::SeqCst) {
            break;
        }
        sent += 1;
        let t0 = Instant::now();
        match TcpStream::connect_timeout(&addr, to) {
            Ok(_) => {
                let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                recv_ok += 1;
                rtts.push(rtt_ms);
                if !quiet {
                    write_out(&format!(
                        "Connected to {dst_ip}:{port}: tcp_seq={seq} time={rtt_ms:.2} ms\n"
                    ));
                }
            }
            Err(e) => {
                if !quiet {
                    write_out(&format!(
                        "No reply from {dst_ip}:{port}: tcp_seq={seq} ({e})\n"
                    ));
                }
            }
        }
        if seq < max_seq && !NET_STOP.load(Ordering::SeqCst) {
            let elapsed = t0.elapsed();
            let target_int = Duration::from_secs_f64(interval_secs);
            if elapsed < target_int {
                std::thread::sleep(target_int - elapsed);
            }
        }
    }
    print_ping_stats(host, sent, recv_ok, start_all.elapsed(), &rtts);
    if recv_ok > 0 { 0 } else { 1 }
}

fn print_ping_stats(host: &str, sent: u64, recv_ok: u64, total: Duration, rtts: &[f64]) {
    let loss = if sent == 0 {
        0.0
    } else {
        ((sent - recv_ok) as f64 / sent as f64) * 100.0
    };
    write_out(&format!(
        "\n--- {host} ping statistics ---\n{sent} packets transmitted, {recv_ok} received, {loss:.0}% packet loss, time {}ms\n",
        total.as_millis()
    ));
    if !rtts.is_empty() {
        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        let mdev = (rtts.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / rtts.len() as f64).sqrt();
        write_out(&format!(
            "rtt min/avg/max/mdev = {min:.3}/{avg:.3}/{max:.3}/{mdev:.3} ms\n"
        ));
    }
}

// ============================================================================
// 2. `route` — Kernel IPv4/IPv6 Routing Table + `add`/`del` via Linux ioctl
// ============================================================================

struct RouteRow {
    iface: String,
    dest: Ipv4Addr,
    gateway: Ipv4Addr,
    flags: u32,
    refcnt: u32,
    usecnt: u32,
    metric: u32,
    mask: Ipv4Addr,
}

fn parse_proc_ipv4_routes() -> Vec<RouteRow> {
    let mut rows = Vec::new();
    let Ok(text) = fs::read_to_string("/proc/net/route") else {
        return rows;
    };
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let dest = u32::from_str_radix(f[1], 16)
            .map(|v| Ipv4Addr::from(v.to_le_bytes()))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let gateway = u32::from_str_radix(f[2], 16)
            .map(|v| Ipv4Addr::from(v.to_le_bytes()))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        let refcnt = f[4].parse().unwrap_or(0);
        let usecnt = f[5].parse().unwrap_or(0);
        let metric = f[6].parse().unwrap_or(0);
        let mask = u32::from_str_radix(f[7], 16)
            .map(|v| Ipv4Addr::from(v.to_le_bytes()))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        rows.push(RouteRow {
            iface: f[0].to_string(),
            dest,
            gateway,
            flags,
            refcnt,
            usecnt,
            metric,
            mask,
        });
    }
    rows
}

fn decode_route_flags(flags: u32) -> String {
    let mut s = String::new();
    if flags & 0x0001 != 0 {
        s.push('U');
    }
    if flags & 0x0002 != 0 {
        s.push('G');
    }
    if flags & 0x0004 != 0 {
        s.push('H');
    }
    if flags & 0x0008 != 0 {
        s.push('R');
    }
    if flags & 0x0010 != 0 {
        s.push('D');
    }
    if flags & 0x0020 != 0 {
        s.push('M');
    }
    if flags & 0x0200 != 0 {
        s.push('!');
    }
    s
}

fn format_ipv4_route_table(numeric: bool) -> String {
    let rows = parse_proc_ipv4_routes();
    let mut out = String::from(
        "Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n",
    );
    for r in rows {
        let dst = if !numeric && r.dest == Ipv4Addr::UNSPECIFIED {
            "default".to_string()
        } else {
            r.dest.to_string()
        };
        let gw = if !numeric && r.gateway == Ipv4Addr::UNSPECIFIED {
            "*".to_string()
        } else {
            r.gateway.to_string()
        };
        let fl = decode_route_flags(r.flags);
        out.push_str(&format!(
            "{:<15} {:<15} {:<15} {:<5} {:<6} {:<6} {:<3} {}\n",
            dst, gw, r.mask, fl, r.metric, r.refcnt, r.usecnt, r.iface
        ));
    }
    out
}

fn format_ipv6_hex(hex32: &str) -> String {
    if hex32.len() != 32 {
        return hex32.to_string();
    }
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&hex32[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    Ipv6Addr::from(bytes).to_string()
}

fn format_ipv6_route_table() -> String {
    let mut out = String::from(
        "Kernel IPv6 routing table\nDestination                    Next Hop                   Flag Met Ref Use If\n",
    );
    let Ok(text) = fs::read_to_string("/proc/net/ipv6_route") else {
        return out;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let dst = format_ipv6_hex(f[0]);
        let prefix = u32::from_str_radix(f[1], 16).unwrap_or(0);
        let nh = format_ipv6_hex(f[4]);
        let metric = u32::from_str_radix(f[5], 16).unwrap_or(0);
        let refc = u32::from_str_radix(f[6], 16).unwrap_or(0);
        let usec = u32::from_str_radix(f[7], 16).unwrap_or(0);
        let flags = u32::from_str_radix(f[8], 16).unwrap_or(0);
        let iface = f[9];
        out.push_str(&format!(
            "{:<30} {:<26} {:<4} {:<3} {:<3} {:<3} {}\n",
            format!("{dst}/{prefix}"),
            nh,
            decode_route_flags(flags),
            metric,
            refc,
            usec,
            iface
        ));
    }
    out
}

pub fn run_route(args: &[String]) -> i64 {
    let mut numeric = false;
    let mut ipv6 = false;
    let mut rest = Vec::new();
    for a in args {
        match a.as_str() {
            "-n" => numeric = true,
            "-6" | "-A" => ipv6 = true,
            "inet6" => ipv6 = true,
            "inet" => ipv6 = false,
            _ => rest.push(a.as_str()),
        }
    }

    if let Some(&action) = rest.first()
        && (action == "add" || action == "del")
    {
        return modify_ipv4_route(action == "add", &rest[1..]);
    }

    let table = if ipv6 {
        format_ipv6_route_table()
    } else {
        format_ipv4_route_table(numeric)
    };
    write_out(&table);
    0
}

#[cfg(all(unix, target_os = "linux"))]
fn modify_ipv4_route(is_add: bool, args: &[&str]) -> i64 {
    let mut dst = Ipv4Addr::UNSPECIFIED;
    let mut mask = Ipv4Addr::UNSPECIFIED;
    let mut gw = Ipv4Addr::UNSPECIFIED;
    let mut dev: Option<String> = None;
    let mut metric: i16 = 0;
    let mut is_host = false;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-host" if i + 1 < args.len() => {
                is_host = true;
                dst = args[i + 1].parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                mask = Ipv4Addr::BROADCAST;
                i += 2;
            }
            "-net" if i + 1 < args.len() => {
                if let Some((ip_s, pfx_s)) = args[i + 1].split_once('/') {
                    dst = ip_s.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let pfx: u32 = pfx_s.parse().unwrap_or(0).min(32);
                    let m = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                    mask = Ipv4Addr::from(m);
                } else {
                    dst = args[i + 1].parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                }
                i += 2;
            }
            "default" => {
                dst = Ipv4Addr::UNSPECIFIED;
                mask = Ipv4Addr::UNSPECIFIED;
                i += 1;
            }
            "gw" if i + 1 < args.len() => {
                gw = args[i + 1].parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                i += 2;
            }
            "netmask" if i + 1 < args.len() => {
                mask = args[i + 1].parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                i += 2;
            }
            "dev" if i + 1 < args.len() => {
                dev = Some(args[i + 1].to_string());
                i += 2;
            }
            "metric" if i + 1 < args.len() => {
                metric = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            other => {
                if let Some((ip_s, pfx_s)) = other.split_once('/') {
                    dst = ip_s.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let pfx: u32 = pfx_s.parse().unwrap_or(0).min(32);
                    let m = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                    mask = Ipv4Addr::from(m);
                } else if let Ok(ip) = other.parse::<Ipv4Addr>() {
                    dst = ip;
                }
                i += 1;
            }
        }
    }

    let mut rt: RtEntry = unsafe { std::mem::zeroed() };
    rt.rt_dst.sin_family = 2;
    rt.rt_dst.sin_addr = u32::from_ne_bytes(dst.octets());
    rt.rt_genmask.sin_family = 2;
    rt.rt_genmask.sin_addr = u32::from_ne_bytes(mask.octets());
    rt.rt_gateway.sin_family = 2;
    rt.rt_gateway.sin_addr = u32::from_ne_bytes(gw.octets());
    rt.rt_flags = 0x0001; // RTF_UP
    if gw != Ipv4Addr::UNSPECIFIED {
        rt.rt_flags |= 0x0002; // RTF_GATEWAY
    }
    if is_host {
        rt.rt_flags |= 0x0004; // RTF_HOST
    }
    rt.rt_metric = metric + 1;

    let c_dev = dev.and_then(|d| CString::new(d).ok());
    if let Some(ref cd) = c_dev {
        rt.rt_dev = cd.as_ptr().cast_mut();
    }

    let fd = unsafe { socket(2, 2, 0) };
    if fd < 0 {
        let _ = writeln!(
            io::stderr(),
            "route: socket: {}",
            io::Error::last_os_error()
        );
        return 1;
    }
    let req: u64 = if is_add { 0x890B } else { 0x890C }; // SIOCADDRT / SIOCDELRT
    let rc = unsafe { ioctl(fd, req, &raw mut rt) };
    let err = io::Error::last_os_error();
    unsafe {
        close(fd);
    }
    if rc != 0 {
        let _ = writeln!(io::stderr(), "route: ioctl failed: {err}");
        return 1;
    }
    0
}

#[cfg(not(all(unix, target_os = "linux")))]
fn modify_ipv4_route(_is_add: bool, _args: &[&str]) -> i64 {
    let _ = writeln!(io::stderr(), "route: add/del is only supported on Linux");
    1
}

// ============================================================================
// 3. `ip` — Linux `iproute2` Subset (`addr`, `link`, `route`, `neigh`, `-br`, `-j`)
// ============================================================================

#[derive(Clone, Debug)]
struct NetLinkInfo {
    index: u32,
    name: String,
    flags: u32,
    mtu: u32,
    mac: String,
    state: String,
    ipv4: Vec<(String, u8)>,
    ipv6: Vec<(String, u8)>,
}

#[cfg(all(unix, target_os = "linux"))]
fn netlink_dump(rtm_type: u16, family: u8) -> Vec<Vec<u8>> {
    const AF_NETLINK: i32 = 16;
    const SOCK_RAW: i32 = 3;
    const NETLINK_ROUTE: i32 = 0;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x0300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
    if fd < 0 {
        return Vec::new();
    }
    let tv = TimeVal {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        setsockopt(
            fd,
            1,
            20,
            (&raw const tv).cast(),
            std::mem::size_of::<TimeVal>() as u32,
        );
    }
    let sa = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    if unsafe {
        bind(
            fd,
            (&raw const sa).cast(),
            std::mem::size_of::<SockAddrNl>() as u32,
        )
    } != 0
    {
        unsafe {
            close(fd);
        }
        return Vec::new();
    }

    // 16-byte nlmsghdr + 16-byte rtgenmsg/ifinfomsg payload
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&(32u32).to_ne_bytes()); // nlmsg_len
    req[4..6].copy_from_slice(&rtm_type.to_ne_bytes()); // nlmsg_type
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes()); // nlmsg_flags
    req[8..12].copy_from_slice(&(1u32).to_ne_bytes()); // nlmsg_seq
    req[16] = family;

    let dst = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    if unsafe {
        sendto(
            fd,
            req.as_ptr(),
            req.len(),
            0,
            (&raw const dst).cast(),
            std::mem::size_of::<SockAddrNl>() as u32,
        )
    } < 0
    {
        unsafe {
            close(fd);
        }
        return Vec::new();
    }

    let mut msgs = Vec::new();
    let mut buf = vec![0u8; 32768];
    'recv: loop {
        let n = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr(),
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + 16 <= n {
            let nl_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let nl_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if nl_len < 16 || off + nl_len > n {
                break;
            }
            if nl_type == NLMSG_DONE {
                break 'recv;
            }
            if nl_type == NLMSG_ERROR {
                break 'recv;
            }
            msgs.push(buf[off + 16..off + nl_len].to_vec());
            off += (nl_len + 3) & !3;
        }
    }
    unsafe {
        close(fd);
    }
    msgs
}

#[cfg(all(unix, target_os = "linux"))]
fn collect_net_links() -> Vec<NetLinkInfo> {
    let mut by_idx: BTreeMap<u32, NetLinkInfo> = BTreeMap::new();

    // RTM_GETLINK = 18
    for payload in netlink_dump(18, 0) {
        if payload.len() < 16 {
            continue;
        }
        let ifi_index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
        let ifi_flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
        let mut info = NetLinkInfo {
            index: ifi_index,
            name: format!("if{ifi_index}"),
            flags: ifi_flags,
            mtu: 1500,
            mac: String::new(),
            state: "UNKNOWN".to_string(),
            ipv4: Vec::new(),
            ipv6: Vec::new(),
        };

        let mut off = 16usize;
        while off + 4 <= payload.len() {
            let rta_len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
            let rta_type = u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap());
            if rta_len < 4 || off + rta_len > payload.len() {
                break;
            }
            let val = &payload[off + 4..off + rta_len];
            match rta_type {
                3 => {
                    // IFLA_IFNAME
                    let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                    info.name = String::from_utf8_lossy(&val[..end]).into_owned();
                }
                4 if val.len() >= 4 => {
                    // IFLA_MTU
                    info.mtu = u32::from_ne_bytes(val[0..4].try_into().unwrap());
                }
                1 if val.len() == 6 => {
                    // IFLA_ADDRESS (MAC)
                    info.mac = format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        val[0], val[1], val[2], val[3], val[4], val[5]
                    );
                }
                16 if !val.is_empty() => {
                    // IFLA_OPERSTATE
                    info.state = match val[0] {
                        0 => "UNKNOWN",
                        1 => "NOTPRESENT",
                        2 => "DOWN",
                        3 => "LOWERLAYERDOWN",
                        4 => "TESTING",
                        5 => "DORMANT",
                        6 => "UP",
                        _ => "UNKNOWN",
                    }
                    .to_string();
                }
                _ => {}
            }
            off += (rta_len + 3) & !3;
        }
        by_idx.insert(ifi_index, info);
    }

    // RTM_GETADDR = 22
    for payload in netlink_dump(22, 0) {
        if payload.len() < 8 {
            continue;
        }
        let family = payload[0];
        let prefixlen = payload[1];
        let ifa_index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
        let mut off = 8usize;
        let mut addr_bytes: Option<&[u8]> = None;
        while off + 4 <= payload.len() {
            let rta_len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
            let rta_type = u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap());
            if rta_len < 4 || off + rta_len > payload.len() {
                break;
            }
            let val = &payload[off + 4..off + rta_len];
            // IFA_LOCAL (2) or IFA_ADDRESS (1)
            if rta_type == 2 || (rta_type == 1 && addr_bytes.is_none()) {
                addr_bytes = Some(val);
            }
            off += (rta_len + 3) & !3;
        }
        if let Some(ab) = addr_bytes
            && let Some(link) = by_idx.get_mut(&ifa_index)
        {
            if family == 2 && ab.len() == 4 {
                let ip = Ipv4Addr::new(ab[0], ab[1], ab[2], ab[3]).to_string();
                link.ipv4.push((ip, prefixlen));
            } else if family == 10 && ab.len() == 16 {
                let arr: [u8; 16] = ab.try_into().unwrap();
                let ip = Ipv6Addr::from(arr).to_string();
                link.ipv6.push((ip, prefixlen));
            }
        }
    }

    // Fallback to `/sys/class/net` if netlink was blocked
    if by_idx.is_empty()
        && let Ok(rd) = fs::read_dir("/sys/class/net")
    {
        for (k, ent) in rd.flatten().enumerate() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let base = ent.path();
            let index = fs::read_to_string(base.join("ifindex"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or((k + 1) as u32);
            let mtu = fs::read_to_string(base.join("mtu"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(1500);
            let mac = fs::read_to_string(base.join("address"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let state = fs::read_to_string(base.join("operstate"))
                .map(|s| s.trim().to_ascii_uppercase())
                .unwrap_or_else(|_| "UNKNOWN".to_string());
            let flags = fs::read_to_string(base.join("flags"))
                .ok()
                .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            by_idx.insert(
                index,
                NetLinkInfo {
                    index,
                    name,
                    flags,
                    mtu,
                    mac,
                    state,
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                },
            );
        }
    }

    by_idx.into_values().collect()
}

#[cfg(not(all(unix, target_os = "linux")))]
fn collect_net_links() -> Vec<NetLinkInfo> {
    Vec::new()
}

fn format_iff_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    if flags & 0x0001 != 0 {
        parts.push("UP");
    }
    if flags & 0x0002 != 0 {
        parts.push("BROADCAST");
    }
    if flags & 0x0008 != 0 {
        parts.push("LOOPBACK");
    }
    if flags & 0x0010 != 0 {
        parts.push("POINTOPOINT");
    }
    if flags & 0x0040 != 0 {
        parts.push("RUNNING");
    }
    if flags & 0x0080 != 0 {
        parts.push("NOARP");
    }
    if flags & 0x1000 != 0 {
        parts.push("MULTICAST");
    }
    if flags & 0x10000 != 0 {
        parts.push("LOWER_UP");
    }
    parts.join(",")
}

pub fn run_ip(args: &[String]) -> i64 {
    let mut only_v4 = false;
    let mut only_v6 = false;
    let mut brief = false;
    let mut json = false;
    let mut pos = 0;

    while pos < args.len() && args[pos].starts_with('-') {
        match args[pos].as_str() {
            "-4" => only_v4 = true,
            "-6" => only_v6 = true,
            "-br" | "-brief" => brief = true,
            "-j" | "-json" => json = true,
            "-o" | "-oneline" | "-c" | "-color" => {}
            _ => break,
        }
        pos += 1;
    }

    let obj = args.get(pos).map_or("addr", String::as_str);
    let sub = args.get(pos + 1).map(String::as_str);

    match obj {
        "a" | "addr" | "address" => {
            let filter_dev = if matches!(sub, Some("show" | "dev")) {
                args.get(pos + 2).map(String::as_str)
            } else {
                None
            };
            let links = collect_net_links();
            if json {
                let mut out = String::from("[\n");
                let mut first = true;
                for l in &links {
                    if let Some(d) = filter_dev
                        && l.name != d
                    {
                        continue;
                    }
                    if !first {
                        out.push_str(",\n");
                    }
                    first = false;
                    let mut addrs_json = Vec::new();
                    if !only_v6 {
                        for (ip, pfx) in &l.ipv4 {
                            addrs_json.push(format!(
                                "{{\"family\":\"inet\",\"local\":\"{ip}\",\"prefixlen\":{pfx}}}"
                            ));
                        }
                    }
                    if !only_v4 {
                        for (ip, pfx) in &l.ipv6 {
                            addrs_json.push(format!(
                                "{{\"family\":\"inet6\",\"local\":\"{ip}\",\"prefixlen\":{pfx}}}"
                            ));
                        }
                    }
                    out.push_str(&format!(
                        "  {{\"ifindex\":{},\"ifname\":\"{}\",\"mtu\":{},\"operstate\":\"{}\",\"address\":\"{}\",\"addr_info\":[{}]}}",
                        l.index,
                        l.name,
                        l.mtu,
                        l.state,
                        l.mac,
                        addrs_json.join(",")
                    ));
                }
                out.push_str("\n]\n");
                write_out(&out);
                return 0;
            }
            let mut out = String::new();
            for l in &links {
                if let Some(d) = filter_dev
                    && l.name != d
                {
                    continue;
                }
                if brief {
                    let mut all_addrs = Vec::new();
                    if !only_v6 {
                        for (ip, pfx) in &l.ipv4 {
                            all_addrs.push(format!("{ip}/{pfx}"));
                        }
                    }
                    if !only_v4 {
                        for (ip, pfx) in &l.ipv6 {
                            all_addrs.push(format!("{ip}/{pfx}"));
                        }
                    }
                    out.push_str(&format!(
                        "{:<16} {:<14} {}\n",
                        l.name,
                        l.state,
                        all_addrs.join(" ")
                    ));
                } else {
                    out.push_str(&format!(
                        "{}: {}: <{}> mtu {} state {}\n",
                        l.index,
                        l.name,
                        format_iff_flags(l.flags),
                        l.mtu,
                        l.state
                    ));
                    if !l.mac.is_empty() {
                        let kind = if l.flags & 0x0008 != 0 {
                            "link/loopback"
                        } else {
                            "link/ether"
                        };
                        out.push_str(&format!("    {kind} {}\n", l.mac));
                    }
                    if !only_v6 {
                        for (ip, pfx) in &l.ipv4 {
                            out.push_str(&format!("    inet {ip}/{pfx} scope global {}\n", l.name));
                        }
                    }
                    if !only_v4 {
                        for (ip, pfx) in &l.ipv6 {
                            out.push_str(&format!("    inet6 {ip}/{pfx}\n"));
                        }
                    }
                }
            }
            write_out(&out);
            0
        }
        "l" | "link" => {
            if sub == Some("set") && args.len() >= pos + 4 {
                let dev = &args[pos + 2];
                let action = args[pos + 3].as_str();
                return ip_link_set_up_down(dev, action == "up");
            }
            let links = collect_net_links();
            let mut out = String::new();
            for l in &links {
                if brief {
                    out.push_str(&format!("{:<16} {:<14} {}\n", l.name, l.state, l.mac));
                } else {
                    out.push_str(&format!(
                        "{}: {}: <{}> mtu {} state {}\n",
                        l.index,
                        l.name,
                        format_iff_flags(l.flags),
                        l.mtu,
                        l.state
                    ));
                    if !l.mac.is_empty() {
                        out.push_str(&format!("    link/ether {}\n", l.mac));
                    }
                }
            }
            write_out(&out);
            0
        }
        "r" | "route" => {
            if sub == Some("add") || sub == Some("del") {
                let rest: Vec<&str> = args[pos + 2..].iter().map(String::as_str).collect();
                // Translate `ip route add default via GW dev IF` to `modify_ipv4_route`
                let mut translated = Vec::new();
                for s in rest {
                    if s == "via" {
                        translated.push("gw");
                    } else {
                        translated.push(s);
                    }
                }
                return modify_ipv4_route(sub == Some("add"), &translated);
            }
            let rows = parse_proc_ipv4_routes();
            if json {
                let mut out = String::from("[\n");
                for (idx, r) in rows.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(",\n");
                    }
                    let pfx = u32::from(r.mask).count_ones();
                    let dst = if r.dest == Ipv4Addr::UNSPECIFIED && pfx == 0 {
                        "default".to_string()
                    } else {
                        format!("{}/{pfx}", r.dest)
                    };
                    let gw_field = if r.gateway != Ipv4Addr::UNSPECIFIED {
                        format!(",\"gateway\":\"{}\"", r.gateway)
                    } else {
                        String::new()
                    };
                    out.push_str(&format!(
                        "  {{\"dst\":\"{dst}\"{gw_field},\"dev\":\"{}\",\"metric\":{}}}",
                        r.iface, r.metric
                    ));
                }
                out.push_str("\n]\n");
                write_out(&out);
                return 0;
            }
            let mut out = String::new();
            for r in rows {
                let pfx = u32::from(r.mask).count_ones();
                let dst = if r.dest == Ipv4Addr::UNSPECIFIED && pfx == 0 {
                    "default".to_string()
                } else {
                    format!("{}/{pfx}", r.dest)
                };
                if r.gateway != Ipv4Addr::UNSPECIFIED {
                    out.push_str(&format!(
                        "{dst} via {} dev {} metric {}\n",
                        r.gateway, r.iface, r.metric
                    ));
                } else {
                    out.push_str(&format!(
                        "{dst} dev {} scope link metric {}\n",
                        r.iface, r.metric
                    ));
                }
            }
            write_out(&out);
            0
        }
        "n" | "neigh" | "neighbour" => {
            let Ok(text) = fs::read_to_string("/proc/net/arp") else {
                return 0;
            };
            let mut out = String::new();
            for line in text.lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 6 {
                    continue;
                }
                let state = match f[2] {
                    "0x2" => "REACHABLE",
                    "0x6" => "PERMANENT",
                    "0x0" => "INCOMPLETE",
                    _ => "STALE",
                };
                out.push_str(&format!("{} dev {} lladdr {} {state}\n", f[0], f[5], f[3]));
            }
            write_out(&out);
            0
        }
        other => {
            let _ = writeln!(
                io::stderr(),
                "ip: unknown object `{other}` (supported: addr, link, route, neigh)"
            );
            2
        }
    }
}

#[cfg(all(unix, target_os = "linux"))]
fn ip_link_set_up_down(dev: &str, up: bool) -> i64 {
    let fd = unsafe { socket(2, 2, 0) };
    if fd < 0 {
        let _ = writeln!(io::stderr(), "ip: socket: {}", io::Error::last_os_error());
        return 1;
    }
    let mut ifr: IfReqFlags = unsafe { std::mem::zeroed() };
    let bytes = dev.as_bytes();
    let len = bytes.len().min(15);
    ifr.ifr_name[..len].copy_from_slice(&bytes[..len]);
    // SIOCGIFFLAGS = 0x8913, SIOCSIFFLAGS = 0x8914
    if unsafe { ioctl(fd, 0x8913, &raw mut ifr) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            close(fd);
        }
        let _ = writeln!(io::stderr(), "ip: SIOCGIFFLAGS({dev}): {err}");
        return 1;
    }
    if up {
        ifr.ifr_flags |= 1; // IFF_UP
    } else {
        ifr.ifr_flags &= !1;
    }
    let rc = unsafe { ioctl(fd, 0x8914, &raw mut ifr) };
    let err = io::Error::last_os_error();
    unsafe {
        close(fd);
    }
    if rc != 0 {
        let _ = writeln!(io::stderr(), "ip: SIOCSIFFLAGS({dev}): {err}");
        return 1;
    }
    0
}

#[cfg(not(all(unix, target_os = "linux")))]
fn ip_link_set_up_down(_dev: &str, _up: bool) -> i64 {
    1
}

// ============================================================================
// 4. `arp` — Kernel ARP / Neighbor Cache Inspector (`/proc/net/arp`)
// ============================================================================

pub fn run_arp(args: &[String]) -> i64 {
    let mut bsd_style = false;
    let mut filter_iface: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-a" => {
                bsd_style = true;
                i += 1;
            }
            "-n" | "-e" => {
                i += 1;
            }
            "-i" if i + 1 < args.len() => {
                filter_iface = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    let Ok(text) = fs::read_to_string("/proc/net/arp") else {
        let _ = writeln!(io::stderr(), "arp: cannot read /proc/net/arp");
        return 1;
    };
    let mut out = String::new();
    if !bsd_style {
        out.push_str(
            "Address                  HWtype  HWaddress           Flags Mask            Iface\n",
        );
    }
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        if let Some(ref ifc) = filter_iface
            && f[5] != ifc
        {
            continue;
        }
        let hwtype = if f[1] == "0x1" { "ether" } else { f[1] };
        let flags = match f[2] {
            "0x2" => "C",
            "0x6" => "CM",
            _ => " ",
        };
        if bsd_style {
            out.push_str(&format!(
                "? ({}) at {} [{hwtype}] on {}\n",
                f[0], f[3], f[5]
            ));
        } else {
            out.push_str(&format!(
                "{:<24} {:<7} {:<19} {:<5} {:<15} {}\n",
                f[0], hwtype, f[3], flags, f[4], f[5]
            ));
        }
    }
    write_out(&out);
    0
}

// ============================================================================
// 5. `traceroute` — Unprivileged Linux UDP + `IP_RECVERR` (`MSG_ERRQUEUE`)
// ============================================================================

pub fn run_traceroute(args: &[String]) -> i64 {
    let mut max_hops = 30u32;
    let mut queries = 3u32;
    let mut wait_secs = 2.0f64;
    let mut base_port = 33434u16;
    let mut target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-m" if i + 1 < args.len() => {
                max_hops = args[i + 1].parse().unwrap_or(30).clamp(1, 64);
                i += 2;
            }
            "-q" if i + 1 < args.len() => {
                queries = args[i + 1].parse().unwrap_or(3).clamp(1, 10);
                i += 2;
            }
            "-w" if i + 1 < args.len() => {
                wait_secs = args[i + 1].parse::<f64>().unwrap_or(2.0).max(0.1);
                i += 2;
            }
            "-p" if i + 1 < args.len() => {
                base_port = args[i + 1].parse().unwrap_or(33434);
                i += 2;
            }
            "-n" | "-I" | "-U" | "-4" => {
                i += 1;
            }
            a if a.starts_with('-') => {
                i += 1;
            }
            a => {
                target = Some(a.to_string());
                i += 1;
            }
        }
    }
    let Some(host) = target else {
        let _ = writeln!(
            io::stderr(),
            "traceroute: usage: traceroute [-m HOPS] [-q PROBES] [-w SECS] [-p PORT] [-n] HOST"
        );
        return 2;
    };
    let dst_ip = match resolve_ipv4(&host) {
        Ok(ip) => ip,
        Err(e) => {
            let _ = writeln!(io::stderr(), "traceroute: {e}");
            return 2;
        }
    };

    #[cfg(all(unix, target_os = "linux"))]
    {
        const AF_INET: i32 = 2;
        const SOCK_DGRAM: i32 = 2;
        const IPPROTO_UDP: i32 = 17;
        const IPPROTO_IP: i32 = 0;
        const IP_TTL: i32 = 2;
        const IP_RECVERR: i32 = 11;
        const MSG_ERRQUEUE: i32 = 0x2000;
        const MSG_DONTWAIT: i32 = 0x0040;

        let fd = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
        if fd < 0 {
            let _ = writeln!(
                io::stderr(),
                "traceroute: socket: {}",
                io::Error::last_os_error()
            );
            return 1;
        }
        let one: i32 = 1;
        unsafe {
            setsockopt(
                fd,
                IPPROTO_IP,
                IP_RECVERR,
                (&raw const one).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        }

        NET_STOP.store(false, Ordering::SeqCst);
        unsafe {
            signal(2, net_sigint_handler as *const () as usize);
        }

        write_out(&format!(
            "traceroute to {host} ({dst_ip}), {max_hops} hops max, 40 byte packets\n"
        ));

        let mut port = base_port;
        for ttl in 1..=max_hops {
            if NET_STOP.load(Ordering::SeqCst) {
                break;
            }
            let ttl_i32 = ttl as i32;
            unsafe {
                setsockopt(
                    fd,
                    IPPROTO_IP,
                    IP_TTL,
                    (&raw const ttl_i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
            }

            let mut line = format!("{ttl:2} ");
            let mut last_hop_ip: Option<Ipv4Addr> = None;
            let mut reached = false;

            for _ in 0..queries {
                port = port.wrapping_add(1).max(1024);
                let dest = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: port.to_be(),
                    sin_addr: u32::from_ne_bytes(dst_ip.octets()),
                    sin_zero: [0; 8],
                };
                let payload = [0x42u8; 20];
                let t0 = Instant::now();
                let _ = unsafe {
                    sendto(
                        fd,
                        payload.as_ptr(),
                        payload.len(),
                        0,
                        (&raw const dest).cast(),
                        std::mem::size_of::<SockAddrIn>() as u32,
                    )
                };

                // Poll for ICMP error in MSG_ERRQUEUE
                let wait_ms = (wait_secs * 1000.0) as i64;
                let deadline = t0 + Duration::from_millis(wait_ms.max(50) as u64);
                let mut got: Option<(Ipv4Addr, f64, bool)> = None;

                while Instant::now() < deadline && !NET_STOP.load(Ordering::SeqCst) {
                    let mut data_buf = [0u8; 256];
                    let mut ctrl_buf = [0u8; 512];
                    let mut iov = IoVec {
                        iov_base: data_buf.as_mut_ptr(),
                        iov_len: data_buf.len(),
                    };
                    let mut msg = MsgHdr {
                        msg_name: std::ptr::null_mut(),
                        msg_namelen: 0,
                        msg_iov: &raw mut iov,
                        msg_iovlen: 1,
                        msg_control: ctrl_buf.as_mut_ptr().cast(),
                        msg_controllen: ctrl_buf.len(),
                        msg_flags: 0,
                    };
                    let n = unsafe { recvmsg(fd, &raw mut msg, MSG_ERRQUEUE | MSG_DONTWAIT) };
                    if n >= 0 {
                        let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                        // Parse cmsghdr -> sock_extended_err (16 bytes) + sockaddr_in (16 bytes)
                        let clen = msg.msg_controllen;
                        let mut off = 0usize;
                        while off + 16 <= clen {
                            let cmsg_len =
                                usize::from_ne_bytes(ctrl_buf[off..off + 8].try_into().unwrap());
                            let cmsg_level =
                                i32::from_ne_bytes(ctrl_buf[off + 8..off + 12].try_into().unwrap());
                            let cmsg_type = i32::from_ne_bytes(
                                ctrl_buf[off + 12..off + 16].try_into().unwrap(),
                            );
                            if cmsg_len < 16 || off + cmsg_len > clen {
                                break;
                            }
                            if cmsg_level == IPPROTO_IP && cmsg_type == IP_RECVERR && cmsg_len >= 48
                            {
                                let ee_origin = ctrl_buf[off + 20];
                                let ee_type = ctrl_buf[off + 21];
                                // sock_extended_err is 16 bytes at off+16..off+32; offender sockaddr_in at off+32..off+48
                                if ee_origin == 2 {
                                    // SO_EE_ORIGIN_ICMP
                                    let ip = Ipv4Addr::new(
                                        ctrl_buf[off + 36],
                                        ctrl_buf[off + 37],
                                        ctrl_buf[off + 38],
                                        ctrl_buf[off + 39],
                                    );
                                    let is_dst = ee_type == 3 || ip == dst_ip;
                                    got = Some((ip, rtt, is_dst));
                                    break;
                                }
                            }
                            off += (cmsg_len + 7) & !7;
                        }
                        if got.is_some() {
                            break;
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }

                match got {
                    Some((ip, rtt, is_dst)) => {
                        if last_hop_ip != Some(ip) {
                            line.push_str(&format!(" {ip}"));
                            last_hop_ip = Some(ip);
                        }
                        line.push_str(&format!("  {rtt:.2} ms"));
                        if is_dst {
                            reached = true;
                        }
                    }
                    None => line.push_str(" *"),
                }
            }
            line.push('\n');
            write_out(&line);
            if reached {
                break;
            }
        }
        unsafe {
            close(fd);
        }
        0
    }
    #[cfg(not(all(unix, target_os = "linux")))]
    {
        let _ = (max_hops, queries, wait_secs, base_port, dst_ip);
        let _ = writeln!(io::stderr(), "traceroute: requires Linux IP_RECVERR");
        1
    }
}

// ============================================================================
// 6. `netstat` — Classic Socket & Routing Wrapper (`-tulnp`, `-rn`)
// ============================================================================

pub fn run_netstat(args: &[String]) -> i64 {
    let mut show_route = false;
    let mut numeric = false;
    let mut ss_args = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for c in a[1..].chars() {
                match c {
                    'r' => show_route = true,
                    'n' => {
                        numeric = true;
                        ss_args.push("-n".to_string());
                    }
                    't' => ss_args.push("-t".to_string()),
                    'u' => ss_args.push("-u".to_string()),
                    'l' => ss_args.push("-l".to_string()),
                    'a' => ss_args.push("-a".to_string()),
                    'p' => ss_args.push("-p".to_string()),
                    _ => {}
                }
            }
        }
    }
    if show_route {
        write_out(&format_ipv4_route_table(numeric));
        return 0;
    }
    crate::toolbox_extra::run_ss(&ss_args)
}

// ============================================================================
// 7. `dd` — Block Copy & Convert
// ============================================================================

fn parse_dd_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size".to_string());
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split]
        .parse()
        .map_err(|_| format!("invalid number `{s}`"))?;
    let mult: u64 = match &s[split..] {
        "" | "c" => 1,
        "w" => 2,
        "b" => 512,
        "kB" => 1_000,
        "K" | "KiB" | "k" => 1_024,
        "MB" => 1_000_000,
        "M" | "MiB" => 1_048_576,
        "GB" => 1_000_000_000,
        "G" | "GiB" => 1_073_741_824,
        other => return Err(format!("unknown suffix `{other}`")),
    };
    Ok(num.saturating_mul(mult))
}

pub fn run_dd(args: &[String]) -> i64 {
    let mut if_path: Option<String> = None;
    let mut of_path: Option<String> = None;
    let mut ibs = 512usize;
    let mut obs = 512usize;
    let mut count: Option<u64> = None;
    let mut skip = 0u64;
    let mut seek = 0u64;
    let mut notrunc = false;
    let mut conv_sync = false;
    let mut conv_ucase = false;
    let mut conv_lcase = false;
    let mut conv_fsync = false;
    let mut status_none = false;

    const MAX_DD_BLOCK: u64 = 64 * 1024 * 1024;
    for a in args {
        let Some((k, v)) = a.split_once('=') else {
            let _ = writeln!(io::stderr(), "dd: unrecognized operand `{a}`");
            return 1;
        };
        match k {
            "if" => if_path = Some(v.to_string()),
            "of" => of_path = Some(v.to_string()),
            "bs" => match parse_dd_size(v) {
                Ok(n) if n > 0 && n <= MAX_DD_BLOCK => {
                    ibs = n as usize;
                    obs = n as usize;
                }
                _ => {
                    let _ = writeln!(io::stderr(), "dd: invalid or oversized bs `{v}` (max 64M)");
                    return 1;
                }
            },
            "ibs" => match parse_dd_size(v) {
                Ok(n) if n > 0 && n <= MAX_DD_BLOCK => ibs = n as usize,
                _ => {
                    let _ = writeln!(io::stderr(), "dd: invalid or oversized ibs `{v}` (max 64M)");
                    return 1;
                }
            },
            "obs" => match parse_dd_size(v) {
                Ok(n) if n > 0 && n <= MAX_DD_BLOCK => obs = n as usize,
                _ => {
                    let _ = writeln!(io::stderr(), "dd: invalid or oversized obs `{v}` (max 64M)");
                    return 1;
                }
            },
            "count" => count = parse_dd_size(v).ok(),
            "skip" | "iseek" => skip = parse_dd_size(v).unwrap_or(0),
            "seek" | "oseek" => seek = parse_dd_size(v).unwrap_or(0),
            "conv" => {
                for item in v.split(',') {
                    match item {
                        "notrunc" => notrunc = true,
                        "sync" => conv_sync = true,
                        "ucase" => conv_ucase = true,
                        "lcase" => conv_lcase = true,
                        "fsync" => conv_fsync = true,
                        _ => {}
                    }
                }
            }
            "status" => {
                if v == "none" {
                    status_none = true;
                }
            }
            _ => {
                let _ = writeln!(io::stderr(), "dd: unrecognized operand `{a}`");
                return 1;
            }
        }
    }

    let mut reader: Box<dyn Read> = match if_path {
        Some(ref p) => match File::open(p) {
            Ok(mut f) => {
                if skip > 0 {
                    let off = skip.saturating_mul(ibs as u64);
                    if f.seek(SeekFrom::Start(off)).is_err() {
                        // Unseekable input (e.g. pipe/char dev): discard bytes
                        let mut rem = off;
                        let mut discard = vec![0u8; ibs.min(65536)];
                        while rem > 0 {
                            let to_read = (rem as usize).min(discard.len());
                            let Ok(n) = f.read(&mut discard[..to_read]) else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            rem -= n as u64;
                        }
                    }
                }
                Box::new(f)
            }
            Err(e) => {
                let _ = writeln!(io::stderr(), "dd: opening `{p}`: {e}");
                return 1;
            }
        },
        None => {
            let mut stdin = io::stdin();
            if skip > 0 {
                let mut rem = skip.saturating_mul(ibs as u64);
                let mut discard = vec![0u8; ibs.min(65536)];
                while rem > 0 {
                    let to_read = (rem as usize).min(discard.len());
                    let Ok(n) = stdin.read(&mut discard[..to_read]) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    rem -= n as u64;
                }
            }
            Box::new(stdin)
        }
    };

    let mut out_file: Option<File> = match of_path {
        Some(ref p) => {
            let mut oo = OpenOptions::new();
            oo.create(true).write(true);
            if !notrunc && seek == 0 {
                oo.truncate(true);
            }
            match oo.open(p) {
                Ok(mut f) => {
                    if seek > 0 {
                        let _ = f.seek(SeekFrom::Start(seek.saturating_mul(obs as u64)));
                    }
                    Some(f)
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "dd: opening `{p}`: {e}");
                    return 1;
                }
            }
        }
        None => None,
    };

    let t0 = Instant::now();
    let mut buf = vec![0u8; ibs];
    let mut full_in = 0u64;
    let mut part_in = 0u64;
    let mut total_bytes = 0u64;
    let limit = count.unwrap_or(u64::MAX);

    for _ in 0..limit {
        let mut n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) => {
                let _ = writeln!(io::stderr(), "dd: read error: {e}");
                return 1;
            }
        };
        if n == ibs {
            full_in += 1;
        } else {
            part_in += 1;
            if conv_sync {
                buf[n..ibs].fill(0);
                n = ibs;
            }
        }
        if conv_ucase {
            for b in &mut buf[..n] {
                b.make_ascii_uppercase();
            }
        } else if conv_lcase {
            for b in &mut buf[..n] {
                b.make_ascii_lowercase();
            }
        }

        let wres = match out_file {
            Some(ref mut f) => f.write_all(&buf[..n]),
            None => io::stdout().write_all(&buf[..n]),
        };
        if let Err(e) = wres {
            let _ = writeln!(io::stderr(), "dd: write error: {e}");
            return 1;
        }
        total_bytes += n as u64;
    }

    if let Some(ref mut f) = out_file {
        let _ = f.flush();
        if conv_fsync {
            let _ = f.sync_all();
        }
    } else {
        let _ = io::stdout().flush();
    }

    if !status_none {
        let secs = t0.elapsed().as_secs_f64().max(1e-6);
        let rate = total_bytes as f64 / secs;
        let _ = writeln!(
            io::stderr(),
            "{full_in}+{part_in} records in\n{full_in}+{part_in} records out\n{total_bytes} bytes copied, {secs:.6} s, {:.1} MB/s",
            rate / 1_000_000.0
        );
    }
    0
}

// ============================================================================
// 8 & 9. `mount` & `umount`
// ============================================================================

pub fn run_mount(args: &[String]) -> i64 {
    let mut fstype: Option<String> = None;
    let mut opts_str = String::new();
    let mut bind_flag = false;
    let mut rdonly = false;
    let mut pos_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-t" if i + 1 < args.len() => {
                fstype = Some(args[i + 1].clone());
                i += 2;
            }
            "-o" if i + 1 < args.len() => {
                opts_str = args[i + 1].clone();
                i += 2;
            }
            "-B" | "--bind" => {
                bind_flag = true;
                i += 1;
            }
            "-r" => {
                rdonly = true;
                i += 1;
            }
            "-w" => {
                i += 1;
            }
            a => {
                pos_args.push(a.to_string());
                i += 1;
            }
        }
    }

    // No positional args -> list `/proc/mounts`
    if pos_args.is_empty() {
        let Ok(text) = fs::read_to_string("/proc/mounts") else {
            let _ = writeln!(io::stderr(), "mount: cannot read /proc/mounts");
            return 1;
        };
        let mut out = String::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 {
                continue;
            }
            if let Some(ref ft) = fstype
                && f[2] != ft
            {
                continue;
            }
            out.push_str(&format!("{} on {} type {} ({})\n", f[0], f[1], f[2], f[3]));
        }
        write_out(&out);
        return 0;
    }

    #[cfg(all(unix, target_os = "linux"))]
    {
        if pos_args.len() < 2 {
            let _ = writeln!(
                io::stderr(),
                "mount: usage: mount [-t TYPE] [-o OPTS] [--bind] SOURCE TARGET"
            );
            return 2;
        }
        let mut flags: u64 = 0;
        if rdonly {
            flags |= 1; // MS_RDONLY
        }
        if bind_flag {
            flags |= 4096; // MS_BIND
        }
        let mut extra_data = Vec::new();
        for opt in opts_str.split(',').filter(|s| !s.is_empty()) {
            match opt {
                "ro" => flags |= 1,
                "nosuid" => flags |= 2,
                "nodev" => flags |= 4,
                "noexec" => flags |= 8,
                "sync" => flags |= 16,
                "remount" => flags |= 32,
                "noatime" => flags |= 1024,
                "bind" => flags |= 4096,
                "rbind" => flags |= 4096 | 16384,
                other => extra_data.push(other),
            }
        }
        let Ok(c_src) = CString::new(pos_args[0].as_str()) else {
            return 1;
        };
        let Ok(c_tgt) = CString::new(pos_args[1].as_str()) else {
            return 1;
        };
        let c_fs = fstype.and_then(|s| CString::new(s).ok());
        let data_s = extra_data.join(",");
        let c_data = if data_s.is_empty() {
            None
        } else {
            CString::new(data_s).ok()
        };
        let rc = unsafe {
            mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_fs.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                flags,
                c_data
                    .as_ref()
                    .map_or(std::ptr::null(), |c| c.as_ptr().cast()),
            )
        };
        if rc != 0 {
            let _ = writeln!(io::stderr(), "mount: {}", io::Error::last_os_error());
            return 1;
        }
        0
    }
    #[cfg(not(all(unix, target_os = "linux")))]
    {
        let _ = (opts_str, bind_flag, rdonly);
        let _ = writeln!(io::stderr(), "mount: mounting is only supported on Linux");
        1
    }
}

pub fn run_umount(args: &[String]) -> i64 {
    let mut flags = 0i32;
    let mut targets = Vec::new();
    for a in args {
        match a.as_str() {
            "-f" => flags |= 1, // MNT_FORCE
            "-l" => flags |= 2, // MNT_DETACH
            a if a.starts_with('-') => {}
            a => targets.push(a),
        }
    }
    if targets.is_empty() {
        let _ = writeln!(io::stderr(), "umount: usage: umount [-f] [-l] TARGET...");
        return 2;
    }
    #[cfg(all(unix, target_os = "linux"))]
    {
        let mut rc = 0;
        for tgt in targets {
            let Ok(c_tgt) = CString::new(tgt) else {
                rc = 1;
                continue;
            };
            if unsafe { umount2(c_tgt.as_ptr(), flags) } != 0 {
                let _ = writeln!(
                    io::stderr(),
                    "umount: {tgt}: {}",
                    io::Error::last_os_error()
                );
                rc = 1;
            }
        }
        rc
    }
    #[cfg(not(all(unix, target_os = "linux")))]
    {
        let _ = flags;
        1
    }
}

// ============================================================================
// 10. `lsof` — List Open Files & Sockets Across `/proc/<pid>/fd`
// ============================================================================

fn build_socket_inode_desc() -> HashMap<u64, String> {
    let mut map = HashMap::new();
    for (proto, path, is_v6) in [
        ("TCP", "/proc/net/tcp", false),
        ("TCP6", "/proc/net/tcp6", true),
        ("UDP", "/proc/net/udp", false),
        ("UDP6", "/proc/net/udp6", true),
    ] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let Ok(ino) = f[9].parse::<u64>() else {
                continue;
            };
            let decode_ep = |s: &str| -> String {
                let Some((ip_h, port_h)) = s.split_once(':') else {
                    return s.to_string();
                };
                let port = u16::from_str_radix(port_h, 16).unwrap_or(0);
                let ip = if is_v6 {
                    if ip_h.len() == 32 {
                        let mut b = [0u8; 16];
                        for w in 0..4 {
                            let word =
                                u32::from_str_radix(&ip_h[w * 8..w * 8 + 8], 16).unwrap_or(0);
                            b[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
                        }
                        format!("[{}]", Ipv6Addr::from(b))
                    } else {
                        ip_h.to_string()
                    }
                } else {
                    u32::from_str_radix(ip_h, 16)
                        .map(|v| Ipv4Addr::from(v.to_le_bytes()).to_string())
                        .unwrap_or_else(|_| ip_h.to_string())
                };
                format!("{ip}:{port}")
            };
            let local = decode_ep(f[1]);
            let remote = decode_ep(f[2]);
            let desc = if f[3] == "0A" {
                format!("{proto} {local} (LISTEN)")
            } else {
                format!("{proto} {local}->{remote}")
            };
            map.insert(ino, desc);
        }
    }
    map
}

pub fn run_lsof(args: &[String]) -> i64 {
    let mut filter_pid: Option<u32> = None;
    let mut filter_net: Option<String> = None;
    let mut filter_user: Option<String> = None;
    let mut filter_path: Option<String> = None;
    let mut terse = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" if i + 1 < args.len() => {
                filter_pid = args[i + 1].parse().ok();
                i += 2;
            }
            "-i" => {
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    filter_net = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    filter_net = Some(String::new());
                    i += 1;
                }
            }
            "-u" if i + 1 < args.len() => {
                filter_user = Some(args[i + 1].clone());
                i += 2;
            }
            "-t" => {
                terse = true;
                i += 1;
            }
            "-n" | "-P" => {
                i += 1;
            }
            a if a.starts_with("-i") => {
                filter_net = Some(a[2..].to_string());
                i += 1;
            }
            a if a.starts_with('-') => {
                i += 1;
            }
            a => {
                filter_path = Some(a.to_string());
                i += 1;
            }
        }
    }

    let sock_map = build_socket_inode_desc();
    let Ok(rd) = fs::read_dir("/proc") else {
        let _ = writeln!(io::stderr(), "lsof: cannot read /proc");
        return 1;
    };

    let mut pids: Vec<u32> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
        .collect();
    pids.sort();

    let mut out = String::new();
    let mut matched_pids = Vec::new();
    if !terse {
        out.push_str(&format!(
            "{:<15} {:>7} {:<10} {:>5} {:<8} {}\n",
            "COMMAND", "PID", "USER", "FD", "TYPE", "NAME"
        ));
    }

    for pid in pids {
        if let Some(fp) = filter_pid
            && pid != fp
        {
            continue;
        }
        let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".to_string());
        let uid = fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|st| {
                st.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|u| u.parse::<i64>().ok())
            })
            .unwrap_or(0);
        let user = sys_username(uid);
        if let Some(ref fu) = filter_user
            && &user != fu
            && uid.to_string() != *fu
        {
            continue;
        }

        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let mut fd_list: Vec<(String, PathBuf)> = fds
            .flatten()
            .filter_map(|ent| {
                let fd_name = ent.file_name().to_string_lossy().into_owned();
                let link = fs::read_link(ent.path()).ok()?;
                Some((fd_name, link))
            })
            .collect();
        fd_list.sort_by_key(|(f, _)| f.parse::<u32>().unwrap_or(u32::MAX));

        for (fd_name, target) in fd_list {
            let tstr = target.display().to_string();
            let (ty, display_name) = if let Some(rest) = tstr.strip_prefix("socket:[")
                && let Some(ino_s) = rest.strip_suffix(']')
                && let Ok(ino) = ino_s.parse::<u64>()
            {
                let desc = sock_map
                    .get(&ino)
                    .cloned()
                    .unwrap_or_else(|| format!("socket:[{ino}]"));
                ("SOCK", desc)
            } else if tstr.starts_with("pipe:[") {
                ("FIFO", tstr)
            } else if tstr.starts_with("anon_inode:") {
                ("ANON", tstr)
            } else if Path::new(&tstr).is_dir() {
                ("DIR", tstr)
            } else {
                ("REG", tstr)
            };

            if let Some(ref net_f) = filter_net {
                if ty != "SOCK" {
                    continue;
                }
                if !net_f.is_empty() && !display_name.contains(net_f.as_str()) {
                    continue;
                }
            }
            if let Some(ref pf) = filter_path
                && !display_name.contains(pf.as_str())
            {
                continue;
            }

            if terse {
                if matched_pids.last() != Some(&pid) {
                    matched_pids.push(pid);
                    out.push_str(&format!("{pid}\n"));
                }
            } else {
                let c_trunc: String = comm.chars().take(15).collect();
                let u_trunc: String = user.chars().take(10).collect();
                out.push_str(&format!(
                    "{:<15} {:>7} {:<10} {:>5} {:<8} {}\n",
                    c_trunc, pid, u_trunc, fd_name, ty, display_name
                ));
            }
        }
    }
    write_out(&out);
    0
}

// ============================================================================
// 11. `top` — Live Interactive & Batch Process Monitor (`/proc`)
// ============================================================================

struct ProcSnap {
    pid: u32,
    user: String,
    state: char,
    rss_kb: u64,
    cpu_ticks: u64,
    cpu_pct: f64,
    mem_pct: f64,
    cmd: String,
}

fn read_total_cpu_ticks() -> u64 {
    let Ok(s) = fs::read_to_string("/proc/stat") else {
        return 1;
    };
    let Some(first) = s.lines().next() else {
        return 1;
    };
    first
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .sum::<u64>()
        .max(1)
}

fn read_meminfo_kb() -> (u64, u64, u64) {
    let mut total = 1u64;
    let mut avail = 0u64;
    let mut free = 0u64;
    if let Ok(s) = fs::read_to_string("/proc/meminfo") {
        for line in s.lines() {
            let mut it = line.split_whitespace();
            let key = it.next().unwrap_or("");
            let val = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            match key {
                "MemTotal:" => total = val.max(1),
                "MemAvailable:" => avail = val,
                "MemFree:" => free = val,
                _ => {}
            }
        }
    }
    (total, free, avail)
}

fn snapshot_procs(
    prev_ticks: &HashMap<u32, u64>,
    delta_total: u64,
    mem_total_kb: u64,
    ncpu: f64,
) -> (Vec<ProcSnap>, HashMap<u32, u64>) {
    let mut list = Vec::new();
    let mut cur_ticks = HashMap::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return (list, cur_ticks);
    };
    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(lp) = stat.find('(') else {
            continue;
        };
        let Some(rp) = stat.rfind(')') else {
            continue;
        };
        let comm = &stat[lp + 1..rp];
        let rest: Vec<&str> = stat[rp + 2..].split_whitespace().collect();
        if rest.len() < 22 {
            continue;
        }
        let state = rest[0].chars().next().unwrap_or('?');
        let utime: u64 = rest[11].parse().unwrap_or(0);
        let stime: u64 = rest[12].parse().unwrap_or(0);
        let rss_pages: u64 = rest[21].parse().unwrap_or(0);
        let rss_kb = rss_pages * 4;
        let ticks = utime + stime;
        cur_ticks.insert(pid, ticks);
        let delta_p = ticks.saturating_sub(prev_ticks.get(&pid).copied().unwrap_or(ticks));
        let cpu_pct = if delta_total > 0 {
            (delta_p as f64 / delta_total as f64) * 100.0 * ncpu
        } else {
            0.0
        };
        let mem_pct = (rss_kb as f64 / mem_total_kb as f64) * 100.0;
        let uid = fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|st| {
                st.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|u| u.parse::<i64>().ok())
            })
            .unwrap_or(0);
        let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .map(|b| {
                b.split(|&x| x == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("[{comm}]"));

        list.push(ProcSnap {
            pid,
            user: sys_username(uid),
            state,
            rss_kb,
            cpu_ticks: ticks,
            cpu_pct,
            mem_pct,
            cmd: cmdline,
        });
    }
    (list, cur_ticks)
}

pub fn run_top(args: &[String]) -> i64 {
    let mut batch = io_isatty(1) == 0;
    let mut iterations: Option<u32> = None;
    let mut delay_secs = 1.5f64;
    let mut sort_mode = 'P'; // P=CPU, M=MEM, N=PID

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-b" => {
                batch = true;
                i += 1;
            }
            "-n" if i + 1 < args.len() => {
                iterations = args[i + 1].parse().ok();
                i += 2;
            }
            "-d" if i + 1 < args.len() => {
                delay_secs = args[i + 1].parse::<f64>().unwrap_or(1.5).max(0.1);
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    if batch && iterations.is_none() {
        iterations = Some(1);
    }

    let ncpu = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);

    let mut prev_total = read_total_cpu_ticks();
    let (mem_total, _, _) = read_meminfo_kb();
    let (_, mut prev_procs) = snapshot_procs(&HashMap::new(), 1, mem_total, ncpu);

    if !batch {
        crate::tui_core::tui_enter();
    } else {
        std::thread::sleep(Duration::from_millis(120));
    }

    let max_iter = iterations.unwrap_or(u32::MAX);
    for iter in 0..max_iter {
        let cur_total = read_total_cpu_ticks();
        let delta_total = cur_total.saturating_sub(prev_total).max(1);
        let (mtot, mfree, mavail) = read_meminfo_kb();
        let mused = mtot.saturating_sub(mavail);
        let load = fs::read_to_string("/proc/loadavg")
            .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(", "))
            .unwrap_or_else(|_| "0.00, 0.00, 0.00".to_string());

        let (mut procs, next_map) = snapshot_procs(&prev_procs, delta_total, mtot, ncpu);
        prev_total = cur_total;
        prev_procs = next_map;

        match sort_mode {
            'M' => procs.sort_by_key(|a| std::cmp::Reverse(a.rss_kb)),
            'N' => procs.sort_by_key(|a| a.pid),
            _ => procs.sort_by(|a, b| {
                b.cpu_pct
                    .total_cmp(&a.cpu_pct)
                    .then_with(|| b.cpu_ticks.cmp(&a.cpu_ticks))
            }),
        }

        let rows = if batch {
            25
        } else {
            tty_rows().max(10) as usize
        };
        let cols = tty_cols().max(60) as usize;
        let running = procs.iter().filter(|p| p.state == 'R').count();

        let mut frame = String::new();
        frame.push_str(&format!(
            "tekbox top - load average: {load} | Tasks: {} total, {running} running\n",
            procs.len()
        ));
        frame.push_str(&format!(
            "MiB Mem : {:>7.1} total, {:>7.1} free, {:>7.1} used, {:>7.1} avail | sort: [P]CPU [M]MEM [N]PID [q]uit\n\n",
            mtot as f64 / 1024.0,
            mfree as f64 / 1024.0,
            mused as f64 / 1024.0,
            mavail as f64 / 1024.0
        ));
        frame.push_str(&format!(
            "{:>7} {:<10} {:>1} {:>6} {:>6} {:>9} {}\n",
            "PID", "USER", "S", "%CPU", "%MEM", "RSS(KiB)", "COMMAND"
        ));

        let max_lines = rows.saturating_sub(5).max(5);
        for p in procs.iter().take(max_lines) {
            let user_s: String = p.user.chars().take(10).collect();
            let cmd_max = cols.saturating_sub(48).max(12);
            let cmd_s: String = p.cmd.chars().take(cmd_max).collect();
            frame.push_str(&format!(
                "{:>7} {:<10} {} {:>6.1} {:>6.1} {:>9} {}\n",
                p.pid, user_s, p.state, p.cpu_pct, p.mem_pct, p.rss_kb, cmd_s
            ));
        }

        if batch {
            write_out(&frame);
            if iter + 1 < max_iter {
                std::thread::sleep(Duration::from_secs_f64(delay_secs));
            }
        } else {
            crate::tui_core::tui_render(&frame);
            let key = crate::tui_core::tui_read_key((delay_secs * 1000.0) as i64);
            match key.as_str() {
                "q" | "Q" | "ctrl-c" | "esc" => break,
                "P" | "p" => sort_mode = 'P',
                "M" | "m" => sort_mode = 'M',
                "N" | "n" => sort_mode = 'N',
                _ => {}
            }
        }
    }

    if !batch {
        crate::tui_core::tui_leave();
    }
    0
}

// ============================================================================
// 12. `chown` — Change File Owner and Group
// ============================================================================

fn lookup_uid(spec: &str) -> Option<u32> {
    if let Ok(n) = spec.parse::<u32>() {
        return Some(n);
    }
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(spec) {
            return parts.nth(1)?.parse().ok();
        }
    }
    None
}

fn lookup_gid(spec: &str) -> Option<u32> {
    if let Ok(n) = spec.parse::<u32>() {
        return Some(n);
    }
    let text = fs::read_to_string("/etc/group").ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(spec) {
            return parts.nth(1)?.parse().ok();
        }
    }
    None
}

pub fn run_chown(args: &[String]) -> i64 {
    let mut recursive = false;
    let mut no_deref = false;
    let mut pos = Vec::new();
    for a in args {
        if a.starts_with('-') && pos.is_empty() && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'R' => recursive = true,
                    'h' => no_deref = true,
                    _ => {}
                }
            }
        } else {
            pos.push(a.as_str());
        }
    }
    if pos.len() < 2 {
        let _ = writeln!(
            io::stderr(),
            "chown: usage: chown [-R] [-h] OWNER[:GROUP] FILE..."
        );
        return 1;
    }
    let spec = pos[0];
    let (u_part, g_part) = match spec.split_once(':').or_else(|| spec.split_once('.')) {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    let uid = if u_part.is_empty() {
        u32::MAX
    } else {
        match lookup_uid(u_part) {
            Some(u) => u,
            None => {
                let _ = writeln!(io::stderr(), "chown: invalid user `{u_part}`");
                return 1;
            }
        }
    };
    let gid = match g_part {
        None | Some("") => u32::MAX,
        Some(g) => match lookup_gid(g) {
            Some(v) => v,
            None => {
                let _ = writeln!(io::stderr(), "chown: invalid group `{g}`");
                return 1;
            }
        },
    };

    #[cfg(unix)]
    {
        fn apply_one(p: &Path, uid: u32, gid: u32, recursive: bool, no_deref: bool) -> i64 {
            let Ok(cs) = CString::new(p.to_string_lossy().as_bytes()) else {
                return 1;
            };
            let rc = unsafe {
                if no_deref {
                    lchown(cs.as_ptr(), uid, gid)
                } else {
                    chown(cs.as_ptr(), uid, gid)
                }
            };
            let mut ret = if rc == 0 {
                0
            } else {
                let _ = writeln!(
                    io::stderr(),
                    "chown: {}: {}",
                    p.display(),
                    io::Error::last_os_error()
                );
                1
            };
            // Never traverse directory symlinks during `chown -R` (prevents symlink privilege escalation).
            let is_real_dir = fs::symlink_metadata(p)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false);
            if recursive
                && is_real_dir
                && let Ok(rd) = fs::read_dir(p)
            {
                for ent in rd.flatten() {
                    if apply_one(&ent.path(), uid, gid, true, true) != 0 {
                        ret = 1;
                    }
                }
            }
            ret
        }
        let mut rc = 0;
        for f in &pos[1..] {
            if apply_one(Path::new(f), uid, gid, recursive, no_deref) != 0 {
                rc = 1;
            }
        }
        rc
    }
    #[cfg(not(unix))]
    {
        let _ = (uid, gid, recursive, no_deref);
        0
    }
}

// ============================================================================
// 13. `rmdir` — Remove Empty Directories
// ============================================================================

pub fn run_rmdir(args: &[String]) -> i64 {
    let mut parents = false;
    let mut ignore_non_empty = false;
    let mut dirs = Vec::new();
    for a in args {
        match a.as_str() {
            "-p" | "--parents" => parents = true,
            "--ignore-fail-on-non-empty" => ignore_non_empty = true,
            a if a.starts_with('-') => {}
            a => dirs.push(a),
        }
    }
    if dirs.is_empty() {
        let _ = writeln!(io::stderr(), "rmdir: missing operand");
        return 1;
    }
    let mut rc = 0;
    for d in dirs {
        let mut cur = Some(Path::new(d));
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p == Path::new("/") || p == Path::new(".") {
                break;
            }
            if let Err(e) = fs::remove_dir(p) {
                if !ignore_non_empty {
                    let _ = writeln!(
                        io::stderr(),
                        "rmdir: failed to remove `{}`: {e}",
                        p.display()
                    );
                    rc = 1;
                }
                break;
            }
            cur = if parents { p.parent() } else { None };
        }
    }
    rc
}

// ============================================================================
// 14. `cmp` — Byte-by-Byte Binary File Comparison
// ============================================================================

pub fn run_cmp(args: &[String]) -> i64 {
    let mut silent = false;
    let mut verbose = false;
    let mut limit: Option<u64> = None;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" | "--quiet" | "--silent" => {
                silent = true;
                i += 1;
            }
            "-l" | "--verbose" => {
                verbose = true;
                i += 1;
            }
            "-n" if i + 1 < args.len() => {
                limit = parse_dd_size(&args[i + 1]).ok();
                i += 2;
            }
            a if a.starts_with('-') && a.len() > 1 => {
                i += 1;
            }
            a => {
                files.push(a);
                i += 1;
            }
        }
    }
    if files.len() < 2 {
        let _ = writeln!(
            io::stderr(),
            "cmp: usage: cmp [-s|-l] [-n LIMIT] FILE1 FILE2"
        );
        return 2;
    }

    let read_all = |p: &str| -> io::Result<Vec<u8>> {
        if p == "-" {
            let mut v = Vec::new();
            io::stdin().read_to_end(&mut v)?;
            Ok(v)
        } else {
            fs::read(p)
        }
    };
    let a = match read_all(files[0]) {
        Ok(v) => v,
        Err(e) => {
            if !silent {
                let _ = writeln!(io::stderr(), "cmp: {}: {e}", files[0]);
            }
            return 2;
        }
    };
    let b = match read_all(files[1]) {
        Ok(v) => v,
        Err(e) => {
            if !silent {
                let _ = writeln!(io::stderr(), "cmp: {}: {e}", files[1]);
            }
            return 2;
        }
    };

    let max_n = limit.unwrap_or(u64::MAX) as usize;
    let a = &a[..a.len().min(max_n)];
    let b = &b[..b.len().min(max_n)];
    let min_len = a.len().min(b.len());

    let mut line = 1u64;
    let mut differed = false;
    for idx in 0..min_len {
        if a[idx] != b[idx] {
            differed = true;
            if silent {
                return 1;
            }
            if verbose {
                write_out(&format!("{} {:3o} {:3o}\n", idx + 1, a[idx], b[idx]));
            } else {
                write_out(&format!(
                    "{} {} differ: byte {}, line {line}\n",
                    files[0],
                    files[1],
                    idx + 1
                ));
                return 1;
            }
        }
        if a[idx] == b'\n' {
            line += 1;
        }
    }
    if a.len() != b.len() {
        if !silent {
            let shorter = if a.len() < b.len() {
                files[0]
            } else {
                files[1]
            };
            let _ = writeln!(io::stderr(), "cmp: EOF on {shorter} after byte {min_len}");
        }
        return 1;
    }
    i64::from(differed)
}

// ============================================================================
// 15. `sysctl` — Read/Write Kernel Parameters (`/proc/sys`)
// ============================================================================

fn sysctl_walk(dir: &Path, prefix: &str, values_only: bool, out: &mut String) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let name = ent.file_name().to_string_lossy().into_owned();
        let key = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        let p = ent.path();
        if p.is_dir() {
            sysctl_walk(&p, &key, values_only, out);
        } else if let Ok(val) = fs::read_to_string(&p) {
            for line in val.lines() {
                if values_only {
                    out.push_str(&format!("{line}\n"));
                } else {
                    out.push_str(&format!("{key} = {line}\n"));
                }
            }
        }
    }
}

pub fn run_sysctl(args: &[String]) -> i64 {
    let mut show_all = false;
    let mut values_only = false;
    let mut items = Vec::new();
    for a in args {
        match a.as_str() {
            "-a" | "--all" => show_all = true,
            "-n" | "--values" => values_only = true,
            "-w" | "-q" | "-e" => {}
            a if a.starts_with('-') => {}
            a => items.push(a),
        }
    }

    if show_all {
        let mut out = String::new();
        sysctl_walk(Path::new("/proc/sys"), "", values_only, &mut out);
        write_out(&out);
        return 0;
    }
    if items.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "sysctl: usage: sysctl [-a] [-n] [-w] KEY[=VAL]..."
        );
        return 1;
    }

    let mut rc = 0;
    let proc_sys = Path::new("/proc/sys");
    for item in items {
        if let Some((key, val)) = item.split_once('=') {
            let trimmed_key = key.trim();
            let rel = trimmed_key.replace('.', "/");
            if rel.is_empty()
                || rel.starts_with('/')
                || rel.contains('\0')
                || Path::new(&rel)
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                let _ = writeln!(io::stderr(), "sysctl: invalid key `{trimmed_key}`");
                rc = 1;
                continue;
            }
            let Ok(path) = crate::linux_sys::resolve_beneath(proc_sys, Path::new(&rel)) else {
                let _ = writeln!(
                    io::stderr(),
                    "sysctl: key escapes /proc/sys: `{trimmed_key}`"
                );
                rc = 1;
                continue;
            };
            if let Err(e) = fs::write(&path, format!("{}\n", val.trim())) {
                let _ = writeln!(io::stderr(), "sysctl: setting `{key}`: {e}");
                rc = 1;
            } else if !values_only {
                write_out(&format!("{} = {}\n", trimmed_key, val.trim()));
            }
        } else {
            let trimmed_item = item.trim();
            let rel = trimmed_item.replace('.', "/");
            if rel.is_empty()
                || rel.starts_with('/')
                || rel.contains('\0')
                || Path::new(&rel)
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                let _ = writeln!(io::stderr(), "sysctl: invalid key `{trimmed_item}`");
                rc = 1;
                continue;
            }
            let Ok(path) = crate::linux_sys::resolve_beneath(proc_sys, Path::new(&rel)) else {
                let _ = writeln!(
                    io::stderr(),
                    "sysctl: key escapes /proc/sys: `{trimmed_item}`"
                );
                rc = 1;
                continue;
            };
            match fs::read_to_string(&path) {
                Ok(val) => {
                    for line in val.lines() {
                        if values_only {
                            write_out(&format!("{line}\n"));
                        } else {
                            write_out(&format!("{item} = {line}\n"));
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sysctl: cannot stat `{item}`: {e}");
                    rc = 1;
                }
            }
        }
    }
    rc
}

// ============================================================================
// 16. `dmesg` — Kernel Ring Buffer Reader
// ============================================================================

pub fn run_dmesg(args: &[String]) -> i64 {
    let clear_after = args.iter().any(|a| a == "-c" || a == "--read-clear");
    #[cfg(all(unix, target_os = "linux"))]
    {
        // SYSLOG_ACTION_SIZE_BUFFER = 10, READ_ALL = 3, READ_CLEAR = 4
        let sz = unsafe { klogctl(10, std::ptr::null_mut(), 0) };
        let cap = if sz > 0 {
            (sz as usize).min(4 * 1024 * 1024)
        } else {
            262_144
        };
        let mut buf = vec![0u8; cap];
        let action = if clear_after { 4 } else { 3 };
        let n = unsafe { klogctl(action, buf.as_mut_ptr(), buf.len() as i32) };
        if n >= 0 {
            let text = String::from_utf8_lossy(&buf[..n as usize]);
            write_out(&text);
            if !text.ends_with('\n') && !text.is_empty() {
                write_out("\n");
            }
            return 0;
        }
        let err = io::Error::last_os_error();
        let _ = writeln!(
            io::stderr(),
            "dmesg: read kernel buffer failed: {err} (requires CAP_SYSLOG / dmesg_restrict=0)"
        );
        1
    }
    #[cfg(not(all(unix, target_os = "linux")))]
    {
        let _ = clear_after;
        let _ = writeln!(io::stderr(), "dmesg: only supported on Linux");
        1
    }
}

// ============================================================================
// 17. `chroot` — Run Command With Special Root Directory
// ============================================================================

pub fn run_chroot(args: &[String]) -> i64 {
    if args.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "chroot: usage: chroot NEWROOT [COMMAND [ARGS...]]"
        );
        return 125;
    }
    #[cfg(unix)]
    {
        let Ok(c_root) = CString::new(args[0].as_str()) else {
            return 125;
        };
        if unsafe { chroot(c_root.as_ptr()) } != 0 {
            let _ = writeln!(
                io::stderr(),
                "chroot: {}: {}",
                args[0],
                io::Error::last_os_error()
            );
            return 125;
        }
        let slash = CString::new("/").unwrap();
        if unsafe { chdir(slash.as_ptr()) } != 0 {
            let _ = writeln!(
                io::stderr(),
                "chroot: chdir(/): {}",
                io::Error::last_os_error()
            );
            return 125;
        }
        let cmd: Vec<String> = if args.len() > 1 {
            args[1..].to_vec()
        } else {
            vec!["/bin/sh".to_string(), "-i".to_string()]
        };
        let Ok(c_args) = cmd
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect::<Result<Vec<_>, _>>()
        else {
            let _ = writeln!(io::stderr(), "chroot: argument contains interior NUL byte");
            return 125;
        };
        if c_args.is_empty() {
            return 125;
        }
        let mut ptrs: Vec<*const core::ffi::c_char> = c_args.iter().map(|c| c.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        unsafe {
            execvp(c_args[0].as_ptr(), ptrs.as_ptr());
        }
        let _ = writeln!(
            io::stderr(),
            "chroot: failed to run `{}`: {}",
            cmd[0],
            io::Error::last_os_error()
        );
        127
    }
    #[cfg(not(unix))]
    {
        1
    }
}

// ============================================================================
// 18. `nohup` — Run Command Immune to SIGHUP
// ============================================================================

pub fn run_nohup(args: &[String]) -> i64 {
    if args.is_empty() {
        let _ = writeln!(io::stderr(), "nohup: missing operand");
        return 125;
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::IntoRawFd;
        // Ignore SIGHUP (1) -> SIG_IGN = 1
        unsafe {
            signal(1, 1);
        }
        if io_isatty(1) != 0 {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open("nohup.out")
                .or_else(|_| {
                    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(format!("{home}/nohup.out"))
                });
            if let Ok(file) = f {
                let _ = writeln!(
                    io::stderr(),
                    "nohup: ignoring input and appending output to 'nohup.out'"
                );
                let raw = file.into_raw_fd();
                unsafe {
                    dup2(raw, 1);
                    if io_isatty(2) != 0 {
                        dup2(raw, 2);
                    }
                    close(raw);
                }
            }
        }
        let Ok(c_args) = args
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect::<Result<Vec<_>, _>>()
        else {
            let _ = writeln!(io::stderr(), "nohup: argument contains interior NUL byte");
            return 125;
        };
        if c_args.is_empty() {
            return 125;
        }
        let mut ptrs: Vec<*const core::ffi::c_char> = c_args.iter().map(|c| c.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        unsafe {
            execvp(c_args[0].as_ptr(), ptrs.as_ptr());
        }
        let _ = writeln!(
            io::stderr(),
            "nohup: failed to run `{}`: {}",
            args[0],
            io::Error::last_os_error()
        );
        127
    }
    #[cfg(not(unix))]
    {
        1
    }
}

// ============================================================================
// 19. `od` — Octal, Hex, Decimal & Character Dump
// ============================================================================

#[derive(Clone, Copy)]
enum OdFmt {
    Oct2,
    Oct1,
    Hex1,
    Hex2,
    Hex4,
    Dec4,
    U1,
    Char,
}

pub fn run_od(args: &[String]) -> i64 {
    let mut addr_radix = 'o';
    let mut fmt = OdFmt::Oct2;
    let mut skip = 0usize;
    let mut limit: Option<usize> = None;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-A" if i + 1 < args.len() => {
                addr_radix = args[i + 1].chars().next().unwrap_or('o');
                i += 2;
            }
            "-t" if i + 1 < args.len() => {
                fmt = match args[i + 1].as_str() {
                    "o1" => OdFmt::Oct1,
                    "o2" | "o" => OdFmt::Oct2,
                    "x1" => OdFmt::Hex1,
                    "x2" | "x" => OdFmt::Hex2,
                    "x4" => OdFmt::Hex4,
                    "d4" | "d" => OdFmt::Dec4,
                    "u1" => OdFmt::U1,
                    "c" | "a" => OdFmt::Char,
                    _ => OdFmt::Oct2,
                };
                i += 2;
            }
            "-x" => {
                fmt = OdFmt::Hex2;
                i += 1;
            }
            "-b" => {
                fmt = OdFmt::Oct1;
                i += 1;
            }
            "-c" => {
                fmt = OdFmt::Char;
                i += 1;
            }
            "-j" if i + 1 < args.len() => {
                skip = parse_dd_size(&args[i + 1]).unwrap_or(0) as usize;
                i += 2;
            }
            "-N" if i + 1 < args.len() => {
                limit = parse_dd_size(&args[i + 1]).ok().map(|v| v as usize);
                i += 2;
            }
            a if a.starts_with('-') && a.len() > 1 => {
                i += 1;
            }
            a => {
                files.push(a);
                i += 1;
            }
        }
    }

    let mut data = Vec::new();
    if files.is_empty() {
        let _ = io::stdin().read_to_end(&mut data);
    } else {
        for f in files {
            if f == "-" {
                let _ = io::stdin().read_to_end(&mut data);
            } else if let Ok(bytes) = fs::read(f) {
                data.extend_from_slice(&bytes);
            } else {
                let _ = writeln!(io::stderr(), "od: {f}: cannot open");
                return 1;
            }
        }
    }

    let slice_start = skip.min(data.len());
    let slice_end = match limit {
        Some(n) => (slice_start + n).min(data.len()),
        None => data.len(),
    };
    let view = &data[slice_start..slice_end];

    let fmt_addr = |off: usize| -> String {
        match addr_radix {
            'd' => format!("{off:07}"),
            'x' => format!("{off:06x}"),
            'n' => String::new(),
            _ => format!("{off:07o}"),
        }
    };

    let mut out = String::new();
    for (row_idx, chunk) in view.chunks(16).enumerate() {
        let off = slice_start + row_idx * 16;
        out.push_str(&fmt_addr(off));
        match fmt {
            OdFmt::Oct1 => {
                for &b in chunk {
                    out.push_str(&format!(" {b:03o}"));
                }
            }
            OdFmt::Hex1 => {
                for &b in chunk {
                    out.push_str(&format!(" {b:02x}"));
                }
            }
            OdFmt::U1 => {
                for &b in chunk {
                    out.push_str(&format!(" {b:3}"));
                }
            }
            OdFmt::Oct2 => {
                for pair in chunk.chunks(2) {
                    let v = u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
                    out.push_str(&format!(" {v:06o}"));
                }
            }
            OdFmt::Hex2 => {
                for pair in chunk.chunks(2) {
                    let v = u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
                    out.push_str(&format!(" {v:04x}"));
                }
            }
            OdFmt::Hex4 => {
                for quad in chunk.chunks(4) {
                    let v = u32::from_le_bytes([
                        quad[0],
                        *quad.get(1).unwrap_or(&0),
                        *quad.get(2).unwrap_or(&0),
                        *quad.get(3).unwrap_or(&0),
                    ]);
                    out.push_str(&format!(" {v:08x}"));
                }
            }
            OdFmt::Dec4 => {
                for quad in chunk.chunks(4) {
                    let v = i32::from_le_bytes([
                        quad[0],
                        *quad.get(1).unwrap_or(&0),
                        *quad.get(2).unwrap_or(&0),
                        *quad.get(3).unwrap_or(&0),
                    ]);
                    out.push_str(&format!(" {v:11}"));
                }
            }
            OdFmt::Char => {
                for &b in chunk {
                    let s = match b {
                        0 => "  \\0".to_string(),
                        b'\n' => "  \\n".to_string(),
                        b'\r' => "  \\r".to_string(),
                        b'\t' => "  \\t".to_string(),
                        0x20..=0x7e => format!("   {}", b as char),
                        _ => format!(" {b:03o}"),
                    };
                    out.push_str(&s);
                }
            }
        }
        out.push('\n');
    }
    if addr_radix != 'n' {
        out.push_str(&fmt_addr(slice_end));
        out.push('\n');
    }
    write_out(&out);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_and_dd_size_and_route_flags_work() {
        assert_eq!(
            internet_checksum(&[0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]),
            0xf7fd
        );
        assert_eq!(parse_dd_size("1K").unwrap(), 1024);
        assert_eq!(parse_dd_size("4M").unwrap(), 4 * 1024 * 1024);
        assert_eq!(parse_dd_size("2b").unwrap(), 1024);
        assert_eq!(decode_route_flags(0x0003), "UG");
    }

    #[test]
    fn linux_net_inspectors_run_cleanly() {
        let tbl = format_ipv4_route_table(true);
        assert!(tbl.contains("Kernel IP routing table"));
        #[cfg(target_os = "linux")]
        {
            let links = collect_net_links();
            assert!(links.iter().any(|l| l.name == "lo"));
        }
    }
}
