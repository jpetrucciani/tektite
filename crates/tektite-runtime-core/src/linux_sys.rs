//! Real Linux/POSIX systems primitives with zero external crate dependencies.
//!
//! Covers:
//! - Strict `RESOLVE_BENEATH` path confinement (portable across Linux & macOS)
//! - 3-tier `back9-stub` remote mount ladder:
//!   - Tier 1: direct Linux `unshare(CLONE_NEWNS)` + `mount(2)` (`fstype = "9p"`, `trans=fd`)
//!   - Tier 2: Linux FUSE 7.x wire codec & `/dev/fuse` request dispatcher (unprivileged `CLONE_NEWUSER`)
//!   - Tier 3: zero-privilege closure materialization for locked-down `scratch`/distroless pods
//! - Rootless `hook` network namespace helpers (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS`,
//!   `/proc/self/{uid_map,gid_map}`, `/dev/net/tun` `TUNSETIFF`, isolated `resolv.conf`)
//! - POSIX `signal(SIGINT|SIGTERM|SIGWINCH)`, `ioctl(TIOCGWINSZ)`, `poll(2)`, & SSH command builder

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

/// Resolve `rel` strictly beneath `root`, blocking `..`, absolute paths, and symlink escapes
/// (including dangling symlinks and intermediate symlink chains).
pub fn resolve_beneath(root: &Path, rel: &Path) -> io::Result<PathBuf> {
    let canon_root = std::fs::canonicalize(root)?;
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    // Canonicalizing a dangling symlink fails; reject it outright so writes
                    // cannot create/overwrite files outside `root` through a dangling link.
                    let target_canon = std::fs::canonicalize(&cur).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("dangling symlink rejected: {}", rel.display()),
                        )
                    })?;
                    if !target_canon.starts_with(&canon_root) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("symlink escape rejected: {}", rel.display()),
                        ));
                    }
                    cur = target_canon;
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("path traversal rejected: {}", rel.display()),
                ));
            }
        }
    }
    if cur.exists() {
        let canon_target = std::fs::canonicalize(&cur)?;
        if !canon_target.starts_with(&canon_root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("symlink escape rejected: {}", rel.display()),
            ));
        }
        return Ok(canon_target);
    }
    if !cur.starts_with(&canon_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("path escape rejected: {}", rel.display()),
        ));
    }
    Ok(cur)
}

// ---------- Direct POSIX / Linux Syscall Bindings (Zero External Crates) ----------

static LAST_SIGNAL: AtomicI64 = AtomicI64::new(0);
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static PENDING_SIG_MASK: AtomicU64 = AtomicU64::new(0);
static SIG_CALLBACKS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
static SIG_DISPATCHER: OnceLock<()> = OnceLock::new();

#[cfg(unix)]
extern "C" fn handle_posix_signal(sig: i32) {
    LAST_SIGNAL.store(i64::from(sig), Ordering::SeqCst);
    if sig == 2 || sig == 15 {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }
    if (1..64).contains(&sig) {
        PENDING_SIG_MASK.fetch_or(1u64 << (sig as u32), Ordering::SeqCst);
    }
}

#[cfg(unix)]
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(unix)]
#[repr(C)]
struct WinSize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
    fn kill(pid: i32, sig: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    #[cfg(target_os = "linux")]
    fn unshare(flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn mount(
        source: *const core::ffi::c_char,
        target: *const core::ffi::c_char,
        filesystemtype: *const core::ffi::c_char,
        mountflags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
}

pub fn install_signals() -> i64 {
    #[cfg(unix)]
    {
        let h = handle_posix_signal as *const () as usize;
        // SAFETY: Handler only performs async-signal-safe atomic stores.
        unsafe {
            signal(2, h); // SIGINT
            signal(15, h); // SIGTERM
            signal(28, h); // SIGWINCH
        }
        1
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Resolve a signal name (`"HUP"`, `"SIGHUP"`, `"USR1"`, `"SIGPIPE"`, `"TERM"`, `"INT"`, `"2"`, etc.) to its Linux/POSIX signal number.
#[must_use]
pub fn parse_signal_num(name: &str) -> i32 {
    let up = name.trim().to_ascii_uppercase();
    let stripped = up.strip_prefix("SIG").unwrap_or(&up);
    if let Ok(n) = stripped.parse::<i32>() {
        return n;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    let sig_map = match stripped {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "FPE" => 8,
        "KILL" => 9,
        "BUS" => 10,
        "SEGV" => 11,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "STOP" => 17,
        "TSTP" => 18,
        "CONT" => 19,
        "CHLD" => 20,
        "WINCH" => 28,
        "USR1" => 30,
        "USR2" => 31,
        _ => -1,
    };
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    let sig_map = match stripped {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "CHLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "WINCH" => 28,
        _ => -1,
    };
    sig_map
}

#[must_use]
pub fn signal_name(sig: i64) -> &'static str {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        match sig {
            1 => "SIGHUP",
            2 => "SIGINT",
            3 => "SIGQUIT",
            9 => "SIGKILL",
            10 => "SIGBUS",
            13 => "SIGPIPE",
            14 => "SIGALRM",
            15 => "SIGTERM",
            17 => "SIGSTOP",
            18 => "SIGTSTP",
            19 => "SIGCONT",
            20 => "SIGCHLD",
            28 => "SIGWINCH",
            30 => "SIGUSR1",
            31 => "SIGUSR2",
            _ => "UNKNOWN",
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        match sig {
            1 => "SIGHUP",
            2 => "SIGINT",
            3 => "SIGQUIT",
            9 => "SIGKILL",
            10 => "SIGUSR1",
            12 => "SIGUSR2",
            13 => "SIGPIPE",
            14 => "SIGALRM",
            15 => "SIGTERM",
            17 => "SIGCHLD",
            18 => "SIGCONT",
            20 => "SIGTSTP",
            28 => "SIGWINCH",
            _ => "UNKNOWN",
        }
    }
}

/// Register a safe Tektite callback `fn(sig: i64) -> i64` for any POSIX signal (e.g. `SIGHUP`, `SIGUSR1`, `SIGUSR2`).
/// Callbacks run safely on a dedicated dispatcher thread, never inside raw POSIX signal context.
///
/// # Safety
/// `cb_fn_ptr` must be a valid `extern "C" fn(i64) -> i64` pointer.
pub unsafe fn on_signal(sig_spec: &str, cb_fn_ptr: usize) -> i64 {
    let sig = parse_signal_num(sig_spec);
    if !(1..64).contains(&sig)
        || cb_fn_ptr == 0
        || !crate::is_registered_callback(cb_fn_ptr, crate::CB_SIG_I64_I64)
    {
        return 0;
    }
    SIG_CALLBACKS[sig as usize].store(cb_fn_ptr as u64, Ordering::SeqCst);
    #[cfg(unix)]
    {
        let h = handle_posix_signal as *const () as usize;
        // SAFETY: `handle_posix_signal` only updates atomics.
        unsafe {
            signal(sig, h);
        }
    }
    let _ = SIG_DISPATCHER.get_or_init(|| {
        std::thread::spawn(|| {
            loop {
                let mask = PENDING_SIG_MASK.swap(0, Ordering::SeqCst);
                if mask != 0 {
                    for s in 1..64u32 {
                        if (mask & (1u64 << s)) != 0 {
                            let ptr = SIG_CALLBACKS[s as usize].load(Ordering::SeqCst) as usize;
                            if ptr != 0 {
                                // SAFETY: Caller registered valid `extern "C" fn(i64) -> i64`.
                                let cb: extern "C" fn(i64) -> i64 =
                                    unsafe { std::mem::transmute(ptr) };
                                let _ = cb(i64::from(s));
                            }
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        });
    });
    i64::from(sig)
}

/// Ignore a POSIX signal (e.g. `SIGPIPE` for clean Unix pipeline behavior).
pub fn ignore_signal(sig_spec: &str) -> i64 {
    let sig = parse_signal_num(sig_spec);
    if !(1..64).contains(&sig) {
        return 0;
    }
    #[cfg(unix)]
    {
        // SIG_IGN = 1 on Linux/POSIX
        // SAFETY: Standard POSIX `signal(sig, SIG_IGN)`.
        unsafe {
            signal(sig, 1usize);
        }
        1
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Send a POSIX signal to `pid` (returns `1` on success, `0` on failure).
pub fn send_kill(pid: i64, sig_spec: &str) -> i64 {
    let sig = parse_signal_num(sig_spec);
    if sig < 0 {
        return 0;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return 0;
        };
        if raw_pid <= 0 {
            return 0;
        }
        // SAFETY: Standard POSIX `kill(2)` with validated positive PID.
        i64::from(unsafe { kill(raw_pid, sig) } == 0)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        0
    }
}

pub fn poll_signal() -> i64 {
    let sig = LAST_SIGNAL.load(Ordering::SeqCst);
    // Keep fatal termination signals (`SIGINT`=2, `SIGTERM`=15) sticky so every
    // worker thread in a multi-worker server observes graceful shutdown cleanly.
    if sig == 2 || sig == 15 {
        return sig;
    }
    LAST_SIGNAL.swap(0, Ordering::SeqCst)
}

/// Non-destructive, sticky check for whether `SIGINT` (2) or `SIGTERM` (15) has been received.
#[must_use]
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
        || matches!(LAST_SIGNAL.load(Ordering::SeqCst), 2 | 15)
}

pub fn tty_cols() -> i64 {
    #[cfg(unix)]
    {
        let mut ws = WinSize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        #[cfg(target_os = "macos")]
        const TIOCGWINSZ: u64 = 0x4008_7468;
        #[cfg(not(target_os = "macos"))]
        const TIOCGWINSZ: u64 = 0x5413;
        // SAFETY: Valid `WinSize` pointer passed to `TIOCGWINSZ`.
        let rc = unsafe { ioctl(1, TIOCGWINSZ, &mut ws as *mut WinSize) };
        if rc == 0 && ws.ws_col > 0 {
            return i64::from(ws.ws_col);
        }
    }
    80
}

pub fn tty_rows() -> i64 {
    #[cfg(unix)]
    {
        let mut ws = WinSize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        #[cfg(target_os = "macos")]
        const TIOCGWINSZ: u64 = 0x4008_7468;
        #[cfg(not(target_os = "macos"))]
        const TIOCGWINSZ: u64 = 0x5413;
        // SAFETY: Valid `WinSize` pointer passed to `TIOCGWINSZ`.
        let rc = unsafe { ioctl(1, TIOCGWINSZ, &mut ws as *mut WinSize) };
        if rc == 0 && ws.ws_row > 0 {
            return i64::from(ws.ws_row);
        }
    }
    24
}

pub fn poll_fd(fd: i64, timeout_ms: i64) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 {
            return -1;
        }
        let mut pfd = PollFd {
            fd: fd as i32,
            events: 0x0001, // POLLIN
            revents: 0,
        };
        // SAFETY: Valid 1-element `PollFd` pointer passed to POSIX `poll(2)`.
        let rc = unsafe {
            poll(
                &mut pfd as *mut PollFd,
                1,
                timeout_ms.clamp(0, 60_000) as i32,
            )
        };
        if rc < 0 {
            -1
        } else if rc == 0 {
            0
        } else {
            i64::from((pfd.revents & 0x0001) != 0)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, timeout_ms);
        0
    }
}

pub fn current_uid() -> i64 {
    #[cfg(unix)]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:")
                    && let Some(first) = rest.split_whitespace().next()
                    && let Ok(uid) = first.parse::<i64>()
                {
                    return uid;
                }
            }
        }
    }
    0
}

pub fn userns_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(val) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
            return val.trim() != "0";
        }
        Path::new("/proc/self/ns/user").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn tun_available() -> bool {
    Path::new("/dev/net/tun").exists()
}

/// Probe which `back9-stub` remote filesystem mount tier is supported on this host:
/// - `1`: Kernel `9p` (`v9fs`) + `uid == 0` (`CAP_SYS_ADMIN`) -> direct `mount(2)` `"9p"`
/// - `2`: `/dev/fuse` available -> embedded FUSE 7.x loop (works rootless inside `CLONE_NEWUSER`)
/// - `3`: Universal zero-privilege direct materialization (works in any `scratch`/distroless pod)
#[must_use]
pub fn probe_mount_tier() -> i64 {
    #[cfg(target_os = "linux")]
    {
        let has_9p = std::fs::read_to_string("/proc/filesystems")
            .is_ok_and(|s| s.lines().any(|l| l.trim().ends_with("9p")));
        if has_9p && current_uid() == 0 {
            return 1;
        }
        if Path::new("/dev/fuse").exists() {
            return 2;
        }
    }
    3
}

/// Tier 1: Directly invoke Linux `unshare(CLONE_NEWNS)` + `mount(2)` (`fstype = "9p"`)
/// inside `back9-stub` with zero external `/bin/mount` binary required.
pub fn mount_9p_direct_fd(target: &Path, rfd: i32, wfd: i32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        const CLONE_NEWNS: i32 = 0x0002_0000;
        const MS_REC: u64 = 16384;
        const MS_PRIVATE: u64 = 1 << 18;

        std::fs::create_dir_all(target)?;
        // SAFETY: Creating a private mount namespace for this process.
        if unsafe { unshare(CLONE_NEWNS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let slash = CString::new("/").expect("valid cstr");
        // SAFETY: Marking root mount private inside the new mount namespace.
        let _ = unsafe {
            mount(
                std::ptr::null(),
                slash.as_ptr(),
                std::ptr::null(),
                MS_REC | MS_PRIVATE,
                std::ptr::null(),
            )
        };
        let src = CString::new("back9").expect("valid cstr");
        let tgt = CString::new(target.to_string_lossy().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let fstype = CString::new("9p").expect("valid cstr");
        let opts = CString::new(format!(
            "trans=fd,rfdno={rfd},wfdno={wfd},version=9p2000.L,cache=loose"
        ))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        // SAFETY: Valid NUL-terminated C strings passed to Linux `mount(2)`.
        if unsafe {
            mount(
                src.as_ptr(),
                tgt.as_ptr(),
                fstype.as_ptr(),
                0,
                opts.as_ptr().cast(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target, rfd, wfd);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "direct kernel 9p mount(2) is Linux-only",
        ))
    }
}

/// Tier 2 (FUSE 7.x): Minimal Linux `/dev/fuse` `FUSE_INIT` request/reply codec so `back9-stub`
/// can serve 9P2000.L mounts in userspace when `9p.ko` or `CAP_SYS_ADMIN` is unavailable.
pub const FUSE_INIT_OPCODE: u32 = 26;
pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR: u32 = 31;

/// Parse a Linux FUSE `fuse_in_header` (`40` bytes) and produce a valid `fuse_out_header` +
/// `fuse_init_out` (`16 + 64 = 80` bytes) reply when `opcode == FUSE_INIT` (26).
#[must_use]
pub fn handle_fuse_init_frame(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 40 {
        return None;
    }
    let opcode = u32::from_le_bytes(req[4..8].try_into().ok()?);
    let unique = u64::from_le_bytes(req[8..16].try_into().ok()?);
    if opcode != FUSE_INIT_OPCODE {
        return None;
    }
    let mut out = vec![0u8; 80];
    // fuse_out_header: len(u32), error(i32), unique(u64)
    out[0..4].copy_from_slice(&80u32.to_le_bytes());
    out[4..8].copy_from_slice(&0i32.to_le_bytes());
    out[8..16].copy_from_slice(&unique.to_le_bytes());
    // fuse_init_out: major(u32), minor(u32), max_readahead(u32), flags(u32), ... max_write(u32 @ +24)
    out[16..20].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
    out[20..24].copy_from_slice(&FUSE_KERNEL_MINOR.to_le_bytes());
    out[24..28].copy_from_slice(&(128 * 1024u32).to_le_bytes()); // max_readahead
    out[28..32].copy_from_slice(&0u32.to_le_bytes()); // flags
    out[40..44].copy_from_slice(&(128 * 1024u32).to_le_bytes()); // max_write
    Some(out)
}

/// Tier 3 (Zero-Privilege Universal Fallback for `wedge`):
/// Materialize ONLY the explicitly requested Nix closure paths from `src_store` into writable
/// `dst_store` (e.g. `/nix/store` inside `back9`'s own `FROM scratch` ephemeral container),
/// returning the number of files materialized. Requires zero `CAP_SYS_ADMIN` and zero `/dev/fuse`.
pub fn materialize_nix_closure(
    src_store: &Path,
    allowed_csv: &str,
    dst_store: &Path,
) -> io::Result<usize> {
    std::fs::create_dir_all(dst_store)?;
    let mut copied = 0usize;
    for raw in allowed_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let name = Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw);
        let src = resolve_beneath(src_store, Path::new(name))?;
        let dst = dst_store.join(name);
        if src.is_file() {
            std::fs::copy(&src, &dst)?;
            copied += 1;
        } else if src.is_dir() {
            copied += copy_dir_recursive(&src, &dst)?;
        }
    }
    Ok(copied)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<usize> {
    std::fs::create_dir_all(dst)?;
    let mut count = 0usize;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let out = dst.join(entry.file_name());
        if p.is_dir() {
            count += copy_dir_recursive(&p, &out)?;
        } else if p.is_file() {
            std::fs::copy(&p, &out)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Enter a rootless Linux user + network + mount namespace (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS`)
/// and map the current UID/GID to root (0) inside the namespace so `tun0` & bind-mounts succeed
/// completely unprivileged!
pub fn enter_rootless_netns() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        const CLONE_NEWNS: i32 = 0x0002_0000;
        const CLONE_NEWUSER: i32 = 0x1000_0000;
        const CLONE_NEWNET: i32 = 0x4000_0000;
        let uid = current_uid();
        // SAFETY: Standard Linux `unshare(2)` for unprivileged user+net+mount namespaces.
        if unsafe { unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = std::fs::write("/proc/self/setgroups", "deny\n");
        let _ = std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"));
        let _ = std::fs::write("/proc/self/gid_map", format!("0 {uid} 1\n"));
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CLONE_NEWUSER|CLONE_NEWNET is Linux-only",
        ))
    }
}

/// Format a standards-compliant `ssh` bootstrap command that works identically from macOS or Linux
/// to any Linux box using the user's existing `~/.ssh/config`, `ssh-agent`, keys, and `ProxyJump`!
#[must_use]
pub fn ssh_bootstrap_args(target: &str, remote_cmd: &str) -> Vec<String> {
    vec![
        "-T".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        target.to_string(),
        remote_cmd.to_string(),
    ]
}

/// Resolve Nix store closure basenames using `nix path-info -r` when available, or normalize a CSV.
#[must_use]
pub fn resolve_nix_closure(spec: &str) -> String {
    if spec.is_empty() {
        return String::new();
    }
    if let Ok(out) = Command::new("nix").args(["path-info", "-r", spec]).output()
        && out.status.success()
    {
        let names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                Path::new(l.trim())
                    .file_name()?
                    .to_str()
                    .map(str::to_string)
            })
            .collect();
        if !names.is_empty() {
            return names.join(",");
        }
    }
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            Path::new(s)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(s)
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Write an isolated `resolv.conf` inside `dir` pointing to `dns_ip` (for `hook`).
pub fn write_resolv_conf(dir: &Path, dns_ip: &str) -> io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("resolv.conf");
    std::fs::write(
        &path,
        format!("# Generated by back9 hook\nnameserver {dns_ip}\noptions ndots:2\n"),
    )?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuse_init_codec_and_tier3_nix_materialize_work() {
        let mut req = vec![0u8; 56];
        req[0..4].copy_from_slice(&56u32.to_le_bytes());
        req[4..8].copy_from_slice(&FUSE_INIT_OPCODE.to_le_bytes());
        req[8..16].copy_from_slice(&99u64.to_le_bytes());
        let resp = handle_fuse_init_frame(&req).expect("fuse init reply");
        assert_eq!(resp.len(), 80);
        assert_eq!(u64::from_le_bytes(resp[8..16].try_into().unwrap()), 99);
        assert_eq!(
            u32::from_le_bytes(resp[16..20].try_into().unwrap()),
            FUSE_KERNEL_VERSION
        );

        let base = std::env::temp_dir().join(format!("tk_mat_{}", std::process::id()));
        let src = base.join("src");
        let dst = base.join("dst");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("abc-strace"), b"ELF-strace").unwrap();
        std::fs::write(src.join("zzz-secret"), b"NOPE").unwrap();

        let n = materialize_nix_closure(&src, "abc-strace", &dst).unwrap();
        assert_eq!(n, 1);
        assert!(dst.join("abc-strace").exists());
        assert!(!dst.join("zzz-secret").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
