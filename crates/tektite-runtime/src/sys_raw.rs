//! Audited `SysRaw` Linux/POSIX OS primitives (capability-gated in `.tek`).
//!
//! Covers the low-level systems operations needed by tools like `back9` (`fore`, `wedge`, `hook`):
//! - Path-traversal-confined filesystem access (`RESOLVE_BENEATH` semantics)
//! - Process / user identity (`getpid`, `getuid`), Linux namespace & `/dev/net/tun` probing
//! - PTY-sized command execution & 9P2000.L mount option generation

use crate::stdlib_abi::{get_str_cloned, insert_str};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

/// Resolve `rel` strictly beneath `root`, rejecting any `..` escape or symlink escape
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

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_getpid() -> i64 {
    i64::from(std::process::id())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_getuid() -> i64 {
    #[cfg(unix)]
    {
        // Read real UID safely from `/proc/self/status` on Linux or fallback to 0 without libc crate.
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
        0
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Check whether `rel_path` stays strictly beneath `root_dir` (`1` = safe & exists, `0` = safe missing, `-1` = escape rejected).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_resolve_beneath(root_id: i64, rel_id: i64) -> i64 {
    let (Some(root), Some(rel)) = (get_str_cloned(root_id), get_str_cloned(rel_id)) else {
        return -1;
    };
    match resolve_beneath(Path::new(&root), Path::new(&rel)) {
        Ok(p) => i64::from(p.exists()),
        Err(_) => -1,
    }
}

/// Probe whether Linux unprivileged user namespaces (`CLONE_NEWUSER`) are available (`1` yes, `0` no).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_userns_available() -> i64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(val) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
            return i64::from(val.trim() != "0");
        }
        // Standard modern Linux kernels without Debian's sysctl allow unprivileged userns by default.
        i64::from(Path::new("/proc/self/ns/user").exists())
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Probe whether `/dev/net/tun` is present on the host (`1` yes, `0` no).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tun_available() -> i64 {
    i64::from(Path::new("/dev/net/tun").exists())
}

/// Format a validated Linux v9fs `mount -t 9p` command string for `9P2000.L`.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount_9p_cmd(host_id: i64, port: i64, mnt_id: i64) -> i64 {
    let host = get_str_cloned(host_id).unwrap_or_else(|| "127.0.0.1".to_string());
    let mnt = get_str_cloned(mnt_id).unwrap_or_else(|| "/mnt/back9".to_string());
    let p = port.clamp(1, 65535);
    insert_str(format!(
        "mount -t 9p -o trans=tcp,port={p},version=9p2000.L,cache=loose {host} {mnt}"
    ))
}

/// Spawn a command with explicit terminal geometry (`LINES`/`COLUMNS`) and return its exit code.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_pty_exec(cmd_id: i64, args_id: i64, rows: i64, cols: i64) -> i64 {
    let cmd = get_str_cloned(cmd_id).unwrap_or_default();
    let args = get_str_cloned(args_id).unwrap_or_default();
    let mut c = Command::new(&cmd);
    c.args(args.split_whitespace())
        .env("LINES", rows.clamp(1, 1000).to_string())
        .env("COLUMNS", cols.clamp(1, 1000).to_string());
    match c.output() {
        Ok(o) => i64::from(o.status.code().unwrap_or(-1)),
        Err(_) => -127,
    }
}

// ---------- Real POSIX Signals (`SIGINT`, `SIGTERM`, `SIGWINCH`), TTY ioctl, & `poll(2)` ----------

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
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// Install atomic POSIX signal handlers for `SIGINT` (2), `SIGTERM` (15), and `SIGWINCH` (28).
/// Delegates to `tektite_runtime_core::linux_sys::install_signals` so `sys_poll_signal()` and
/// `sys_shutdown_requested()` always observe the exact same signal state.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_install_signals() -> i64 {
    tektite_runtime_core::linux_sys::install_signals()
}

/// Atomically read and clear the last received POSIX signal number (`0` if none; `SIGINT`/`SIGTERM` stay sticky).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_poll_signal() -> i64 {
    tektite_runtime_core::linux_sys::poll_signal()
}

/// Query real terminal width via `ioctl(STDOUT_FILENO, TIOCGWINSZ)` (defaults to `80` if non-TTY).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tty_cols() -> i64 {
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
        // SAFETY: Valid stack-allocated `WinSize` struct passed to `TIOCGWINSZ`.
        let rc = unsafe { ioctl(1, TIOCGWINSZ, &mut ws as *mut WinSize) };
        if rc == 0 && ws.ws_col > 0 {
            return i64::from(ws.ws_col);
        }
    }
    80
}

/// Query real terminal height via `ioctl(STDOUT_FILENO, TIOCGWINSZ)` (defaults to `24` if non-TTY).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tty_rows() -> i64 {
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
        // SAFETY: Valid stack-allocated `WinSize` struct passed to `TIOCGWINSZ`.
        let rc = unsafe { ioctl(1, TIOCGWINSZ, &mut ws as *mut WinSize) };
        if rc == 0 && ws.ws_row > 0 {
            return i64::from(ws.ws_row);
        }
    }
    24
}

/// Poll an OS file descriptor for readability (`POLLIN`) with `timeout_ms`.
/// Returns `1` if readable, `0` on timeout, `-1` on error.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_poll_fd(fd: i64, timeout_ms: i64) -> i64 {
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

// ---------- Real Subprocess Execution & Bidirectional Piped Child Processes ----------

struct PipedProc {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
}

static PROC_TABLE: OnceLock<Mutex<HashMap<i64, PipedProc>>> = OnceLock::new();
static NEXT_PROC_ID: AtomicI64 = AtomicI64::new(1);

fn proc_table() -> &'static Mutex<HashMap<i64, PipedProc>> {
    PROC_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn split_args_str(args: &str) -> Vec<String> {
    if args.is_empty() {
        return Vec::new();
    }
    if args.contains('\0') {
        args.split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        args.split_whitespace().map(str::to_string).collect()
    }
}

/// Execute an external command and return its captured stdout as a `Str` handle.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_exec_stdout(cmd_id: i64, args_id: i64) -> i64 {
    let cmd = get_str_cloned(cmd_id).unwrap_or_default();
    let args = get_str_cloned(args_id).unwrap_or_default();
    let out = Command::new(&cmd)
        .args(split_args_str(&args))
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    insert_str(out)
}

/// Execute an external command and return its integer exit code (`-127` if spawn failed).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_exec_code(cmd_id: i64, args_id: i64) -> i64 {
    let cmd = get_str_cloned(cmd_id).unwrap_or_default();
    let args = get_str_cloned(args_id).unwrap_or_default();
    match Command::new(&cmd).args(split_args_str(&args)).status() {
        Ok(s) => i64::from(s.code().unwrap_or(-1)),
        Err(_) => -127,
    }
}

/// Spawn a child process with piped `stdin` and `stdout` for live bidirectional IPC (`ssh`/`kubectl`/`back9-stub`).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_spawn_pipe(cmd_id: i64, args_id: i64) -> i64 {
    let cmd = get_str_cloned(cmd_id).unwrap_or_default();
    let args = get_str_cloned(args_id).unwrap_or_default();
    let Ok(mut child) = Command::new(&cmd)
        .args(split_args_str(&args))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return -1;
    };
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().map(BufReader::new);
    let id = NEXT_PROC_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut tbl) = proc_table().lock() {
        tbl.insert(
            id,
            PipedProc {
                child,
                stdin,
                stdout,
            },
        );
    }
    id
}

/// Write a line (with trailing `\n`) to a piped child's stdin and flush.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_write_line(proc_id: i64, line_id: i64) -> i64 {
    let line = get_str_cloned(line_id).unwrap_or_default();
    let Ok(mut tbl) = proc_table().lock() else {
        return -1;
    };
    let Some(p) = tbl.get_mut(&proc_id) else {
        return -2;
    };
    let Some(stdin) = p.stdin.as_mut() else {
        return -3;
    };
    if writeln!(stdin, "{line}").is_err() || stdin.flush().is_err() {
        return -4;
    }
    (line.len() + 1) as i64
}

/// Read one trimmed line from a piped child's stdout.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_read_line(proc_id: i64) -> i64 {
    let Ok(mut tbl) = proc_table().lock() else {
        return insert_str(String::new());
    };
    let Some(p) = tbl.get_mut(&proc_id) else {
        return insert_str(String::new());
    };
    let Some(stdout) = p.stdout.as_mut() else {
        return insert_str(String::new());
    };
    let mut line = String::new();
    let _ = stdout.read_line(&mut line);
    insert_str(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

/// Close child stdin, wait for exit, remove handle, and return its exit code.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_wait(proc_id: i64) -> i64 {
    if let Some(rc) = tektite_runtime_core::posix_sys::proc_wait_managed(proc_id) {
        return rc;
    }
    let proc_opt = proc_table()
        .lock()
        .ok()
        .and_then(|mut t| t.remove(&proc_id));
    let Some(mut p) = proc_opt else {
        return -1;
    };
    drop(p.stdin.take());
    match p.child.wait() {
        Ok(status) => i64::from(status.code().unwrap_or(-1)),
        Err(_) => -2,
    }
}

/// Resolve a Nix store closure via `nix path-info -r <installable>` (returns comma-separated basenames).
/// If `nix` is unavailable or `installable` is already a CSV of store paths, returns normalized basenames.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_nix_closure(installable_id: i64) -> i64 {
    let spec = get_str_cloned(installable_id).unwrap_or_default();
    if spec.is_empty() {
        return insert_str(String::new());
    }
    if let Ok(out) = Command::new("nix")
        .args(["path-info", "-r", &spec])
        .output()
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
            return insert_str(names.join(","));
        }
    }
    // Fallback for explicit local store path specs / offline environments
    let names: Vec<String> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            Path::new(s)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(s)
                .to_string()
        })
        .collect();
    insert_str(names.join(","))
}

/// Write an isolated `resolv.conf` pointing to `dns_ip` inside `dir` (for `hook`'s `CLONE_NEWNS` mount).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_write_resolv_conf(dir_id: i64, dns_ip_id: i64) -> i64 {
    let dir = get_str_cloned(dir_id).unwrap_or_else(|| "/tmp".to_string());
    let dns = get_str_cloned(dns_ip_id).unwrap_or_else(|| "10.200.0.1".to_string());
    let path = Path::new(&dir).join("resolv.conf");
    let content = format!("# Generated by back9 hook\nnameserver {dns}\noptions ndots:2\n");
    if std::fs::write(&path, content).is_ok() {
        insert_str(path.display().to_string())
    } else {
        insert_str(String::new())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount_tier() -> i64 {
    tektite_runtime_core::linux_sys::probe_mount_tier()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount_9p_direct(target_id: i64, rfd: i64, wfd: i64) -> i64 {
    let tgt = get_str_cloned(target_id).unwrap_or_else(|| "/mnt/back9".to_string());
    i64::from(
        tektite_runtime_core::linux_sys::mount_9p_direct_fd(
            Path::new(&tgt),
            rfd as i32,
            wfd as i32,
        )
        .is_ok(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_materialize_closure(src_id: i64, csv_id: i64, dst_id: i64) -> i64 {
    let (Some(s), Some(c), Some(d)) = (
        get_str_cloned(src_id),
        get_str_cloned(csv_id),
        get_str_cloned(dst_id),
    ) else {
        return -1;
    };
    tektite_runtime_core::linux_sys::materialize_nix_closure(Path::new(&s), &c, Path::new(&d))
        .map_or(-1, |n| n as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_serve_stdio() -> i64 {
    tektite_runtime_core::mux_stdio::serve_mux_stdio().map_or(-1, |n| n as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_stdio_roundtrip(
    cmd_id: i64,
    args_id: i64,
    sid: i64,
    bytes_id: i64,
) -> i64 {
    let cmd = get_str_cloned(cmd_id).unwrap_or_default();
    let args = split_args_str(&get_str_cloned(args_id).unwrap_or_default());
    let Some(data) = crate::composite::get_bytes_cloned(bytes_id) else {
        return -1;
    };
    tektite_runtime_core::mux_stdio::mux_stdio_roundtrip_proc(
        &cmd,
        &args,
        sid.max(0) as u32,
        tektite_runtime_core::mux_stdio::ChannelKind::NineP,
        &data,
    )
    .map_or(-2, crate::composite::insert_bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_tcp_echo_roundtrip(payload_id: i64) -> i64 {
    let p = get_str_cloned(payload_id).unwrap_or_default();
    insert_str(tektite_runtime_core::net_egress::tcp_egress_echo_roundtrip(&p).unwrap_or_default())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_k8s_kubeconfig_server(path_id: i64) -> i64 {
    let p = get_str_cloned(path_id).unwrap_or_default();
    insert_str(tektite_runtime_core::net_egress::parse_kubeconfig_server(
        &p,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_open(path_id: i64, flags: i64, mode: i64) -> i64 {
    let p = get_str_cloned(path_id).unwrap_or_default();
    tektite_runtime_core::posix_sys::fd_open(&p, flags, mode)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_read(fd: i64, max_len: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::posix_sys::fd_read(fd, max_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_read_exact(fd: i64, len: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::posix_sys::fd_read_exact(fd, len))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_write(fd: i64, data_id: i64) -> i64 {
    let Some(bytes) = crate::composite::get_bytes_cloned(data_id) else {
        return -1;
    };
    tektite_runtime_core::posix_sys::fd_write(fd, &bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_write_all(fd: i64, data_id: i64) -> i64 {
    let Some(bytes) = crate::composite::get_bytes_cloned(data_id) else {
        return -1;
    };
    tektite_runtime_core::posix_sys::fd_write_all(fd, &bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pread(fd: i64, offset: i64, max_len: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::posix_sys::fd_pread(
        fd, offset, max_len,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pwrite(fd: i64, offset: i64, data_id: i64) -> i64 {
    let Some(bytes) = crate::composite::get_bytes_cloned(data_id) else {
        return -1;
    };
    tektite_runtime_core::posix_sys::fd_pwrite(fd, offset, &bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_close(fd: i64) -> i64 {
    tektite_runtime_core::posix_sys::fd_close(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_set_nonblocking(fd: i64, enabled: i64) -> i64 {
    tektite_runtime_core::posix_sys::fd_set_nonblocking(fd, enabled)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_socketpair() -> i64 {
    tektite_runtime_core::posix_sys::fd_socketpair()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pair_left(pair_id: i64) -> i64 {
    tektite_runtime_core::posix_sys::fd_pair_left(pair_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pair_right(pair_id: i64) -> i64 {
    tektite_runtime_core::posix_sys::fd_pair_right(pair_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_last_errno() -> i64 {
    tektite_runtime_core::posix_sys::last_errno()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_spawn(cmd: i64, args_svec: i64, cwd: i64, env_svec: i64) -> i64 {
    let c = get_str_cloned(cmd).unwrap_or_default();
    let args = if args_svec > 0 {
        crate::stdlib_abi::svec_to_vec(args_svec)
    } else {
        Vec::new()
    };
    let cw = get_str_cloned(cwd).unwrap_or_default();
    let env_kv = if env_svec > 0 {
        crate::stdlib_abi::svec_to_vec(env_svec)
    } else {
        Vec::new()
    };
    tektite_runtime_core::posix_sys::proc_spawn(&c, &args, &cw, &env_kv)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_stdin_fd(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::proc_stdin_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_stdout_fd(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::proc_stdout_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_stderr_fd(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::proc_stderr_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_close_stdin(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::proc_close_stdin(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_pid(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::proc_pid(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_try_wait(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::proc_try_wait(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_kill(h: i64, sig: i64) -> i64 {
    let s = get_str_cloned(sig).unwrap_or_default();
    tektite_runtime_core::posix_sys::proc_kill(h, &s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_spawn(cmd: i64, args_svec: i64, cwd: i64, rows: i64, cols: i64) -> i64 {
    let c = get_str_cloned(cmd).unwrap_or_default();
    let args = if args_svec > 0 {
        crate::stdlib_abi::svec_to_vec(args_svec)
    } else {
        Vec::new()
    };
    let cw = get_str_cloned(cwd).unwrap_or_default();
    tektite_runtime_core::posix_sys::pty_spawn(&c, &args, &cw, rows, cols)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_spawn_env(
    cmd: i64,
    args_svec: i64,
    cwd: i64,
    env_svec: i64,
    rows: i64,
    cols: i64,
) -> i64 {
    let c = get_str_cloned(cmd).unwrap_or_default();
    let args = if args_svec > 0 {
        crate::stdlib_abi::svec_to_vec(args_svec)
    } else {
        Vec::new()
    };
    let cw = get_str_cloned(cwd).unwrap_or_default();
    let env_kv = if env_svec > 0 {
        crate::stdlib_abi::svec_to_vec(env_svec)
    } else {
        Vec::new()
    };
    tektite_runtime_core::posix_sys::pty_spawn_env(&c, &args, &cw, &env_kv, rows, cols)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_master_fd(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::pty_master_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_resize(h: i64, rows: i64, cols: i64) -> i64 {
    tektite_runtime_core::posix_sys::pty_resize(h, rows, cols)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_try_wait(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::pty_try_wait(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_wait(h: i64) -> i64 {
    tektite_runtime_core::posix_sys::pty_wait(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_kill(h: i64, sig: i64) -> i64 {
    let s = get_str_cloned(sig).unwrap_or_default();
    tektite_runtime_core::posix_sys::pty_kill(h, &s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tty_enter_raw(fd: i64) -> i64 {
    tektite_runtime_core::posix_sys::tty_enter_raw(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tty_restore(fd: i64) -> i64 {
    tektite_runtime_core::posix_sys::tty_restore(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_resolve_beneath_path(root: i64, rel: i64) -> i64 {
    let r = get_str_cloned(root).unwrap_or_default();
    let p = get_str_cloned(rel).unwrap_or_default();
    insert_str(tektite_runtime_core::posix_sys::resolve_beneath_path(
        &r, &p,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_mode(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Mode,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_size(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Size,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_mtime(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Mtime,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_atime(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Atime,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_ctime(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Ctime,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_ino(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Ino,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_nlink(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Nlink,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_uid(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Uid,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_gid(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_lstat_field(
        &p,
        tektite_runtime_core::posix_sys::LstatField::Gid,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_truncate(path: i64, size: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_truncate(&p, size)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_utimes(path: i64, atime_sec: i64, mtime_sec: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_utimes(&p, atime_sec, mtime_sec)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_link(src: i64, dst: i64) -> i64 {
    let s = get_str_cloned(src).unwrap_or_default();
    let d = get_str_cloned(dst).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_link(&s, &d)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_fsync(fd: i64) -> i64 {
    tektite_runtime_core::posix_sys::fs_fsync(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_chdir(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::posix_sys::fs_chdir(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_statfs_json(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    insert_str(tektite_runtime_core::posix_sys::fs_statfs_json(&p))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_unshare(flags: i64) -> i64 {
    tektite_runtime_core::posix_sys::sys_unshare(flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_write_id_maps(uid: i64, gid: i64) -> i64 {
    tektite_runtime_core::posix_sys::sys_write_id_maps(uid, gid)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount(
    source: i64,
    target: i64,
    fstype: i64,
    flags: i64,
    opts: i64,
) -> i64 {
    let s = get_str_cloned(source).unwrap_or_default();
    let t = get_str_cloned(target).unwrap_or_default();
    let fs = get_str_cloned(fstype).unwrap_or_default();
    let o = get_str_cloned(opts).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_mount(&s, &t, &fs, flags, &o)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_umount(target: i64, flags: i64) -> i64 {
    let t = get_str_cloned(target).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_umount(&t, flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_fuse_mount(mountpoint: i64, opts: i64) -> i64 {
    let mp = get_str_cloned(mountpoint).unwrap_or_default();
    let o = get_str_cloned(opts).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_fuse_mount(&mp, &o)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tun_open(ifname: i64) -> i64 {
    let name = get_str_cloned(ifname).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_tun_open(&name)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_net_if_up(ifname: i64, ipv4: i64, prefix_len: i64, mtu: i64) -> i64 {
    let name = get_str_cloned(ifname).unwrap_or_default();
    let ip = get_str_cloned(ipv4).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_net_if_up(&name, &ip, prefix_len, mtu)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_net_route_default(ifname: i64, gw_ipv4: i64) -> i64 {
    let name = get_str_cloned(ifname).unwrap_or_default();
    let gw = get_str_cloned(gw_ipv4).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_net_route_default(&name, &gw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_beneath_blocks_traversal_and_symlinks() {
        let td = tempfile::tempdir().expect("td");
        let root = td.path().join("root");
        let outside = td.path().join("outside.txt");
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("ok.txt"), b"safe").expect("write ok");
        std::fs::write(&outside, b"secret").expect("write outside");

        assert!(resolve_beneath(&root, Path::new("ok.txt")).is_ok());
        assert!(resolve_beneath(&root, Path::new("../outside.txt")).is_err());
        assert!(resolve_beneath(&root, Path::new("/etc/passwd")).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("escape_link")).expect("symlink");
            assert!(resolve_beneath(&root, Path::new("escape_link")).is_err());
        }
    }

    #[test]
    fn signals_tty_poll_and_piped_subprocess_work() {
        assert_eq!(tk_rt_sys_install_signals(), 1);
        assert_eq!(tk_rt_sys_poll_signal(), 0);
        assert!(tk_rt_sys_tty_cols() > 0);
        assert!(tk_rt_sys_tty_rows() > 0);

        // Bidirectional pipe with `cat`
        let cmd = insert_str("cat".to_string());
        let args = insert_str(String::new());
        let pid = tk_rt_proc_spawn_pipe(cmd, args);
        assert!(pid > 0);
        let msg = insert_str("hello-back9-pipe".to_string());
        assert!(tk_rt_proc_write_line(pid, msg) > 0);
        let reply = tk_rt_proc_read_line(pid);
        assert_eq!(get_str_cloned(reply).as_deref(), Some("hello-back9-pipe"));
        assert_eq!(tk_rt_proc_wait(pid), 0);

        let td = tempfile::tempdir().expect("td");
        let dir_s = insert_str(td.path().display().to_string());
        let dns_s = insert_str("10.200.0.1".to_string());
        let rconf = tk_rt_sys_write_resolv_conf(dir_s, dns_s);
        let rpath = get_str_cloned(rconf).expect("resolv path");
        let text = std::fs::read_to_string(rpath).expect("read resolv");
        assert!(text.contains("nameserver 10.200.0.1"));
    }
}
