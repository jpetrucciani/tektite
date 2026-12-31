//! Zero-dependency POSIX, Linux, and binary-encoding systems primitives for pure-`.tek` tools
//! (`back9-mux`, writable `9P2000.L`, FUSE 7.x, SSH/PTY bootstrap, K8s WebSocket/TLS, L3 TUN).
//!
//! Covers:
//! - Group 1: Raw FDs (`open`, `read`, `read_exact`, `write`, `write_all`, `pread`, `pwrite`,
//!   `close`, `set_nonblocking`, `socketpair`, multi-FD `poll`), thread-local `sys_last_errno`
//! - Group 2: Binary subprocesses with real `argv`/`cwd`/`env` pipes, real POSIX PTYs
//!   (`posix_openpt`/`grantpt`/`unlockpt`/`setsid`/`TIOCSCTTY`/`TIOCSWINSZ`), raw TTY mode
//! - Group 3: Symlink-aware `lstat`, `truncate`, `utimensat`, `link`, `fsync`, `chdir`, `statvfs`,
//!   and canonical `resolve_beneath` path
//! - Group 4: Linux `unshare(2)`, `/proc/self/{setgroups,uid_map,gid_map}`, `mount(2)`, `umount2(2)`,
//!   and `/dev/fuse` mount (direct userns/root `mount(2)` or `fusermount3` `SCM_RIGHTS` fallback)
//! - Group 5: Linux `/dev/net/tun` (`TUNSETIFF`), interface IPv4/MTU/UP ioctls, default IPv4 route
//! - Group 6: Base64 encode/decode and 20-byte FIPS 180-4 SHA-1 helpers

use std::cell::Cell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

thread_local! {
    static LAST_ERRNO: Cell<i64> = const { Cell::new(0) };
}

/// Record a POSIX errno value for `sys_last_errno()`.
pub fn set_last_errno(e: i64) {
    LAST_ERRNO.with(|c| c.set(e));
}

/// Capture the OS thread-local errno from the most recent failed syscall.
pub fn capture_os_errno() -> i64 {
    let e = std::io::Error::last_os_error()
        .raw_os_error()
        .map(i64::from)
        .unwrap_or(1);
    set_last_errno(e);
    e
}

/// Return the thread-local POSIX errno recorded by the last `fd_*`/`fs_*`/`sys_*` call.
#[must_use]
pub fn last_errno() -> i64 {
    LAST_ERRNO.with(Cell::get)
}

#[cfg(unix)]
const EACCES_VAL: i64 = 13;
#[cfg(unix)]
const EINVAL_VAL: i64 = 22;
#[cfg(not(target_os = "linux"))]
const ENOSYS_VAL: i64 = 38;
#[cfg(unix)]
const EINTR_VAL: i32 = 4;

// Canonical portable `O_*` flag values exposed to `.tek` (match Linux x86_64/aarch64; translated
// to Darwin constants on macOS so `.tek` code stays portable across Linux and macOS).
#[cfg(unix)]
const TK_O_ACCMODE: i64 = 0x0003;
#[cfg(unix)]
const TK_O_CREAT: i64 = 0x0040;
#[cfg(unix)]
const TK_O_EXCL: i64 = 0x0080;
#[cfg(unix)]
const TK_O_TRUNC: i64 = 0x0200;
#[cfg(unix)]
const TK_O_APPEND: i64 = 0x0400;
#[cfg(unix)]
const TK_O_NONBLOCK: i64 = 0x0800;
#[cfg(unix)]
const TK_O_CLOEXEC: i64 = 0x8_0000;

#[cfg(unix)]
fn translate_open_flags(flags: i64) -> i32 {
    #[cfg(target_os = "macos")]
    {
        let mut out = (flags & TK_O_ACCMODE) as i32;
        if (flags & TK_O_CREAT) != 0 {
            out |= 0x0200;
        }
        if (flags & TK_O_TRUNC) != 0 {
            out |= 0x0400;
        }
        if (flags & TK_O_EXCL) != 0 {
            out |= 0x0800;
        }
        if (flags & TK_O_APPEND) != 0 {
            out |= 0x0008;
        }
        if (flags & TK_O_NONBLOCK) != 0 {
            out |= 0x0004;
        }
        if (flags & TK_O_CLOEXEC) != 0 {
            out |= 0x0100_0000;
        }
        out
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut out = (flags & TK_O_ACCMODE) as i32;
        if (flags & TK_O_CREAT) != 0 {
            out |= 0x0040;
        }
        if (flags & TK_O_EXCL) != 0 {
            out |= 0x0080;
        }
        if (flags & TK_O_TRUNC) != 0 {
            out |= 0x0200;
        }
        if (flags & TK_O_APPEND) != 0 {
            out |= 0x0400;
        }
        if (flags & TK_O_NONBLOCK) != 0 {
            out |= 0x0800;
        }
        if (flags & TK_O_CLOEXEC) != 0 {
            out |= 0x8_0000;
        }
        out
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
#[repr(C)]
struct TimeSpec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 32],
    c_ispeed: u32,
    c_ospeed: u32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u64,
    c_oflag: u64,
    c_cflag: u64,
    c_lflag: u64,
    c_cc: [u8; 20],
    c_ispeed: u64,
    c_ospeed: u64,
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_cc: [u8; 20],
    c_ispeed: u32,
    c_ospeed: u32,
}

#[cfg(unix)]
unsafe extern "C" {
    fn open(path: *const core::ffi::c_char, oflag: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn pread(fd: i32, buf: *mut core::ffi::c_void, count: usize, offset: i64) -> isize;
    fn pwrite(fd: i32, buf: *const core::ffi::c_void, count: usize, offset: i64) -> isize;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn fsync(fd: i32) -> i32;
    fn truncate(path: *const core::ffi::c_char, length: i64) -> i32;
    fn utimensat(
        dirfd: i32,
        pathname: *const core::ffi::c_char,
        times: *const TimeSpec,
        flags: i32,
    ) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn tcgetattr(fd: i32, termios_p: *mut core::ffi::c_void) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const core::ffi::c_void) -> i32;
    fn cfmakeraw(termios_p: *mut core::ffi::c_void);
    fn posix_openpt(flags: i32) -> i32;
    fn grantpt(fd: i32) -> i32;
    fn unlockpt(fd: i32) -> i32;
    fn ptsname(fd: i32) -> *const core::ffi::c_char;
    fn setsid() -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    #[allow(clashing_extern_declarations)]
    fn statvfs(path: *const core::ffi::c_char, buf: *mut core::ffi::c_void) -> i32;
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn unshare(flags: i32) -> i32;
    fn mount(
        source: *const core::ffi::c_char,
        target: *const core::ffi::c_char,
        filesystemtype: *const core::ffi::c_char,
        mountflags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
    fn umount2(target: *const core::ffi::c_char, flags: i32) -> i32;
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn recvmsg(sockfd: i32, msg: *mut core::ffi::c_void, flags: i32) -> isize;
}

static NEXT_SYS_HANDLE: AtomicI64 = AtomicI64::new(100_000);
fn alloc_sys_handle() -> i64 {
    NEXT_SYS_HANDLE.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// Group 1 — Raw File Descriptors, Socketpairs & Multi-FD Poll
// ============================================================================

static FD_PAIR_TBL: OnceLock<Mutex<HashMap<i64, (i64, i64)>>> = OnceLock::new();
fn fd_pair_tbl() -> &'static Mutex<HashMap<i64, (i64, i64)>> {
    FD_PAIR_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn fd_open(path: &str, flags: i64, mode: i64) -> i64 {
    #[cfg(unix)]
    {
        let Ok(c_path) = std::ffi::CString::new(path) else {
            set_last_errno(EINVAL_VAL);
            return -1;
        };
        let os_flags = translate_open_flags(flags);
        let os_mode = (mode & 0o7777) as u32;
        // SAFETY: Valid NUL-terminated path passed to POSIX `open(2)`.
        let fd = unsafe { open(c_path.as_ptr(), os_flags, os_mode) };
        if fd < 0 {
            capture_os_errno();
            -1
        } else {
            set_last_errno(0);
            i64::from(fd)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, flags, mode);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fd_read(fd: i64, max_len: i64) -> Vec<u8> {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) || max_len <= 0 {
            if fd < 0 {
                set_last_errno(9); // EBADF
            }
            return Vec::new();
        }
        let cap = (max_len as usize).min(64 << 20);
        let mut buf = vec![0u8; cap];
        loop {
            // SAFETY: Valid writable buffer of `cap` bytes passed to `read(2)`.
            let n = unsafe { read(fd as i32, buf.as_mut_ptr().cast(), cap) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR_VAL) {
                    continue;
                }
                set_last_errno(err.raw_os_error().map(i64::from).unwrap_or(1));
                return Vec::new();
            }
            set_last_errno(0);
            buf.truncate(n as usize);
            return buf;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, max_len);
        set_last_errno(ENOSYS_VAL);
        Vec::new()
    }
}

pub fn fd_read_exact(fd: i64, len: i64) -> Vec<u8> {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) || len <= 0 {
            if fd < 0 {
                set_last_errno(9); // EBADF
            }
            return Vec::new();
        }
        let target = (len as usize).min(64 << 20);
        let mut buf = vec![0u8; target];
        let mut got = 0usize;
        while got < target {
            // SAFETY: Valid writable slice `buf[got..target]` passed to `read(2)`.
            let n = unsafe { read(fd as i32, buf[got..].as_mut_ptr().cast(), target - got) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR_VAL) {
                    continue;
                }
                set_last_errno(err.raw_os_error().map(i64::from).unwrap_or(1));
                buf.truncate(got);
                return buf;
            }
            if n == 0 {
                set_last_errno(0);
                buf.truncate(got);
                return buf;
            }
            got += n as usize;
        }
        set_last_errno(0);
        buf
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, len);
        set_last_errno(ENOSYS_VAL);
        Vec::new()
    }
}

pub fn fd_write(fd: i64, data: &[u8]) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        if data.is_empty() {
            set_last_errno(0);
            return 0;
        }
        loop {
            // SAFETY: Valid readable buffer passed to `write(2)`.
            let n = unsafe { write(fd as i32, data.as_ptr().cast(), data.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR_VAL) {
                    continue;
                }
                set_last_errno(err.raw_os_error().map(i64::from).unwrap_or(1));
                return -1;
            }
            set_last_errno(0);
            return n as i64;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, data);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fd_write_all(fd: i64, data: &[u8]) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        let mut written = 0usize;
        while written < data.len() {
            // SAFETY: Valid readable slice `data[written..]` passed to `write(2)`.
            let n = unsafe {
                write(
                    fd as i32,
                    data[written..].as_ptr().cast(),
                    data.len() - written,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR_VAL) {
                    continue;
                }
                set_last_errno(err.raw_os_error().map(i64::from).unwrap_or(1));
                return -1;
            }
            if n == 0 {
                set_last_errno(5); // EIO
                return -1;
            }
            written += n as usize;
        }
        set_last_errno(0);
        written as i64
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, data);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fd_pread(fd: i64, offset: i64, max_len: i64) -> Vec<u8> {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) || offset < 0 || max_len <= 0 {
            if fd < 0 {
                set_last_errno(9);
            } else if offset < 0 {
                set_last_errno(EINVAL_VAL);
            }
            return Vec::new();
        }
        let cap = (max_len as usize).min(64 << 20);
        let mut buf = vec![0u8; cap];
        loop {
            // SAFETY: Valid writable buffer passed to POSIX `pread(2)`.
            let n = unsafe { pread(fd as i32, buf.as_mut_ptr().cast(), cap, offset) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR_VAL) {
                    continue;
                }
                set_last_errno(err.raw_os_error().map(i64::from).unwrap_or(1));
                return Vec::new();
            }
            set_last_errno(0);
            buf.truncate(n as usize);
            return buf;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, offset, max_len);
        set_last_errno(ENOSYS_VAL);
        Vec::new()
    }
}

pub fn fd_pwrite(fd: i64, offset: i64, data: &[u8]) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) || offset < 0 {
            set_last_errno(if fd < 0 { 9 } else { EINVAL_VAL });
            return -1;
        }
        if data.is_empty() {
            set_last_errno(0);
            return 0;
        }
        loop {
            // SAFETY: Valid readable buffer passed to POSIX `pwrite(2)`.
            let n = unsafe { pwrite(fd as i32, data.as_ptr().cast(), data.len(), offset) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR_VAL) {
                    continue;
                }
                set_last_errno(err.raw_os_error().map(i64::from).unwrap_or(1));
                return -1;
            }
            set_last_errno(0);
            return n as i64;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, offset, data);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fd_close(fd: i64) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        // SAFETY: Closing raw OS file descriptor requested by `SysRaw` caller.
        if unsafe { close(fd as i32) } == 0 {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fd_set_nonblocking(fd: i64, enabled: i64) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        const F_GETFL: i32 = 3;
        const F_SETFL: i32 = 4;
        #[cfg(target_os = "macos")]
        const OS_O_NONBLOCK: i32 = 0x0004;
        #[cfg(not(target_os = "macos"))]
        const OS_O_NONBLOCK: i32 = 0x0800;

        // SAFETY: Standard POSIX `fcntl(F_GETFL)` / `fcntl(F_SETFL)`.
        let cur = unsafe { fcntl(fd as i32, F_GETFL) };
        if cur < 0 {
            capture_os_errno();
            return -1;
        }
        let next = if enabled != 0 {
            cur | OS_O_NONBLOCK
        } else {
            cur & !OS_O_NONBLOCK
        };
        if unsafe { fcntl(fd as i32, F_SETFL, next) } < 0 {
            capture_os_errno();
            -1
        } else {
            set_last_errno(0);
            0
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, enabled);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

#[cfg(unix)]
fn set_cloexec(fd: i32) {
    const F_GETFD: i32 = 1;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    // SAFETY: Standard POSIX `fcntl(F_GETFD)` / `fcntl(F_SETFD)`.
    unsafe {
        let flags = fcntl(fd, F_GETFD);
        if flags >= 0 {
            let _ = fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }
}

pub fn fd_socketpair() -> i64 {
    #[cfg(unix)]
    {
        const AF_UNIX: i32 = 1;
        const SOCK_STREAM: i32 = 1;
        let mut sv = [-1i32; 2];
        // SAFETY: Valid 2-element `i32` array passed to POSIX `socketpair(2)`.
        if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            capture_os_errno();
            return -1;
        }
        set_cloexec(sv[0]);
        set_cloexec(sv[1]);
        set_last_errno(0);
        let id = alloc_sys_handle();
        if let Ok(mut t) = fd_pair_tbl().lock() {
            t.insert(id, (i64::from(sv[0]), i64::from(sv[1])));
        }
        id
    }
    #[cfg(not(unix))]
    {
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fd_pair_left(pair_id: i64) -> i64 {
    fd_pair_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&pair_id).map(|&(l, _)| l))
        .unwrap_or(-1)
}

pub fn fd_pair_right(pair_id: i64) -> i64 {
    fd_pair_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&pair_id).map(|&(_, r)| r))
        .unwrap_or(-1)
}

/// POSIX `poll(2)` over an arbitrary slice of FDs (`POLLIN`).
/// Returns index of first ready FD (`>= 0`), `-1` on timeout, `-2` on error/`EINTR`.
pub fn fd_poll_slice(fds: &[i64], timeout_ms: i64) -> i64 {
    #[cfg(unix)]
    {
        const POLLIN: i16 = 0x0001;
        const POLLERR: i16 = 0x0008;
        const POLLHUP: i16 = 0x0010;
        const POLLNVAL: i16 = 0x0020;

        let mut pfds: Vec<PollFd> = fds
            .iter()
            .map(|&fd| {
                let valid = fd >= 0 && fd <= i64::from(i32::MAX);
                PollFd {
                    fd: if valid { fd as i32 } else { -1 },
                    events: if valid { POLLIN } else { 0 },
                    revents: 0,
                }
            })
            .collect();
        let tms = if timeout_ms < 0 {
            -1i32
        } else {
            timeout_ms.min(i64::from(i32::MAX)) as i32
        };
        // SAFETY: Valid `PollFd` slice passed to POSIX `poll(2)`.
        let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len(), tms) };
        if rc < 0 {
            capture_os_errno();
            return -2;
        }
        set_last_errno(0);
        if rc == 0 {
            return -1;
        }
        for (idx, p) in pfds.iter().enumerate() {
            if (p.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                return idx as i64;
            }
        }
        -1
    }
    #[cfg(not(unix))]
    {
        let _ = (fds, timeout_ms);
        set_last_errno(ENOSYS_VAL);
        -2
    }
}

// ============================================================================
// Group 2 — Binary Subprocesses, Real POSIX PTY & Raw TTY
// ============================================================================

struct ManagedProc {
    child: std::process::Child,
    stdin_fd: i64,
    stdout_fd: i64,
    stderr_fd: i64,
}

impl ManagedProc {
    fn close_all_fds(&mut self) {
        if self.stdin_fd >= 0 {
            let _ = fd_close(self.stdin_fd);
            self.stdin_fd = -1;
        }
        if self.stdout_fd >= 0 {
            let _ = fd_close(self.stdout_fd);
            self.stdout_fd = -1;
        }
        if self.stderr_fd >= 0 {
            let _ = fd_close(self.stderr_fd);
            self.stderr_fd = -1;
        }
    }
}

static PROC_TBL: OnceLock<Mutex<HashMap<i64, ManagedProc>>> = OnceLock::new();
fn proc_tbl() -> &'static Mutex<HashMap<i64, ManagedProc>> {
    PROC_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
fn status_to_exit_code(status: std::process::ExitStatus) -> i64 {
    use std::os::unix::process::ExitStatusExt as _;
    if let Some(code) = status.code() {
        i64::from(code)
    } else if let Some(sig) = status.signal() {
        128 + i64::from(sig)
    } else {
        -1
    }
}

#[cfg(not(unix))]
fn status_to_exit_code(status: std::process::ExitStatus) -> i64 {
    i64::from(status.code().unwrap_or(-1))
}

pub fn proc_spawn(cmd: &str, args: &[String], cwd: &str, env_kv: &[String]) -> i64 {
    if cmd.is_empty() {
        #[cfg(unix)]
        set_last_errno(EINVAL_VAL);
        return -1;
    }
    let mut c = std::process::Command::new(cmd);
    c.args(args);
    if !cwd.is_empty() {
        c.current_dir(cwd);
    }
    for kv in env_kv {
        if let Some((k, v)) = kv.split_once('=')
            && !k.is_empty()
        {
            c.env(k, v);
        }
    }
    c.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    match c.spawn() {
        #[cfg_attr(not(unix), allow(unused_mut))]
        Ok(mut child) => {
            #[cfg(unix)]
            let (stdin_fd, stdout_fd, stderr_fd) = {
                use std::os::unix::io::IntoRawFd as _;
                let i = child
                    .stdin
                    .take()
                    .map_or(-1, |s| i64::from(s.into_raw_fd()));
                let o = child
                    .stdout
                    .take()
                    .map_or(-1, |s| i64::from(s.into_raw_fd()));
                let e = child
                    .stderr
                    .take()
                    .map_or(-1, |s| i64::from(s.into_raw_fd()));
                (i, o, e)
            };
            #[cfg(not(unix))]
            let (stdin_fd, stdout_fd, stderr_fd) = (-1, -1, -1);

            set_last_errno(0);
            let id = alloc_sys_handle();
            if let Ok(mut tbl) = proc_tbl().lock() {
                tbl.insert(
                    id,
                    ManagedProc {
                        child,
                        stdin_fd,
                        stdout_fd,
                        stderr_fd,
                    },
                );
            }
            id
        }
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            -1
        }
    }
}

pub fn proc_stdin_fd(h: i64) -> i64 {
    proc_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|p| p.stdin_fd))
        .unwrap_or(-1)
}

pub fn proc_stdout_fd(h: i64) -> i64 {
    proc_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|p| p.stdout_fd))
        .unwrap_or(-1)
}

pub fn proc_stderr_fd(h: i64) -> i64 {
    proc_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|p| p.stderr_fd))
        .unwrap_or(-1)
}

pub fn proc_close_stdin(h: i64) -> i64 {
    if let Ok(mut t) = proc_tbl().lock()
        && let Some(p) = t.get_mut(&h)
    {
        if p.stdin_fd >= 0 {
            let rc = fd_close(p.stdin_fd);
            p.stdin_fd = -1;
            return rc;
        }
        return 0;
    }
    -1
}

pub fn proc_pid(h: i64) -> i64 {
    proc_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|p| i64::from(p.child.id())))
        .unwrap_or(-1)
}

/// Non-blocking wait: returns `-2` if still running, exit code (`>= 0` or `128+sig`) if exited,
/// `-1` on invalid handle/error.
pub fn proc_try_wait(h: i64) -> i64 {
    let mut tbl = match proc_tbl().lock() {
        Ok(t) => t,
        Err(_) => return -1,
    };
    let Some(p) = tbl.get_mut(&h) else {
        return -1;
    };
    match p.child.try_wait() {
        Ok(Some(st)) => {
            set_last_errno(0);
            status_to_exit_code(st)
        }
        Ok(None) => -2,
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            -1
        }
    }
}

/// Blocking wait for a `proc_spawn` handle (returns `None` if `h` is not in `PROC_TBL` so legacy
/// `proc_spawn_pipe` handles can still fall through).
pub fn proc_wait_managed(h: i64) -> Option<i64> {
    let mut proc = proc_tbl().lock().ok()?.remove(&h)?;
    let rc = match proc.child.wait() {
        Ok(st) => {
            set_last_errno(0);
            status_to_exit_code(st)
        }
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            -1
        }
    };
    proc.close_all_fds();
    Some(rc)
}

pub fn proc_kill(h: i64, sig_name: &str) -> i64 {
    let pid = proc_pid(h);
    if pid <= 0 {
        return -1;
    }
    if sig_name.is_empty() || sig_name.eq_ignore_ascii_case("SIGKILL") || sig_name == "9" {
        if let Ok(mut tbl) = proc_tbl().lock()
            && let Some(p) = tbl.get_mut(&h)
        {
            return if p.child.kill().is_ok() { 0 } else { -1 };
        }
        return -1;
    }
    let ok = crate::linux_sys::send_kill(pid, sig_name);
    if ok == 1 { 0 } else { -1 }
}

struct ManagedPty {
    child: std::process::Child,
    master_fd: i64,
}

static PTY_TBL: OnceLock<Mutex<HashMap<i64, ManagedPty>>> = OnceLock::new();
fn pty_tbl() -> &'static Mutex<HashMap<i64, ManagedPty>> {
    PTY_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
static PTSNAME_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[cfg(unix)]
fn set_winsize_fd(fd: i32, rows: i64, cols: i64) -> i64 {
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: u64 = 0x8008_7467;
    #[cfg(not(target_os = "macos"))]
    const TIOCSWINSZ: u64 = 0x5414;

    let ws = WinSize {
        ws_row: rows.clamp(1, i64::from(u16::MAX)) as u16,
        ws_col: cols.clamp(1, i64::from(u16::MAX)) as u16,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: Valid `WinSize` pointer passed to `ioctl(TIOCSWINSZ)`.
    if unsafe { ioctl(fd, TIOCSWINSZ, &ws as *const WinSize) } == 0 {
        set_last_errno(0);
        0
    } else {
        capture_os_errno();
        -1
    }
}

pub fn pty_spawn(cmd: &str, args: &[String], cwd: &str, rows: i64, cols: i64) -> i64 {
    pty_spawn_env(cmd, args, cwd, &[], rows, cols)
}

pub fn pty_spawn_env(
    cmd: &str,
    args: &[String],
    cwd: &str,
    env_kv: &[String],
    rows: i64,
    cols: i64,
) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;

        if cmd.is_empty() {
            set_last_errno(EINVAL_VAL);
            return -1;
        }
        #[cfg(target_os = "macos")]
        const O_RDWR_NOCTTY: i32 = 2 | 0x20000;
        #[cfg(not(target_os = "macos"))]
        const O_RDWR_NOCTTY: i32 = 2 | 0x100;

        #[cfg(target_os = "macos")]
        const TIOCSCTTY: u64 = 0x2000_7461;
        #[cfg(not(target_os = "macos"))]
        const TIOCSCTTY: u64 = 0x540E;

        // SAFETY: Standard POSIX PTY master allocation sequence.
        let master = unsafe { posix_openpt(O_RDWR_NOCTTY) };
        if master < 0 {
            capture_os_errno();
            return -1;
        }
        set_cloexec(master);
        if unsafe { grantpt(master) } != 0 || unsafe { unlockpt(master) } != 0 {
            capture_os_errno();
            unsafe {
                let _ = close(master);
            }
            return -1;
        }
        let slave_path = {
            let _guard = PTSNAME_LOCK.get_or_init(|| Mutex::new(())).lock();
            // SAFETY: `ptsname` called under mutex; copied immediately into owned `CString`.
            let ptr = unsafe { ptsname(master) };
            if ptr.is_null() {
                capture_os_errno();
                unsafe {
                    let _ = close(master);
                }
                return -1;
            }
            unsafe { std::ffi::CStr::from_ptr(ptr) }.to_owned()
        };

        // SAFETY: Valid slave PTY device path returned by `ptsname`.
        let slave = unsafe { open(slave_path.as_ptr(), O_RDWR_NOCTTY) };
        if slave < 0 {
            capture_os_errno();
            unsafe {
                let _ = close(master);
            }
            return -1;
        }
        let _ = set_winsize_fd(master, rows, cols);

        let mut c = std::process::Command::new(cmd);
        c.args(args);
        if !cwd.is_empty() {
            c.current_dir(cwd);
        }
        for kv in env_kv {
            if let Some((k, v)) = kv.split_once('=')
                && !k.is_empty()
            {
                c.env(k, v);
            }
        }
        // SAFETY: `pre_exec` runs only async-signal-safe syscalls (`setsid`, `ioctl`, `dup2`, `close`).
        unsafe {
            c.pre_exec(move || {
                if setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = ioctl(slave, TIOCSCTTY, 0i32);
                if dup2(slave, 0) < 0 || dup2(slave, 1) < 0 || dup2(slave, 2) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if slave > 2 {
                    let _ = close(slave);
                }
                let _ = close(master);
                Ok(())
            });
        }

        let spawn_res = c.spawn();
        // Parent always closes its copy of the slave FD.
        unsafe {
            let _ = close(slave);
        }
        match spawn_res {
            Ok(child) => {
                set_last_errno(0);
                let id = alloc_sys_handle();
                if let Ok(mut tbl) = pty_tbl().lock() {
                    tbl.insert(
                        id,
                        ManagedPty {
                            child,
                            master_fd: i64::from(master),
                        },
                    );
                }
                id
            }
            Err(e) => {
                set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
                unsafe {
                    let _ = close(master);
                }
                -1
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cmd, args, cwd, env_kv, rows, cols);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn pty_master_fd(h: i64) -> i64 {
    pty_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|p| p.master_fd))
        .unwrap_or(-1)
}

pub fn pty_resize(h: i64, rows: i64, cols: i64) -> i64 {
    #[cfg(unix)]
    {
        let fd = pty_master_fd(h);
        if fd < 0 {
            set_last_errno(9);
            return -1;
        }
        set_winsize_fd(fd as i32, rows, cols)
    }
    #[cfg(not(unix))]
    {
        let _ = (h, rows, cols);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn pty_try_wait(h: i64) -> i64 {
    let mut tbl = match pty_tbl().lock() {
        Ok(t) => t,
        Err(_) => return -1,
    };
    let Some(p) = tbl.get_mut(&h) else {
        return -1;
    };
    match p.child.try_wait() {
        Ok(Some(st)) => {
            set_last_errno(0);
            status_to_exit_code(st)
        }
        Ok(None) => -2,
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            -1
        }
    }
}

pub fn pty_wait(h: i64) -> i64 {
    let Some(mut p) = pty_tbl().lock().ok().and_then(|mut t| t.remove(&h)) else {
        return -1;
    };
    let rc = match p.child.wait() {
        Ok(st) => {
            set_last_errno(0);
            status_to_exit_code(st)
        }
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            -1
        }
    };
    if p.master_fd >= 0 {
        let _ = fd_close(p.master_fd);
    }
    rc
}

pub fn pty_kill(h: i64, sig_name: &str) -> i64 {
    let pid = pty_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|p| i64::from(p.child.id())))
        .unwrap_or(-1);
    if pid <= 0 {
        return -1;
    }
    if sig_name.is_empty() || sig_name.eq_ignore_ascii_case("SIGKILL") || sig_name == "9" {
        if let Ok(mut tbl) = pty_tbl().lock()
            && let Some(p) = tbl.get_mut(&h)
        {
            return if p.child.kill().is_ok() { 0 } else { -1 };
        }
        return -1;
    }
    let ok = crate::linux_sys::send_kill(pid, sig_name);
    if ok == 1 { 0 } else { -1 }
}

#[cfg(unix)]
static SAVED_TERMIOS: OnceLock<Mutex<HashMap<i32, Termios>>> = OnceLock::new();

pub fn tty_enter_raw(fd: i64) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        let raw_fd = fd as i32;
        // SAFETY: Zero-initialized `Termios` filled by `tcgetattr`.
        let mut orig: Termios = unsafe { std::mem::zeroed() };
        if unsafe { tcgetattr(raw_fd, (&mut orig as *mut Termios).cast()) } != 0 {
            capture_os_errno();
            return -1;
        }
        if let Ok(mut map) = SAVED_TERMIOS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
        {
            map.entry(raw_fd).or_insert(orig);
        }
        let mut raw = orig;
        // SAFETY: Standard POSIX/BSD `cfmakeraw` + `tcsetattr(TCSANOW = 0)`.
        unsafe {
            cfmakeraw((&mut raw as *mut Termios).cast());
            if tcsetattr(raw_fd, 0, (&raw as *const Termios).cast()) != 0 {
                capture_os_errno();
                return -1;
            }
        }
        set_last_errno(0);
        0
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn tty_restore(fd: i64) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        let raw_fd = fd as i32;
        let saved = SAVED_TERMIOS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&raw_fd));
        let Some(orig) = saved else {
            set_last_errno(0);
            return 0;
        };
        // SAFETY: Restoring previously captured `Termios` via `tcsetattr(TCSANOW = 0)`.
        if unsafe { tcsetattr(raw_fd, 0, (&orig as *const Termios).cast()) } != 0 {
            capture_os_errno();
            return -1;
        }
        set_last_errno(0);
        0
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

// ============================================================================
// Group 3 — Filesystem Completeness (`lstat`, `truncate`, `utimes`, `statvfs`)
// ============================================================================

pub fn resolve_beneath_path(root: &str, rel: &str) -> String {
    match crate::linux_sys::resolve_beneath(Path::new(root), Path::new(rel)) {
        Ok(p) => {
            set_last_errno(0);
            p.to_string_lossy().into_owned()
        }
        Err(e) => {
            #[cfg(unix)]
            let code = e.raw_os_error().map(i64::from).unwrap_or(EACCES_VAL);
            #[cfg(not(unix))]
            let code = e.raw_os_error().map(i64::from).unwrap_or(13);
            set_last_errno(code);
            String::new()
        }
    }
}

#[derive(Clone, Copy)]
pub enum LstatField {
    Mode,
    Size,
    Mtime,
    Atime,
    Ctime,
    Ino,
    Nlink,
    Uid,
    Gid,
}

pub fn fs_lstat_field(path: &str, field: LstatField) -> i64 {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => {
            set_last_errno(0);
            m
        }
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(2));
            return -1;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        match field {
            LstatField::Mode => i64::from(meta.mode()),
            LstatField::Size => meta.size() as i64,
            LstatField::Mtime => meta.mtime(),
            LstatField::Atime => meta.atime(),
            LstatField::Ctime => meta.ctime(),
            LstatField::Ino => meta.ino() as i64,
            LstatField::Nlink => meta.nlink() as i64,
            LstatField::Uid => i64::from(meta.uid()),
            LstatField::Gid => i64::from(meta.gid()),
        }
    }
    #[cfg(not(unix))]
    {
        use std::time::UNIX_EPOCH;
        match field {
            LstatField::Mode => {
                if meta.file_type().is_symlink() {
                    0o120777
                } else if meta.is_dir() {
                    0o040755
                } else {
                    0o100644
                }
            }
            LstatField::Size => meta.len() as i64,
            LstatField::Mtime => meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64),
            LstatField::Atime => meta
                .accessed()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64),
            LstatField::Ctime => meta
                .created()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64),
            LstatField::Ino => 0,
            LstatField::Nlink => 1,
            LstatField::Uid | LstatField::Gid => 0,
        }
    }
}

pub fn fs_truncate(path: &str, size: i64) -> i64 {
    if size < 0 {
        #[cfg(unix)]
        set_last_errno(EINVAL_VAL);
        return -1;
    }
    #[cfg(unix)]
    {
        let Ok(c_path) = std::ffi::CString::new(path) else {
            set_last_errno(EINVAL_VAL);
            return -1;
        };
        // SAFETY: Valid NUL-terminated path passed to POSIX `truncate(2)`.
        if unsafe { truncate(c_path.as_ptr(), size) } == 0 {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_len(size as u64))
        {
            Ok(()) => {
                set_last_errno(0);
                0
            }
            Err(e) => {
                set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
                -1
            }
        }
    }
}

pub fn fs_utimes(path: &str, atime_sec: i64, mtime_sec: i64) -> i64 {
    #[cfg(unix)]
    {
        let Ok(c_path) = std::ffi::CString::new(path) else {
            set_last_errno(EINVAL_VAL);
            return -1;
        };
        #[cfg(target_os = "macos")]
        const AT_FDCWD: i32 = -2;
        #[cfg(not(target_os = "macos"))]
        const AT_FDCWD: i32 = -100;

        #[cfg(target_os = "macos")]
        const AT_SYMLINK_NOFOLLOW: i32 = 0x0020;
        #[cfg(not(target_os = "macos"))]
        const AT_SYMLINK_NOFOLLOW: i32 = 0x0100;

        let times = [
            TimeSpec {
                tv_sec: atime_sec,
                tv_nsec: 0,
            },
            TimeSpec {
                tv_sec: mtime_sec,
                tv_nsec: 0,
            },
        ];
        // SAFETY: Valid path and 2-element `timespec` array passed to POSIX `utimensat(2)`.
        if unsafe {
            utimensat(
                AT_FDCWD,
                c_path.as_ptr(),
                times.as_ptr(),
                AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, atime_sec, mtime_sec);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fs_link(src: &str, dst: &str) -> i64 {
    match std::fs::hard_link(src, dst) {
        Ok(()) => {
            set_last_errno(0);
            0
        }
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            -1
        }
    }
}

pub fn fs_fsync(fd: i64) -> i64 {
    #[cfg(unix)]
    {
        if fd < 0 || fd > i64::from(i32::MAX) {
            set_last_errno(9);
            return -1;
        }
        // SAFETY: Standard POSIX `fsync(2)`.
        if unsafe { fsync(fd as i32) } == 0 {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn fs_chdir(path: &str) -> i64 {
    match std::env::set_current_dir(path) {
        Ok(()) => {
            set_last_errno(0);
            0
        }
        Err(e) => {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(2));
            -1
        }
    }
}

pub fn fs_statfs_json(path: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct LinuxStatVfs {
            f_bsize: u64,
            f_frsize: u64,
            f_blocks: u64,
            f_bfree: u64,
            f_bavail: u64,
            f_files: u64,
            f_ffree: u64,
            f_favail: u64,
            f_fsid: u64,
            f_flag: u64,
            f_namemax: u64,
            _spare: [u64; 8],
        }
        let Ok(c_path) = std::ffi::CString::new(path) else {
            set_last_errno(EINVAL_VAL);
            return String::new();
        };
        // SAFETY: Oversized zero-initialized buffer matching 64-bit Linux `struct statvfs`.
        let mut st: LinuxStatVfs = unsafe { std::mem::zeroed() };
        if unsafe { statvfs(c_path.as_ptr(), (&mut st as *mut LinuxStatVfs).cast()) } != 0 {
            capture_os_errno();
            return String::new();
        }
        set_last_errno(0);
        format!(
            "{{\"bsize\":{},\"frsize\":{},\"blocks\":{},\"bfree\":{},\"bavail\":{},\"files\":{},\"ffree\":{},\"namelen\":{}}}",
            st.f_bsize,
            st.f_frsize,
            st.f_blocks,
            st.f_bfree,
            st.f_bavail,
            st.f_files,
            st.f_ffree,
            st.f_namemax
        )
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct DarwinStatVfs {
            f_bsize: u64,
            f_frsize: u64,
            f_blocks: u32,
            f_bfree: u32,
            f_bavail: u32,
            f_files: u32,
            f_ffree: u32,
            f_favail: u32,
            f_fsid: u64,
            f_flag: u64,
            f_namemax: u64,
            _spare: [u64; 4],
        }
        let Ok(c_path) = std::ffi::CString::new(path) else {
            set_last_errno(EINVAL_VAL);
            return String::new();
        };
        // SAFETY: Zero-initialized buffer matching 64-bit Darwin `struct statvfs`.
        let mut st: DarwinStatVfs = unsafe { std::mem::zeroed() };
        if unsafe { statvfs(c_path.as_ptr(), (&mut st as *mut DarwinStatVfs).cast()) } != 0 {
            capture_os_errno();
            return String::new();
        }
        set_last_errno(0);
        format!(
            "{{\"bsize\":{},\"frsize\":{},\"blocks\":{},\"bfree\":{},\"bavail\":{},\"files\":{},\"ffree\":{},\"namelen\":{}}}",
            st.f_bsize,
            st.f_frsize,
            st.f_blocks,
            st.f_bfree,
            st.f_bavail,
            st.f_files,
            st.f_ffree,
            st.f_namemax
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        set_last_errno(0);
        "{\"bsize\":4096,\"frsize\":4096,\"blocks\":1048576,\"bfree\":524288,\"bavail\":524288,\"files\":65536,\"ffree\":32768,\"namelen\":255}".to_string()
    }
}

// ============================================================================
// Group 4 — Linux Namespaces, Mounts & `/dev/fuse` Bootstrap
// ============================================================================

pub fn sys_unshare(flags: i64) -> i64 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Standard Linux `unshare(2)` syscall invoked inside `SysRaw` + `trusted`.
        if unsafe { unshare(flags as i32) } == 0 {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = flags;
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn sys_write_id_maps(uid: i64, gid: i64) -> i64 {
    #[cfg(target_os = "linux")]
    {
        if uid < 0 || gid < 0 {
            set_last_errno(EINVAL_VAL);
            return -1;
        }
        // Writing "deny" to `/proc/self/setgroups` is required before writing `gid_map` in
        // unprivileged user namespaces on Linux >= 3.19 (ignore ENOENT on older kernels).
        if let Err(e) = std::fs::write("/proc/self/setgroups", b"deny\n")
            && e.raw_os_error() != Some(2)
        {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            return -1;
        }
        let umap = format!("0 {uid} 1\n");
        if let Err(e) = std::fs::write("/proc/self/uid_map", umap.as_bytes()) {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            return -1;
        }
        let gmap = format!("0 {gid} 1\n");
        if let Err(e) = std::fs::write("/proc/self/gid_map", gmap.as_bytes()) {
            set_last_errno(e.raw_os_error().map(i64::from).unwrap_or(1));
            return -1;
        }
        set_last_errno(0);
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (uid, gid);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn sys_mount(source: &str, target: &str, fstype: &str, flags: i64, opts: &str) -> i64 {
    #[cfg(target_os = "linux")]
    {
        let Ok(c_target) = std::ffi::CString::new(target) else {
            set_last_errno(EINVAL_VAL);
            return -1;
        };
        let c_src = if source.is_empty() {
            None
        } else {
            match std::ffi::CString::new(source) {
                Ok(s) => Some(s),
                Err(_) => {
                    set_last_errno(EINVAL_VAL);
                    return -1;
                }
            }
        };
        let c_fs = if fstype.is_empty() {
            None
        } else {
            match std::ffi::CString::new(fstype) {
                Ok(s) => Some(s),
                Err(_) => {
                    set_last_errno(EINVAL_VAL);
                    return -1;
                }
            }
        };
        let c_opts = if opts.is_empty() {
            None
        } else {
            match std::ffi::CString::new(opts) {
                Ok(s) => Some(s),
                Err(_) => {
                    set_last_errno(EINVAL_VAL);
                    return -1;
                }
            }
        };
        // SAFETY: Valid NUL-terminated C strings (or NULL) passed to Linux `mount(2)`.
        let rc = unsafe {
            mount(
                c_src.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                c_target.as_ptr(),
                c_fs.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                flags as u64,
                c_opts
                    .as_ref()
                    .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
            )
        };
        if rc == 0 {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, target, fstype, flags, opts);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn sys_umount(target: &str, flags: i64) -> i64 {
    #[cfg(target_os = "linux")]
    {
        let Ok(c_target) = std::ffi::CString::new(target) else {
            set_last_errno(EINVAL_VAL);
            return -1;
        };
        // SAFETY: Valid NUL-terminated path passed to Linux `umount2(2)`.
        if unsafe { umount2(c_target.as_ptr(), flags as i32) } == 0 {
            set_last_errno(0);
            0
        } else {
            capture_os_errno();
            -1
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target, flags);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

#[cfg(target_os = "linux")]
fn recv_fd_scm_rights(sock_fd: i32) -> i32 {
    #[repr(C)]
    struct IoVec {
        iov_base: *mut core::ffi::c_void,
        iov_len: usize,
    }
    #[repr(C)]
    struct MsgHdr {
        msg_name: *mut core::ffi::c_void,
        msg_namelen: u32,
        _pad0: u32,
        msg_iov: *mut IoVec,
        msg_iovlen: usize,
        msg_control: *mut core::ffi::c_void,
        msg_controllen: usize,
        msg_flags: i32,
        _pad1: i32,
    }
    #[repr(C)]
    struct CmsgHdr {
        cmsg_len: usize,
        cmsg_level: i32,
        cmsg_type: i32,
    }

    const SOL_SOCKET: i32 = 1;
    const SCM_RIGHTS: i32 = 1;

    let mut dummy = [0u8; 1];
    let mut iov = IoVec {
        iov_base: dummy.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0u64; 8];
    let mut hdr = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cbuf.as_mut_ptr().cast(),
        msg_controllen: std::mem::size_of_val(&cbuf),
        msg_flags: 0,
        _pad1: 0,
    };
    // SAFETY: Valid `msghdr`, `iovec`, and aligned control buffer passed to `recvmsg(2)`.
    let n = unsafe { recvmsg(sock_fd, (&mut hdr as *mut MsgHdr).cast(), 0) };
    if n < 0 {
        capture_os_errno();
        return -1;
    }
    if (hdr.msg_controllen & 0xFFFF_FFFF) < 20 {
        return -1;
    }
    // SAFETY: `cbuf` is 8-byte aligned and at least 64 bytes long.
    let cmsg = unsafe { &*(cbuf.as_ptr() as *const CmsgHdr) };
    if cmsg.cmsg_level == SOL_SOCKET && cmsg.cmsg_type == SCM_RIGHTS {
        let fd_ptr = unsafe { (cbuf.as_ptr() as *const u8).add(16) as *const i32 };
        let got_fd = unsafe { std::ptr::read_unaligned(fd_ptr) };
        if got_fd >= 0 {
            set_cloexec(got_fd);
            return got_fd;
        }
    }
    -1
}

/// Open and mount `/dev/fuse` at `mountpoint`, returning the mounted `/dev/fuse` FD (`>= 0`) or `-1`.
///
/// Tries direct Linux `mount("fuse", mountpoint, "fuse", ...)` first (works inside root or
/// unprivileged `CLONE_NEWUSER | CLONE_NEWNS`), and falls back to `fusermount3`/`fusermount`
/// `_FUSE_COMMFD` Unix `SCM_RIGHTS` FD passing when `mount(2)` returns `EPERM`/`EACCES`.
pub fn sys_fuse_mount(mountpoint: &str, opts: &str) -> i64 {
    #[cfg(target_os = "linux")]
    {
        const MS_NOSUID: i64 = 2;
        const MS_NODEV: i64 = 4;

        // Path A: Direct `/dev/fuse` open + `mount(2)` (root or `CLONE_NEWUSER | CLONE_NEWNS`).
        let fuse_fd = fd_open("/dev/fuse", 2 | TK_O_CLOEXEC, 0);
        if fuse_fd >= 0 {
            let uid = unsafe { geteuid() };
            let gid = unsafe { getegid() };
            let data = if opts.is_empty() {
                format!("fd={fuse_fd},rootmode=40000,user_id={uid},group_id={gid}")
            } else {
                format!("fd={fuse_fd},rootmode=40000,user_id={uid},group_id={gid},{opts}")
            };
            if sys_mount("fuse", mountpoint, "fuse", MS_NOSUID | MS_NODEV, &data) == 0 {
                set_last_errno(0);
                return fuse_fd;
            }
            let mount_err = last_errno();
            let _ = fd_close(fuse_fd);
            // Only fall back to `fusermount3` on permission errors (`EPERM=1`, `EACCES=13`).
            if mount_err != 1 && mount_err != 13 {
                set_last_errno(mount_err);
                return -1;
            }
        }

        // Path B: `fusermount3` (or `fusermount`) with `_FUSE_COMMFD` Unix `SCM_RIGHTS`.
        const AF_UNIX: i32 = 1;
        const SOCK_STREAM: i32 = 1;
        let mut sv = [-1i32; 2];
        if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            capture_os_errno();
            return -1;
        }
        set_cloexec(sv[0]);
        // Keep `sv[1]` inheritable so `fusermount3` can send the `/dev/fuse` FD over `_FUSE_COMMFD`.

        for bin in ["fusermount3", "fusermount"] {
            let mut cmd = std::process::Command::new(bin);
            cmd.env("_FUSE_COMMFD", sv[1].to_string());
            if !opts.is_empty() {
                cmd.arg("-o").arg(opts);
            }
            cmd.arg("--").arg(mountpoint);
            if let Ok(mut child) = cmd.spawn() {
                unsafe {
                    let _ = close(sv[1]);
                }
                sv[1] = -1;
                let received = recv_fd_scm_rights(sv[0]);
                unsafe {
                    let _ = close(sv[0]);
                }
                let _ = child.wait();
                if received >= 0 {
                    set_last_errno(0);
                    return i64::from(received);
                }
                return -1;
            }
        }
        unsafe {
            let _ = close(sv[0]);
            if sv[1] >= 0 {
                let _ = close(sv[1]);
            }
        }
        set_last_errno(2); // ENOENT
        -1
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mountpoint, opts);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

// ============================================================================
// Group 5 — Linux `/dev/net/tun` & Interface / Route Configuration
// ============================================================================

#[cfg(target_os = "linux")]
#[repr(C)]
struct IfReqRaw {
    ifr_name: [u8; 16],
    ifr_data: [u8; 24],
}

#[cfg(target_os = "linux")]
fn make_ifreq(ifname: &str) -> Option<IfReqRaw> {
    let bytes = ifname.as_bytes();
    if bytes.is_empty() || bytes.len() >= 16 || bytes.contains(&0) {
        return None;
    }
    let mut ifr = IfReqRaw {
        ifr_name: [0u8; 16],
        ifr_data: [0u8; 24],
    };
    ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);
    Some(ifr)
}

#[cfg(target_os = "linux")]
fn encode_sockaddr_in(ip: std::net::Ipv4Addr) -> [u8; 16] {
    let mut sa = [0u8; 16];
    // sin_family = AF_INET (2) in native endianness
    sa[0..2].copy_from_slice(&2u16.to_ne_bytes());
    // sin_port = 0 (bytes 2..4)
    // sin_addr = IPv4 octets (bytes 4..8, network byte order)
    sa[4..8].copy_from_slice(&ip.octets());
    sa
}

pub fn sys_tun_open(ifname: &str) -> i64 {
    #[cfg(target_os = "linux")]
    {
        const TUNSETIFF: u64 = 0x4004_54ca;
        const IFF_TUN: i16 = 0x0001;
        const IFF_NO_PI: i16 = 0x1000;

        let mut ifr = IfReqRaw {
            ifr_name: [0u8; 16],
            ifr_data: [0u8; 24],
        };
        if !ifname.is_empty() {
            let Some(populated) = make_ifreq(ifname) else {
                set_last_errno(EINVAL_VAL);
                return -1;
            };
            ifr = populated;
        }
        ifr.ifr_data[0..2].copy_from_slice(&(IFF_TUN | IFF_NO_PI).to_ne_bytes());

        let fd = fd_open("/dev/net/tun", 2 | TK_O_CLOEXEC, 0);
        if fd < 0 {
            return -1;
        }
        // SAFETY: Valid 40-byte `struct ifreq` passed to Linux `ioctl(TUNSETIFF)`.
        if unsafe { ioctl(fd as i32, TUNSETIFF, &mut ifr as *mut IfReqRaw) } != 0 {
            capture_os_errno();
            let _ = fd_close(fd);
            return -1;
        }
        set_last_errno(0);
        fd
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ifname;
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn sys_net_if_up(ifname: &str, ipv4: &str, prefix_len: i64, mtu: i64) -> i64 {
    #[cfg(target_os = "linux")]
    {
        const AF_INET: i32 = 2;
        const SOCK_DGRAM: i32 = 2;
        const SIOCGIFFLAGS: u64 = 0x8913;
        const SIOCSIFFLAGS: u64 = 0x8914;
        const SIOCSIFADDR: u64 = 0x8916;
        const SIOCSIFNETMASK: u64 = 0x891c;
        const SIOCSIFMTU: u64 = 0x8922;
        const IFF_UP: i16 = 0x0001;
        const IFF_RUNNING: i16 = 0x0040;

        let Some(base_ifr) = make_ifreq(ifname) else {
            set_last_errno(EINVAL_VAL);
            return -1;
        };
        // SAFETY: Opening an AF_INET DGRAM control socket for Linux interface ioctls.
        let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if sock < 0 {
            capture_os_errno();
            return -1;
        }
        set_cloexec(sock);

        if !ipv4.is_empty() {
            let Ok(addr) = ipv4.parse::<std::net::Ipv4Addr>() else {
                unsafe {
                    let _ = close(sock);
                }
                set_last_errno(EINVAL_VAL);
                return -1;
            };
            let mut ifr = IfReqRaw {
                ifr_name: base_ifr.ifr_name,
                ifr_data: [0u8; 24],
            };
            ifr.ifr_data[0..16].copy_from_slice(&encode_sockaddr_in(addr));
            if unsafe { ioctl(sock, SIOCSIFADDR, &mut ifr as *mut IfReqRaw) } != 0 {
                capture_os_errno();
                unsafe {
                    let _ = close(sock);
                }
                return -1;
            }
            if (0..=32).contains(&prefix_len) {
                let mask_u32 = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len as u32)
                };
                let mask_ip = std::net::Ipv4Addr::from(mask_u32);
                let mut mifr = IfReqRaw {
                    ifr_name: base_ifr.ifr_name,
                    ifr_data: [0u8; 24],
                };
                mifr.ifr_data[0..16].copy_from_slice(&encode_sockaddr_in(mask_ip));
                if unsafe { ioctl(sock, SIOCSIFNETMASK, &mut mifr as *mut IfReqRaw) } != 0 {
                    capture_os_errno();
                    unsafe {
                        let _ = close(sock);
                    }
                    return -1;
                }
            }
        }

        if mtu > 0 {
            let mut ifr = IfReqRaw {
                ifr_name: base_ifr.ifr_name,
                ifr_data: [0u8; 24],
            };
            ifr.ifr_data[0..4].copy_from_slice(&(mtu as i32).to_ne_bytes());
            if unsafe { ioctl(sock, SIOCSIFMTU, &mut ifr as *mut IfReqRaw) } != 0 {
                capture_os_errno();
                unsafe {
                    let _ = close(sock);
                }
                return -1;
            }
        }

        let mut flag_ifr = IfReqRaw {
            ifr_name: base_ifr.ifr_name,
            ifr_data: [0u8; 24],
        };
        if unsafe { ioctl(sock, SIOCGIFFLAGS, &mut flag_ifr as *mut IfReqRaw) } != 0 {
            capture_os_errno();
            unsafe {
                let _ = close(sock);
            }
            return -1;
        }
        let cur_flags = i16::from_ne_bytes([flag_ifr.ifr_data[0], flag_ifr.ifr_data[1]]);
        let new_flags = cur_flags | IFF_UP | IFF_RUNNING;
        flag_ifr.ifr_data[0..2].copy_from_slice(&new_flags.to_ne_bytes());
        let rc = unsafe { ioctl(sock, SIOCSIFFLAGS, &mut flag_ifr as *mut IfReqRaw) };
        if rc != 0 {
            capture_os_errno();
            unsafe {
                let _ = close(sock);
            }
            return -1;
        }
        unsafe {
            let _ = close(sock);
        }
        set_last_errno(0);
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, ipv4, prefix_len, mtu);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

pub fn sys_net_route_default(ifname: &str, gw_ipv4: &str) -> i64 {
    #[cfg(target_os = "linux")]
    {
        const AF_INET: i32 = 2;
        const SOCK_DGRAM: i32 = 2;
        const SIOCADDRT: u64 = 0x890b;
        const RTF_UP: u16 = 0x0001;
        const RTF_GATEWAY: u16 = 0x0002;

        // Exact 64-bit Linux `struct rtentry` layout (size=120, dst=8, gw=24, mask=40, flags=56, dev=88).
        #[repr(C)]
        struct RtEntry {
            rt_pad1: u64,
            rt_dst: [u8; 16],
            rt_gateway: [u8; 16],
            rt_genmask: [u8; 16],
            rt_flags: u16,
            rt_pad2: i16,
            _pad_align: u32,
            rt_pad3: u64,
            rt_tos: u8,
            rt_class: u8,
            rt_pad4: [i16; 3],
            rt_metric: i16,
            _pad_dev: [u8; 6],
            rt_dev: *mut core::ffi::c_char,
            rt_mtu: u64,
            rt_window: u64,
            rt_irtt: u16,
            _pad_end: [u8; 6],
        }
        const _: () = assert!(std::mem::size_of::<RtEntry>() == 120);
        const _: () = assert!(std::mem::offset_of!(RtEntry, rt_dst) == 8);
        const _: () = assert!(std::mem::offset_of!(RtEntry, rt_gateway) == 24);
        const _: () = assert!(std::mem::offset_of!(RtEntry, rt_genmask) == 40);
        const _: () = assert!(std::mem::offset_of!(RtEntry, rt_flags) == 56);
        const _: () = assert!(std::mem::offset_of!(RtEntry, rt_dev) == 88);

        let c_dev = if ifname.is_empty() {
            None
        } else {
            match std::ffi::CString::new(ifname) {
                Ok(s) => Some(s),
                Err(_) => {
                    set_last_errno(EINVAL_VAL);
                    return -1;
                }
            }
        };

        let mut rt = RtEntry {
            rt_pad1: 0,
            rt_dst: encode_sockaddr_in(std::net::Ipv4Addr::UNSPECIFIED),
            rt_gateway: encode_sockaddr_in(std::net::Ipv4Addr::UNSPECIFIED),
            rt_genmask: encode_sockaddr_in(std::net::Ipv4Addr::UNSPECIFIED),
            rt_flags: RTF_UP,
            rt_pad2: 0,
            _pad_align: 0,
            rt_pad3: 0,
            rt_tos: 0,
            rt_class: 0,
            rt_pad4: [0; 3],
            rt_metric: 0,
            _pad_dev: [0; 6],
            rt_dev: c_dev
                .as_ref()
                .map_or(std::ptr::null_mut(), |s| s.as_ptr().cast_mut()),
            rt_mtu: 0,
            rt_window: 0,
            rt_irtt: 0,
            _pad_end: [0; 6],
        };

        if !gw_ipv4.is_empty() {
            let Ok(gw) = gw_ipv4.parse::<std::net::Ipv4Addr>() else {
                set_last_errno(EINVAL_VAL);
                return -1;
            };
            rt.rt_gateway = encode_sockaddr_in(gw);
            rt.rt_flags |= RTF_GATEWAY;
        }

        // SAFETY: Opening an AF_INET DGRAM control socket and calling `ioctl(SIOCADDRT)`.
        let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if sock < 0 {
            capture_os_errno();
            return -1;
        }
        set_cloexec(sock);
        let rc = unsafe { ioctl(sock, SIOCADDRT, &mut rt as *mut RtEntry) };
        if rc != 0 {
            capture_os_errno();
            unsafe {
                let _ = close(sock);
            }
            return -1;
        }
        unsafe {
            let _ = close(sock);
        }
        set_last_errno(0);
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, gw_ipv4);
        set_last_errno(ENOSYS_VAL);
        -1
    }
}

// ============================================================================
// Group 6 — Base64 & Raw 20-byte SHA-1 Helpers
// ============================================================================

/// Standard RFC 4648 Base64 encode (`Bytes` -> `Str`).
#[must_use]
pub fn base64_encode_str(data: &[u8]) -> String {
    let enc = crate::swiss_core::base64_encode(data, false);
    String::from_utf8(enc).unwrap_or_default()
}

/// Standard RFC 4648 Base64 decode (`Str` -> `Bytes`, tolerating whitespace / URL-safe alphabet).
#[must_use]
pub fn base64_decode_bytes(s: &str) -> Vec<u8> {
    crate::swiss_core::base64_decode(s.as_bytes(), true).unwrap_or_default()
}

/// Raw 20-byte FIPS 180-4 SHA-1 digest (RFC 6455 §1.3 WebSocket `Sec-WebSocket-Accept`).
#[must_use]
pub fn sha1_digest_20(data: &[u8]) -> Vec<u8> {
    let hex = crate::toolbox_hash_net::sha1_bytes_hex(data);
    let mut out = Vec::with_capacity(20);
    let bytes = hex.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let pair = &hex[i..i + 2];
        out.push(u8::from_str_radix(pair, 16).unwrap_or(0));
        i += 2;
    }
    out
}

/// Safe, scoped non-`SysRaw` browser launcher restricted strictly to `http://` and `https://` URLs.
/// Rejects any other scheme, control characters (NUL/CR/LF), or URLs > 4096 bytes.
/// Returns `1` if the OS opener was spawned successfully, `0` otherwise.
pub fn sys_open_url(url: &str) -> i64 {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return 0;
    }
    let lower_prefix = trimmed.get(..8).unwrap_or(trimmed).to_ascii_lowercase();
    if !(lower_prefix.starts_with("http://") || lower_prefix.starts_with("https://")) {
        return 0;
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b' ' || b == b'"' || b == b'\'' || b == b'`')
    {
        return 0;
    }
    if std::env::var_os("TEKTITE_OPEN_URL_DRY_RUN").is_some_and(|v| v != "0" && !v.is_empty()) {
        return 1;
    }
    #[cfg(target_os = "macos")]
    let spawn_res = std::process::Command::new("open")
        .arg(trimmed)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(target_os = "windows")]
    let spawn_res = std::process::Command::new("cmd")
        .args(["/C", "start", "", trimmed])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let spawn_res = std::process::Command::new("xdg-open")
        .arg(trimmed)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    i64::from(spawn_res.is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_sha1_rfc6455_vector() {
        // RFC 6455 §1.3 canonical WebSocket handshake vector
        let key = "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        let digest = sha1_digest_20(key.as_bytes());
        assert_eq!(digest.len(), 20);
        let accept = base64_encode_str(&digest);
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(base64_decode_bytes(&accept), digest);
    }

    #[cfg(unix)]
    #[test]
    fn socketpair_fd_io_and_poll_work() {
        let p = fd_socketpair();
        assert!(p > 0);
        let l = fd_pair_left(p);
        let r = fd_pair_right(p);
        assert!(l >= 0 && r >= 0);
        assert_eq!(fd_poll_slice(&[l, r], 5), -1);
        assert_eq!(fd_write_all(l, b"back9-mux-hdr"), 13);
        assert_eq!(fd_poll_slice(&[l, r], 200), 1);
        let got = fd_read_exact(r, 13);
        assert_eq!(got, b"back9-mux-hdr");
        assert_eq!(fd_close(l), 0);
        assert_eq!(fd_close(r), 0);
    }

    #[cfg(unix)]
    #[test]
    fn proc_spawn_and_pty_spawn_work() {
        let h = proc_spawn(
            "/bin/sh",
            &[
                "-c".to_string(),
                "printf '%s|%s' \"$1\" \"$TK_TEST_ENV\"".to_string(),
                "--".to_string(),
                "hello with spaces".to_string(),
            ],
            "",
            &["TK_TEST_ENV=ok42".to_string()],
        );
        assert!(h > 0, "proc_spawn failed, errno={}", last_errno());
        assert!(proc_pid(h) > 0);
        assert_eq!(proc_close_stdin(h), 0);
        let out_fd = proc_stdout_fd(h);
        assert_eq!(fd_poll_slice(&[out_fd], 2000), 0);
        let out = fd_read(out_fd, 256);
        assert_eq!(out, b"hello with spaces|ok42");
        assert_eq!(proc_wait_managed(h), Some(0));

        let pty = pty_spawn(
            "/bin/sh",
            &["-c".to_string(), "stty size; exit 7".to_string()],
            "",
            33,
            111,
        );
        if pty > 0 {
            let mfd = pty_master_fd(pty);
            assert!(mfd >= 0);
            assert_eq!(pty_resize(pty, 40, 120), 0);
            let mut acc = Vec::new();
            for _ in 0..20 {
                if fd_poll_slice(&[mfd], 200) == 0 {
                    let chunk = fd_read(mfd, 256);
                    if chunk.is_empty() {
                        break;
                    }
                    acc.extend_from_slice(&chunk);
                } else {
                    break;
                }
            }
            let code = pty_wait(pty);
            assert_eq!(code, 7);
            let txt = String::from_utf8_lossy(&acc);
            assert!(
                txt.contains("33 111") || txt.contains("40 120"),
                "expected PTY dimensions in output, got: {txt:?}"
            );
        }
    }
}
