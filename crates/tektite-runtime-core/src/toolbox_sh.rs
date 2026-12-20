//! Zero-dependency POSIX-compatible shell (`sh`) with interactive readline-style line editing,
//! plus standalone POSIX `test`, `[`, `expr`, `clear`, and `tty` applets for `tekbox`.
//!
//! Designed so dropping a single static musl `tekbox` binary into a `FROM scratch` / distroless
//! container gives you an interactive shell with:
//! - Emacs-style readline editing, kill ring, cursor/word movement, `Ctrl-L`, `Ctrl-C`, `Ctrl-D`
//! - Persistent history (`$HISTFILE`), `Up`/`Down`, and `Ctrl-R` incremental reverse search
//! - Context-aware Tab completion (builtins, all `tekbox` applets, `$PATH`, files, `$VAR`)
//! - Multi-line `PS2` continuation and `PS1` prompt escapes (`\u`, `\h`, `\w`, `\W`, `\$`)
//! - POSIX syntax: quoting, redirections (`<`, `>`, `>>`, `>|`, `<<`, `<<-`, `<<<`, `N>&M`, `&>`),
//!   pipelines, `!`, `&&`/`||`/`;`/`&`, subshells `(...)`, brace groups `{ ...; }`,
//!   `if`/`elif`/`else`/`fi`, `for`, `while`, `until`, `case`/`esac`, functions with `local`/`return`,
//!   `$((...))` arithmetic, `$(...)` & `` `...` `` command substitution, full `${...}` parameter
//!   expansion, `$IFS` field splitting, globbing, `trap`, and 30+ POSIX builtins
//! - Transparent standalone `tekbox` applet fallback when host `$PATH` tools are absent!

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

use crate::coreutils_core::{glob_match, io_isatty, stdout_buf};
use crate::linux_sys::{parse_signal_num, signal_name, tty_cols};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

/// Complete list of all 125 `tekbox` applets for standalone fallback dispatch & Tab completion.
pub const ALL_TEKBOX_APPLETS: &[&str] = &[
    "cat",
    "wc",
    "head",
    "tail",
    "sort",
    "uniq",
    "cut",
    "grep",
    "tee",
    "seq",
    "echo",
    "yes",
    "ls",
    "stat",
    "find",
    "cp",
    "mv",
    "rm",
    "mkdir",
    "chmod",
    "sha256sum",
    "basename",
    "dirname",
    "pwd",
    "env",
    "true",
    "false",
    "sponge",
    "ts",
    "combine",
    "isutf8",
    "chronic",
    "ifne",
    "pee",
    "mispipe",
    "errno",
    "parallel",
    "which",
    "kill",
    "hex",
    "xxd",
    "file",
    "ps",
    "base64",
    "base32",
    "base58",
    "dig",
    "tr",
    "tac",
    "xargs",
    "du",
    "sleep",
    "touch",
    "ln",
    "realpath",
    "date",
    "uname",
    "df",
    "id",
    "whoami",
    "hostname",
    "nproc",
    "uptime",
    "readlink",
    "mktemp",
    "timeout",
    "watch",
    "strings",
    "diff",
    "tree",
    "shuf",
    "rev",
    "nl",
    "paste",
    "comm",
    "split",
    "md5sum",
    "sha1sum",
    "sha512sum",
    "cksum",
    "nc",
    "curl",
    "jq",
    "gzip",
    "gunzip",
    "zcat",
    "tar",
    "ss",
    "free",
    "pgrep",
    "pkill",
    "column",
    "envsubst",
    "printf",
    "sed",
    "awk",
    "uuid",
    "jwt",
    "serve",
    "b3sum",
    "sh",
    "test",
    "[",
    "expr",
    "clear",
    "tty",
    "ping",
    "route",
    "ip",
    "arp",
    "traceroute",
    "netstat",
    "dd",
    "mount",
    "umount",
    "lsof",
    "top",
    "chown",
    "rmdir",
    "cmp",
    "sysctl",
    "dmesg",
    "chroot",
    "nohup",
    "od",
];

const SHELL_BUILTINS: &[&str] = &[
    ":", ".", "alias", "break", "cd", "command", "continue", "echo", "eval", "exec", "exit",
    "export", "false", "getopts", "hash", "history", "jobs", "kill", "local", "printf", "pwd",
    "read", "readonly", "return", "set", "shift", "source", "test", "[", "times", "trap", "true",
    "type", "umask", "unalias", "unset", "wait",
];

const SPECIAL_BUILTINS: &[&str] = &[
    ":", ".", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set",
    "shift", "times", "trap", "unset",
];

// ============================================================================
// Unix FFI Bindings (Zero External Crates)
// ============================================================================

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: usize,
    c_oflag: usize,
    c_cflag: usize,
    c_lflag: usize,
    c_cc: [u8; 20],
    c_ispeed: usize,
    c_ospeed: usize,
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

#[cfg(unix)]
unsafe extern "C" {
    fn tcgetattr(fd: i32, termios_p: *mut core::ffi::c_void) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const core::ffi::c_void) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn dup(oldfd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn umask(mask: u32) -> u32;
    fn getpid() -> i32;
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn access(path: *const core::ffi::c_char, mode: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn execve(
        file: *const core::ffi::c_char,
        argv: *const *const core::ffi::c_char,
        envp: *const *const core::ffi::c_char,
    ) -> i32;
    fn _exit(status: i32) -> !;
    fn gethostname(name: *mut u8, len: usize) -> i32;
    fn ttyname(fd: i32) -> *const core::ffi::c_char;
}

static SH_GOT_SIGINT: AtomicBool = AtomicBool::new(false);
static SH_PENDING_TRAPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(unix)]
extern "C" fn sh_sigint_handler(_sig: i32) {
    SH_GOT_SIGINT.store(true, Ordering::SeqCst);
    SH_PENDING_TRAPS.fetch_or(1u64 << 2, Ordering::SeqCst);
}

#[cfg(unix)]
extern "C" fn sh_trap_handler(sig: i32) {
    if (1..64).contains(&sig) {
        SH_PENDING_TRAPS.fetch_or(1u64 << (sig as u32), Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn restore_child_signals() {
    // Restore SIGINT (2), SIGQUIT (3), SIGPIPE (13), SIGTERM (15) to SIG_DFL (0)
    unsafe {
        signal(2, 0);
        signal(3, 0);
        signal(13, 0);
        signal(15, 0);
    }
}

#[cfg(unix)]
fn wait_status_to_exit_code(status: i32) -> i32 {
    if (status & 0x7f) == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

fn write_stdout_all(data: &[u8]) {
    if let Ok(mut out) = stdout_buf().lock() {
        let _ = out.write_all(data);
        let _ = out.flush();
    } else {
        let _ = io::stdout().write_all(data);
        let _ = io::stdout().flush();
    }
}

fn flush_all_stdio() {
    if let Ok(mut out) = stdout_buf().lock() {
        let _ = out.flush();
    }
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
}

// ============================================================================
// Standalone Small Shell-Companion Applets (`clear`, `tty`, `expr`, `test`, `[`)
// ============================================================================

pub fn run_clear(args: &[String]) -> i64 {
    let mut keep_scrollback = false;
    for a in args {
        if a == "-x" {
            keep_scrollback = true;
        }
    }
    let seq = if keep_scrollback {
        b"\x1b[H\x1b[2J".as_slice()
    } else {
        b"\x1b[H\x1b[2J\x1b[3J".as_slice()
    };
    write_stdout_all(seq);
    0
}

pub fn run_tty(args: &[String]) -> i64 {
    let silent = args
        .iter()
        .any(|a| a == "-s" || a == "--silent" || a == "--quiet");
    if io_isatty(0) == 0 {
        if !silent {
            write_stdout_all(b"not a tty\n");
        }
        return 1;
    }
    #[cfg(unix)]
    {
        let name = unsafe {
            let p = ttyname(0);
            if p.is_null() {
                None
            } else {
                std::ffi::CStr::from_ptr(p)
                    .to_str()
                    .ok()
                    .map(ToString::to_string)
            }
        }
        .or_else(|| {
            fs::read_link("/proc/self/fd/0")
                .ok()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| "/dev/tty".to_string());
        if !silent {
            write_stdout_all(format!("{name}\n").as_bytes());
        }
        0
    }
    #[cfg(not(unix))]
    {
        if !silent {
            write_stdout_all(b"/dev/tty\n");
        }
        0
    }
}

// ============================================================================
// POSIX `test` / `[` Engine (Shared by `sh` builtin & standalone applets)
// ============================================================================

pub fn run_test(args: &[String], bracket_mode: bool) -> i64 {
    let slice: &[String] = if bracket_mode {
        match args.last() {
            Some(last) if last == "]" => &args[..args.len() - 1],
            _ => {
                let _ = writeln!(io::stderr(), "[: missing `]`");
                return 2;
            }
        }
    } else {
        args
    };
    match eval_test_expr(slice) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            let cmd = if bracket_mode { "[" } else { "test" };
            let _ = writeln!(io::stderr(), "{cmd}: {e}");
            2
        }
    }
}

fn eval_test_expr(args: &[String]) -> Result<bool, String> {
    match args.len() {
        0 => Ok(false),
        1 => Ok(!args[0].is_empty()),
        2 => {
            if args[0] == "!" {
                Ok(args[1].is_empty())
            } else if is_unary_test_op(&args[0]) {
                eval_unary_test(&args[0], &args[1])
            } else {
                Err(format!("unexpected operator `{}`", args[0]))
            }
        }
        3 => {
            if is_binary_test_op(&args[1]) {
                eval_binary_test(&args[0], &args[1], &args[2])
            } else if args[0] == "!" {
                Ok(!eval_test_expr(&args[1..])?)
            } else if args[0] == "(" && args[2] == ")" {
                Ok(!args[1].is_empty())
            } else if args[1] == "-a" {
                Ok(!args[0].is_empty() && !args[2].is_empty())
            } else if args[1] == "-o" {
                Ok(!args[0].is_empty() || !args[2].is_empty())
            } else {
                Err(format!("unexpected binary operator `{}`", args[1]))
            }
        }
        4 if args[0] == "!" => Ok(!eval_test_expr(&args[1..])?),
        4 if args[0] == "(" && args[3] == ")" => eval_test_expr(&args[1..3]),
        _ => {
            let mut pos = 0usize;
            let val = parse_test_or(args, &mut pos)?;
            if pos < args.len() {
                return Err(format!("extra argument `{}`", args[pos]));
            }
            Ok(val)
        }
    }
}

fn parse_test_or(args: &[String], pos: &mut usize) -> Result<bool, String> {
    let mut lhs = parse_test_and(args, pos)?;
    while *pos < args.len() && args[*pos] == "-o" {
        *pos += 1;
        let rhs = parse_test_and(args, pos)?;
        lhs = lhs || rhs;
    }
    Ok(lhs)
}

fn parse_test_and(args: &[String], pos: &mut usize) -> Result<bool, String> {
    let mut lhs = parse_test_not(args, pos)?;
    while *pos < args.len() && args[*pos] == "-a" {
        *pos += 1;
        let rhs = parse_test_not(args, pos)?;
        lhs = lhs && rhs;
    }
    Ok(lhs)
}

fn parse_test_not(args: &[String], pos: &mut usize) -> Result<bool, String> {
    if *pos < args.len() && args[*pos] == "!" {
        *pos += 1;
        return Ok(!parse_test_not(args, pos)?);
    }
    parse_test_primary(args, pos)
}

fn parse_test_primary(args: &[String], pos: &mut usize) -> Result<bool, String> {
    if *pos >= args.len() {
        return Err("expected expression".to_string());
    }
    if args[*pos] == "(" {
        *pos += 1;
        let val = parse_test_or(args, pos)?;
        if *pos >= args.len() || args[*pos] != ")" {
            return Err("missing `)`".to_string());
        }
        *pos += 1;
        return Ok(val);
    }
    if *pos + 2 < args.len() && is_binary_test_op(&args[*pos + 1]) {
        let res = eval_binary_test(&args[*pos], &args[*pos + 1], &args[*pos + 2])?;
        *pos += 3;
        return Ok(res);
    }
    if *pos + 1 < args.len() && is_unary_test_op(&args[*pos]) {
        let res = eval_unary_test(&args[*pos], &args[*pos + 1])?;
        *pos += 2;
        return Ok(res);
    }
    let v = !args[*pos].is_empty();
    *pos += 1;
    Ok(v)
}

fn is_unary_test_op(op: &str) -> bool {
    matches!(
        op,
        "-z" | "-n"
            | "-e"
            | "-f"
            | "-d"
            | "-L"
            | "-h"
            | "-r"
            | "-w"
            | "-x"
            | "-s"
            | "-b"
            | "-c"
            | "-p"
            | "-S"
            | "-u"
            | "-g"
            | "-k"
            | "-O"
            | "-G"
            | "-t"
    )
}

fn is_binary_test_op(op: &str) -> bool {
    matches!(
        op,
        "=" | "=="
            | "!="
            | "<"
            | ">"
            | "-eq"
            | "-ne"
            | "-lt"
            | "-le"
            | "-gt"
            | "-ge"
            | "-nt"
            | "-ot"
            | "-ef"
    )
}

fn eval_unary_test(op: &str, arg: &str) -> Result<bool, String> {
    match op {
        "-z" => Ok(arg.is_empty()),
        "-n" => Ok(!arg.is_empty()),
        "-e" => Ok(fs::metadata(arg).is_ok()),
        "-f" => Ok(fs::metadata(arg).map(|m| m.is_file()).unwrap_or(false)),
        "-d" => Ok(fs::metadata(arg).map(|m| m.is_dir()).unwrap_or(false)),
        "-L" | "-h" => Ok(fs::symlink_metadata(arg)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)),
        "-s" => Ok(fs::metadata(arg).map(|m| m.len() > 0).unwrap_or(false)),
        "-t" => {
            let fd = arg
                .parse::<i64>()
                .map_err(|_| format!("invalid file descriptor `{arg}`"))?;
            Ok(io_isatty(fd) != 0)
        }
        #[cfg(unix)]
        "-r" | "-w" | "-x" => {
            let mode = match op {
                "-r" => 4, // R_OK
                "-w" => 2, // W_OK
                _ => 1,    // X_OK
            };
            let Ok(cs) = CString::new(arg) else {
                return Ok(false);
            };
            Ok(unsafe { access(cs.as_ptr(), mode) } == 0)
        }
        #[cfg(unix)]
        "-b" | "-c" | "-p" | "-S" | "-u" | "-g" | "-k" | "-O" | "-G" => {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let Ok(m) = fs::metadata(arg) else {
                return Ok(false);
            };
            let ft = m.file_type();
            let mode = m.mode();
            Ok(match op {
                "-b" => ft.is_block_device(),
                "-c" => ft.is_char_device(),
                "-p" => ft.is_fifo(),
                "-S" => ft.is_socket(),
                "-u" => (mode & 0o4000) != 0,
                "-g" => (mode & 0o2000) != 0,
                "-k" => (mode & 0o1000) != 0,
                "-O" => m.uid() == unsafe { geteuid() },
                "-G" => m.gid() == unsafe { getegid() },
                _ => false,
            })
        }
        _ => Ok(false),
    }
}

fn eval_binary_test(lhs: &str, op: &str, rhs: &str) -> Result<bool, String> {
    match op {
        "=" | "==" => Ok(lhs == rhs),
        "!=" => Ok(lhs != rhs),
        "<" => Ok(lhs < rhs),
        ">" => Ok(lhs > rhs),
        "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" => {
            let a = lhs
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("integer expression expected: `{lhs}`"))?;
            let b = rhs
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("integer expression expected: `{rhs}`"))?;
            Ok(match op {
                "-eq" => a == b,
                "-ne" => a != b,
                "-lt" => a < b,
                "-le" => a <= b,
                "-gt" => a > b,
                "-ge" => a >= b,
                _ => unreachable!(),
            })
        }
        "-nt" | "-ot" => {
            let m1 = fs::metadata(lhs).and_then(|m| m.modified()).ok();
            let m2 = fs::metadata(rhs).and_then(|m| m.modified()).ok();
            Ok(match (m1, m2) {
                (Some(t1), Some(t2)) => {
                    if op == "-nt" {
                        t1 > t2
                    } else {
                        t1 < t2
                    }
                }
                (Some(_), None) => op == "-nt",
                (None, Some(_)) => op == "-ot",
                (None, None) => false,
            })
        }
        #[cfg(unix)]
        "-ef" => {
            use std::os::unix::fs::MetadataExt;
            let Ok(m1) = fs::metadata(lhs) else {
                return Ok(false);
            };
            let Ok(m2) = fs::metadata(rhs) else {
                return Ok(false);
            };
            Ok(m1.dev() == m2.dev() && m1.ino() == m2.ino())
        }
        _ => Err(format!("unknown binary operator `{op}`")),
    }
}

// ============================================================================
// POSIX `expr` Evaluator
// ============================================================================

#[derive(Clone, Debug)]
enum ExprVal {
    Int(i64),
    Str(String),
}

impl ExprVal {
    fn as_str(&self) -> String {
        match self {
            Self::Int(n) => n.to_string(),
            Self::Str(s) => s.clone(),
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(s) => s.trim().parse::<i64>().ok(),
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            Self::Int(n) => *n != 0,
            Self::Str(s) => !s.is_empty() && s != "0",
        }
    }
}

pub fn run_expr(args: &[String]) -> i64 {
    if args.is_empty() {
        let _ = writeln!(io::stderr(), "expr: missing operand");
        return 2;
    }
    let mut pos = 0usize;
    match expr_parse_or(args, &mut pos) {
        Ok(val) if pos == args.len() => {
            let s = val.as_str();
            write_stdout_all(format!("{s}\n").as_bytes());
            if val.is_truthy() { 0 } else { 1 }
        }
        Ok(_) => {
            let _ = writeln!(
                io::stderr(),
                "expr: syntax error: unexpected `{}`",
                args[pos]
            );
            2
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "expr: {e}");
            2
        }
    }
}

fn expr_parse_or(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    let mut lhs = expr_parse_and(args, pos)?;
    while *pos < args.len() && args[*pos] == "|" {
        *pos += 1;
        let rhs = expr_parse_and(args, pos)?;
        if !lhs.is_truthy() {
            lhs = rhs;
        }
    }
    Ok(lhs)
}

fn expr_parse_and(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    let mut lhs = expr_parse_cmp(args, pos)?;
    while *pos < args.len() && args[*pos] == "&" {
        *pos += 1;
        let rhs = expr_parse_cmp(args, pos)?;
        if lhs.is_truthy() && rhs.is_truthy() {
            // keep lhs
        } else {
            lhs = ExprVal::Int(0);
        }
    }
    Ok(lhs)
}

fn expr_parse_cmp(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    let mut lhs = expr_parse_add(args, pos)?;
    while *pos < args.len() && matches!(args[*pos].as_str(), "=" | "!=" | "<" | "<=" | ">" | ">=") {
        let op = args[*pos].as_str();
        *pos += 1;
        let rhs = expr_parse_add(args, pos)?;
        let res = if let (Some(a), Some(b)) = (lhs.as_int(), rhs.as_int()) {
            match op {
                "=" => a == b,
                "!=" => a != b,
                "<" => a < b,
                "<=" => a <= b,
                ">" => a > b,
                ">=" => a >= b,
                _ => false,
            }
        } else {
            let a = lhs.as_str();
            let b = rhs.as_str();
            match op {
                "=" => a == b,
                "!=" => a != b,
                "<" => a < b,
                "<=" => a <= b,
                ">" => a > b,
                ">=" => a >= b,
                _ => false,
            }
        };
        lhs = ExprVal::Int(i64::from(res));
    }
    Ok(lhs)
}

fn expr_parse_add(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    let mut lhs = expr_parse_mul(args, pos)?;
    while *pos < args.len() && matches!(args[*pos].as_str(), "+" | "-") {
        let op = args[*pos].as_str();
        *pos += 1;
        let rhs = expr_parse_mul(args, pos)?;
        let a = lhs.as_int().ok_or("non-integer argument")?;
        let b = rhs.as_int().ok_or("non-integer argument")?;
        lhs = ExprVal::Int(if op == "+" {
            a.wrapping_add(b)
        } else {
            a.wrapping_sub(b)
        });
    }
    Ok(lhs)
}

fn expr_parse_mul(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    let mut lhs = expr_parse_colon(args, pos)?;
    while *pos < args.len() && matches!(args[*pos].as_str(), "*" | "/" | "%") {
        let op = args[*pos].as_str();
        *pos += 1;
        let rhs = expr_parse_colon(args, pos)?;
        let a = lhs.as_int().ok_or("non-integer argument")?;
        let b = rhs.as_int().ok_or("non-integer argument")?;
        lhs = match op {
            "*" => ExprVal::Int(a.wrapping_mul(b)),
            "/" => {
                if b == 0 {
                    return Err("division by zero".to_string());
                }
                ExprVal::Int(a.wrapping_div(b))
            }
            "%" => {
                if b == 0 {
                    return Err("division by zero".to_string());
                }
                ExprVal::Int(a.wrapping_rem(b))
            }
            _ => unreachable!(),
        };
    }
    Ok(lhs)
}

fn expr_parse_colon(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    let mut lhs = expr_parse_atom(args, pos)?;
    while *pos < args.len() && args[*pos] == ":" {
        *pos += 1;
        let rhs = expr_parse_atom(args, pos)?;
        lhs = expr_match_bre(&lhs.as_str(), &rhs.as_str());
    }
    Ok(lhs)
}

fn expr_parse_atom(args: &[String], pos: &mut usize) -> Result<ExprVal, String> {
    if *pos >= args.len() {
        return Err("syntax error: unexpected end of expression".to_string());
    }
    match args[*pos].as_str() {
        "(" => {
            *pos += 1;
            let v = expr_parse_or(args, pos)?;
            if *pos >= args.len() || args[*pos] != ")" {
                return Err("syntax error: missing `)`".to_string());
            }
            *pos += 1;
            Ok(v)
        }
        "length" => {
            *pos += 1;
            let s = expr_parse_atom(args, pos)?.as_str();
            Ok(ExprVal::Int(s.chars().count() as i64))
        }
        "substr" => {
            *pos += 1;
            let s = expr_parse_atom(args, pos)?.as_str();
            let start = expr_parse_atom(args, pos)?
                .as_int()
                .ok_or("non-integer argument")?;
            let len = expr_parse_atom(args, pos)?
                .as_int()
                .ok_or("non-integer argument")?;
            if start < 1 || len <= 0 {
                return Ok(ExprVal::Str(String::new()));
            }
            let out: String = s
                .chars()
                .skip((start - 1) as usize)
                .take(len as usize)
                .collect();
            Ok(ExprVal::Str(out))
        }
        "index" => {
            *pos += 1;
            let s = expr_parse_atom(args, pos)?.as_str();
            let chars = expr_parse_atom(args, pos)?.as_str();
            for (idx, c) in s.chars().enumerate() {
                if chars.contains(c) {
                    return Ok(ExprVal::Int((idx + 1) as i64));
                }
            }
            Ok(ExprVal::Int(0))
        }
        "match" => {
            *pos += 1;
            let s = expr_parse_atom(args, pos)?.as_str();
            let pat = expr_parse_atom(args, pos)?.as_str();
            Ok(expr_match_bre(&s, &pat))
        }
        _ => {
            let tok = args[*pos].clone();
            *pos += 1;
            if let Ok(n) = tok.parse::<i64>() {
                Ok(ExprVal::Int(n))
            } else {
                Ok(ExprVal::Str(tok))
            }
        }
    }
}

/// Anchored BRE-subset matcher for `expr STR : PAT` (supports `\( ... \)`, `.`, `*`, `[...]`, `\x`).
fn expr_match_bre(text: &str, pat: &str) -> ExprVal {
    let pat = pat.strip_prefix('^').unwrap_or(pat);
    let mut has_group = false;
    let pchars: Vec<char> = pat.chars().collect();
    let tchars: Vec<char> = text.chars().collect();

    #[derive(Clone)]
    enum Atom {
        Lit(char),
        Any,
        Class(Vec<char>, bool),
        GroupOpen,
        GroupClose,
        EndAnchor,
    }
    #[derive(Clone)]
    struct Item {
        atom: Atom,
        star: bool,
    }

    let mut items = Vec::new();
    let mut i = 0;
    while i < pchars.len() {
        let atom = if pchars[i] == '\\' && i + 1 < pchars.len() {
            i += 1;
            match pchars[i] {
                '(' => {
                    has_group = true;
                    Atom::GroupOpen
                }
                ')' => Atom::GroupClose,
                c => Atom::Lit(c),
            }
        } else if pchars[i] == '.' {
            Atom::Any
        } else if pchars[i] == '$' && i + 1 == pchars.len() {
            Atom::EndAnchor
        } else if pchars[i] == '[' {
            i += 1;
            let neg = i < pchars.len() && (pchars[i] == '^' || pchars[i] == '!');
            if neg {
                i += 1;
            }
            let mut set = Vec::new();
            while i < pchars.len() && pchars[i] != ']' {
                if i + 2 < pchars.len() && pchars[i + 1] == '-' && pchars[i + 2] != ']' {
                    for c in pchars[i]..=pchars[i + 2] {
                        set.push(c);
                    }
                    i += 3;
                } else {
                    set.push(pchars[i]);
                    i += 1;
                }
            }
            Atom::Class(set, neg)
        } else {
            Atom::Lit(pchars[i])
        };
        i += 1;
        let star = if i < pchars.len()
            && pchars[i] == '*'
            && !matches!(atom, Atom::GroupOpen | Atom::GroupClose | Atom::EndAnchor)
        {
            i += 1;
            true
        } else {
            false
        };
        items.push(Item { atom, star });
    }

    fn matches_atom(atom: &Atom, c: char) -> bool {
        match atom {
            Atom::Lit(k) => *k == c,
            Atom::Any => true,
            Atom::Class(set, neg) => {
                let in_set = set.contains(&c);
                if *neg { !in_set } else { in_set }
            }
            _ => false,
        }
    }

    fn backtrack(
        items: &[Item],
        pi: usize,
        tchars: &[char],
        ti: usize,
        gstart: Option<usize>,
        gend: Option<usize>,
        steps: &mut usize,
    ) -> Option<(usize, Option<usize>, Option<usize>)> {
        const MAX_STEPS: usize = 200_000;
        if *steps >= MAX_STEPS {
            return None;
        }
        *steps += 1;
        if pi == items.len() {
            return Some((ti, gstart, gend));
        }
        let it = &items[pi];
        match &it.atom {
            Atom::GroupOpen => backtrack(items, pi + 1, tchars, ti, Some(ti), gend, steps),
            Atom::GroupClose => backtrack(items, pi + 1, tchars, ti, gstart, Some(ti), steps),
            Atom::EndAnchor => {
                if ti == tchars.len() {
                    backtrack(items, pi + 1, tchars, ti, gstart, gend, steps)
                } else {
                    None
                }
            }
            _ if it.star => {
                let mut max_ti = ti;
                while max_ti < tchars.len() && matches_atom(&it.atom, tchars[max_ti]) {
                    max_ti += 1;
                }
                for try_ti in (ti..=max_ti).rev() {
                    if let Some(res) = backtrack(items, pi + 1, tchars, try_ti, gstart, gend, steps)
                    {
                        return Some(res);
                    }
                    if *steps >= MAX_STEPS {
                        return None;
                    }
                }
                None
            }
            _ => {
                if ti < tchars.len() && matches_atom(&it.atom, tchars[ti]) {
                    backtrack(items, pi + 1, tchars, ti + 1, gstart, gend, steps)
                } else {
                    None
                }
            }
        }
    }

    let mut steps = 0usize;
    if let Some((end_idx, gs, ge)) = backtrack(&items, 0, &tchars, 0, None, None, &mut steps) {
        if has_group {
            if let (Some(a), Some(b)) = (gs, ge) {
                ExprVal::Str(tchars[a..b].iter().collect())
            } else {
                ExprVal::Str(String::new())
            }
        } else {
            ExprVal::Int(end_idx as i64)
        }
    } else if has_group {
        ExprVal::Str(String::new())
    } else {
        ExprVal::Int(0)
    }
}

// ============================================================================
// Zero-Dep Readline-Style Interactive Line Editor
// ============================================================================

#[cfg(unix)]
struct RawModeGuard {
    orig: Option<Termios>,
}

#[cfg(unix)]
impl RawModeGuard {
    fn enter() -> Self {
        let mut orig: Termios = unsafe { std::mem::zeroed() };
        if unsafe { tcgetattr(0, (&mut orig as *mut Termios).cast()) } != 0 {
            return Self { orig: None };
        }
        let mut raw = orig;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            // macOS/BSD flags: IXON=0x0200, ICRNL=0x0100; ECHO=0x0008, ICANON=0x0100, ISIG=0x0080, IEXTEN=0x0400
            raw.c_iflag &= !(0x0200 | 0x0100);
            raw.c_lflag &= !(0x0008 | 0x0100 | 0x0080 | 0x0400);
            raw.c_cc[16] = 1; // VMIN
            raw.c_cc[17] = 0; // VTIME
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )))]
        {
            // Linux flags: IXON (0x0400), ICRNL (0x0100); ICANON (0x0002), ECHO (0x0008), ISIG (0x0001), IEXTEN (0x8000)
            raw.c_iflag &= !(0x0400 | 0x0100);
            raw.c_lflag &= !(0x0001 | 0x0002 | 0x0008 | 0x8000);
            raw.c_cc[6] = 1; // VMIN = 1
            raw.c_cc[5] = 0; // VTIME = 0
        }
        unsafe {
            tcsetattr(0, 0, (&raw as *const Termios).cast());
        }
        Self { orig: Some(orig) }
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.orig {
            unsafe {
                tcsetattr(0, 0, (&orig as *const Termios).cast());
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Key {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Tab,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    WordLeft,
    WordRight,
    AltBackspace,
    AltD,
    CtrlA,
    CtrlB,
    CtrlC,
    CtrlD,
    CtrlE,
    CtrlF,
    CtrlG,
    CtrlK,
    CtrlL,
    CtrlN,
    CtrlP,
    CtrlR,
    CtrlT,
    CtrlU,
    CtrlW,
    CtrlY,
    Esc,
    Eof,
}

#[cfg(unix)]
fn read_byte_raw() -> Option<u8> {
    let mut b = [0u8; 1];
    loop {
        let n = unsafe { read(0, b.as_mut_ptr().cast(), 1) };
        if n > 0 {
            return Some(b[0]);
        }
        if n == 0 {
            return None;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return None;
    }
}

#[cfg(unix)]
fn read_key_raw() -> Key {
    let Some(b0) = read_byte_raw() else {
        return Key::Eof;
    };
    match b0 {
        1 => Key::CtrlA,
        2 => Key::CtrlB,
        3 => Key::CtrlC,
        4 => Key::CtrlD,
        5 => Key::CtrlE,
        6 => Key::CtrlF,
        7 => Key::CtrlG,
        8 | 127 => Key::Backspace,
        9 => Key::Tab,
        10 | 13 => Key::Enter,
        11 => Key::CtrlK,
        12 => Key::CtrlL,
        14 => Key::CtrlN,
        16 => Key::CtrlP,
        18 => Key::CtrlR,
        20 => Key::CtrlT,
        21 => Key::CtrlU,
        23 => Key::CtrlW,
        25 => Key::CtrlY,
        27 => {
            // Check if more bytes follow quickly (escape sequence vs bare Esc)
            if crate::linux_sys::poll_fd(0, 35) <= 0 {
                return Key::Esc;
            }
            let Some(b1) = read_byte_raw() else {
                return Key::Esc;
            };
            match b1 {
                b'[' => {
                    let Some(b2) = read_byte_raw() else {
                        return Key::Esc;
                    };
                    match b2 {
                        b'A' => Key::Up,
                        b'B' => Key::Down,
                        b'C' => Key::Right,
                        b'D' => Key::Left,
                        b'H' => Key::Home,
                        b'F' => Key::End,
                        b'0'..=b'9' => {
                            let mut seq = vec![b2];
                            while seq.len() < 8 {
                                let Some(bx) = read_byte_raw() else {
                                    break;
                                };
                                seq.push(bx);
                                if bx.is_ascii_alphabetic() || bx == b'~' {
                                    break;
                                }
                            }
                            match seq.as_slice() {
                                b"1~" | b"7~" => Key::Home,
                                b"4~" | b"8~" => Key::End,
                                b"3~" => Key::Delete,
                                b"1;5C" | b"1;3C" => Key::WordRight,
                                b"1;5D" | b"1;3D" => Key::WordLeft,
                                _ => Key::Esc,
                            }
                        }
                        _ => Key::Esc,
                    }
                }
                b'O' => match read_byte_raw() {
                    Some(b'H') => Key::Home,
                    Some(b'F') => Key::End,
                    Some(b'A') => Key::Up,
                    Some(b'B') => Key::Down,
                    Some(b'C') => Key::Right,
                    Some(b'D') => Key::Left,
                    _ => Key::Esc,
                },
                b'b' | b'B' => Key::WordLeft,
                b'f' | b'F' => Key::WordRight,
                b'd' | b'D' => Key::AltD,
                8 | 127 => Key::AltBackspace,
                _ => Key::Esc,
            }
        }
        b if b < 0x80 => Key::Char(b as char),
        b => {
            // Decode UTF-8 sequence (2-4 bytes)
            let needed = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                1
            };
            let mut bytes = [0u8; 4];
            bytes[0] = b;
            let mut len = 1;
            while len < needed {
                let Some(next) = read_byte_raw() else {
                    break;
                };
                bytes[len] = next;
                len += 1;
            }
            if let Ok(s) = std::str::from_utf8(&bytes[..len])
                && let Some(c) = s.chars().next()
            {
                Key::Char(c)
            } else {
                Key::Esc
            }
        }
    }
}

fn visible_width(s: &str) -> usize {
    let mut w = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else if bytes[i] == 1 || bytes[i] == 2 {
            // readline non-printing markers
            i += 1;
        } else {
            let ch_len = utf8_char_len(bytes[i]);
            w += 1;
            i += ch_len.min(bytes.len() - i);
        }
    }
    w
}

fn utf8_char_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else {
        4
    }
}

enum ReadLineResult {
    Line(String),
    Interrupted,
    Eof,
}

struct LineEditor {
    history: Vec<String>,
    kill_ring: String,
    hist_file: Option<PathBuf>,
}

impl LineEditor {
    fn new(hist_file: Option<PathBuf>) -> Self {
        let mut history = Vec::new();
        if let Some(ref p) = hist_file
            && let Ok(content) = fs::read_to_string(p)
        {
            for line in content.lines() {
                if !line.trim().is_empty() {
                    history.push(line.to_string());
                }
            }
            if history.len() > 2000 {
                let start = history.len() - 2000;
                history.drain(..start);
            }
        }
        Self {
            history,
            kill_ring: String::new(),
            hist_file,
        }
    }

    fn push_history(&mut self, line: &str) {
        let trimmed = line.trim_end_matches('\n');
        if trimmed.trim().is_empty() {
            return;
        }
        if self.history.last().map(String::as_str) == Some(trimmed) {
            return;
        }
        self.history.push(trimmed.to_string());
        if self.history.len() > 2000 {
            self.history.remove(0);
        }
        if let Some(ref p) = self.hist_file
            && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p)
        {
            let _ = writeln!(f, "{trimmed}");
        }
    }

    #[cfg(unix)]
    fn read_line(&mut self, prompt: &str, shell: &Shell) -> ReadLineResult {
        let _guard = RawModeGuard::enter();
        let mut buf: Vec<char> = Vec::new();
        let mut cursor = 0usize;
        let mut hist_idx = self.history.len();
        let mut saved_draft = String::new();
        let mut last_was_tab = false;

        self.render_line(prompt, &buf, cursor);

        loop {
            let key = read_key_raw();
            if key != Key::Tab {
                last_was_tab = false;
            }
            match key {
                Key::Enter => {
                    let _ = io::stdout().write_all(b"\r\n");
                    let _ = io::stdout().flush();
                    let s: String = buf.into_iter().collect();
                    return ReadLineResult::Line(s);
                }
                Key::CtrlC => {
                    let _ = io::stdout().write_all(b"^C\r\n");
                    let _ = io::stdout().flush();
                    return ReadLineResult::Interrupted;
                }
                Key::Eof => {
                    return ReadLineResult::Eof;
                }
                Key::CtrlD => {
                    if buf.is_empty() {
                        let _ = io::stdout().write_all(b"\r\n");
                        let _ = io::stdout().flush();
                        return ReadLineResult::Eof;
                    }
                    if cursor < buf.len() {
                        buf.remove(cursor);
                    }
                }
                Key::Left | Key::CtrlB => {
                    cursor = cursor.saturating_sub(1);
                }
                Key::Right | Key::CtrlF => {
                    if cursor < buf.len() {
                        cursor += 1;
                    }
                }
                Key::Home | Key::CtrlA => {
                    cursor = 0;
                }
                Key::End | Key::CtrlE => {
                    cursor = buf.len();
                }
                Key::WordLeft => {
                    while cursor > 0 && !is_word_char(buf[cursor - 1]) {
                        cursor -= 1;
                    }
                    while cursor > 0 && is_word_char(buf[cursor - 1]) {
                        cursor -= 1;
                    }
                }
                Key::WordRight => {
                    while cursor < buf.len() && !is_word_char(buf[cursor]) {
                        cursor += 1;
                    }
                    while cursor < buf.len() && is_word_char(buf[cursor]) {
                        cursor += 1;
                    }
                }
                Key::Backspace => {
                    if cursor > 0 {
                        cursor -= 1;
                        buf.remove(cursor);
                    }
                }
                Key::Delete => {
                    if cursor < buf.len() {
                        buf.remove(cursor);
                    }
                }
                Key::CtrlK => {
                    if cursor < buf.len() {
                        self.kill_ring = buf[cursor..].iter().collect();
                        buf.truncate(cursor);
                    }
                }
                Key::CtrlU => {
                    if cursor > 0 {
                        self.kill_ring = buf[..cursor].iter().collect();
                        buf.drain(..cursor);
                        cursor = 0;
                    }
                }
                Key::CtrlW | Key::AltBackspace => {
                    if cursor > 0 {
                        let old = cursor;
                        while cursor > 0 && buf[cursor - 1].is_whitespace() {
                            cursor -= 1;
                        }
                        while cursor > 0 && !buf[cursor - 1].is_whitespace() {
                            cursor -= 1;
                        }
                        self.kill_ring = buf[cursor..old].iter().collect();
                        buf.drain(cursor..old);
                    }
                }
                Key::AltD => {
                    if cursor < buf.len() {
                        let start = cursor;
                        let mut end = cursor;
                        while end < buf.len() && !is_word_char(buf[end]) {
                            end += 1;
                        }
                        while end < buf.len() && is_word_char(buf[end]) {
                            end += 1;
                        }
                        self.kill_ring = buf[start..end].iter().collect();
                        buf.drain(start..end);
                    }
                }
                Key::CtrlY => {
                    if !self.kill_ring.is_empty() {
                        for c in self.kill_ring.chars() {
                            buf.insert(cursor, c);
                            cursor += 1;
                        }
                    }
                }
                Key::CtrlT => {
                    if buf.len() >= 2 && cursor > 0 {
                        let idx = if cursor == buf.len() {
                            cursor - 1
                        } else {
                            cursor
                        };
                        buf.swap(idx - 1, idx);
                        if cursor < buf.len() {
                            cursor += 1;
                        }
                    }
                }
                Key::CtrlL => {
                    let _ = io::stdout().write_all(b"\x1b[H\x1b[2J");
                    let _ = io::stdout().flush();
                }
                Key::Up | Key::CtrlP => {
                    if hist_idx > 0 {
                        if hist_idx == self.history.len() {
                            saved_draft = buf.iter().collect();
                        }
                        hist_idx -= 1;
                        buf = self.history[hist_idx].chars().collect();
                        cursor = buf.len();
                    }
                }
                Key::Down | Key::CtrlN => {
                    if hist_idx < self.history.len() {
                        hist_idx += 1;
                        if hist_idx == self.history.len() {
                            buf = saved_draft.chars().collect();
                        } else {
                            buf = self.history[hist_idx].chars().collect();
                        }
                        cursor = buf.len();
                    }
                }
                Key::CtrlR => {
                    if let Some((accepted, run_now)) = self.reverse_search(&buf) {
                        buf = accepted.chars().collect();
                        cursor = buf.len();
                        if run_now {
                            self.render_line(prompt, &buf, cursor);
                            let _ = io::stdout().write_all(b"\r\n");
                            let _ = io::stdout().flush();
                            return ReadLineResult::Line(accepted);
                        }
                    }
                }
                Key::Tab => {
                    let (tok_start, tok) = extract_completion_token(&buf, cursor);
                    let candidates = compute_completions(&buf, tok_start, &tok, shell);
                    if candidates.len() == 1 {
                        let repl = &candidates[0];
                        let is_dir = repl.ends_with('/');
                        let mut new_chars: Vec<char> = repl.chars().collect();
                        if !is_dir {
                            new_chars.push(' ');
                        }
                        buf.splice(tok_start..cursor, new_chars.iter().copied());
                        cursor = tok_start + new_chars.len();
                    } else if candidates.len() > 1 {
                        let lcp = longest_common_prefix(&candidates);
                        if lcp.len() > tok.len() {
                            let new_chars: Vec<char> = lcp.chars().collect();
                            buf.splice(tok_start..cursor, new_chars.iter().copied());
                            cursor = tok_start + new_chars.len();
                        } else if last_was_tab {
                            print_completion_grid(&candidates);
                        } else {
                            last_was_tab = true;
                        }
                    }
                }
                Key::Char(c) => {
                    buf.insert(cursor, c);
                    cursor += 1;
                }
                Key::Esc | Key::CtrlG => {}
            }
            self.render_line(prompt, &buf, cursor);
        }
    }

    #[cfg(not(unix))]
    fn read_line(&mut self, prompt: &str, _shell: &Shell) -> ReadLineResult {
        write_stdout_all(prompt.as_bytes());
        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) => ReadLineResult::Eof,
            Ok(_) => ReadLineResult::Line(line.trim_end_matches(['\r', '\n']).to_string()),
            Err(_) => ReadLineResult::Eof,
        }
    }

    #[cfg(unix)]
    fn reverse_search(&self, orig_buf: &[char]) -> Option<(String, bool)> {
        let mut query = String::new();
        let mut search_from = self.history.len();

        loop {
            let matched = find_history_match(&self.history, &query, search_from);
            let shown = matched.as_deref().unwrap_or("");
            let status = if matched.is_some() || query.is_empty() {
                "reverse-i-search"
            } else {
                "failing reverse-i-search"
            };
            let line = format!("\r\x1b[K({status})`{query}': {shown}");
            let _ = io::stdout().write_all(line.as_bytes());
            let _ = io::stdout().flush();

            match read_key_raw() {
                Key::Enter => {
                    return Some((matched.unwrap_or_else(|| orig_buf.iter().collect()), true));
                }
                Key::CtrlC | Key::CtrlG => {
                    return None;
                }
                Key::Esc | Key::Right | Key::Left | Key::Tab => {
                    return Some((matched.unwrap_or_else(|| orig_buf.iter().collect()), false));
                }
                Key::CtrlR => {
                    if let Some(pos) = find_history_match_idx(&self.history, &query, search_from)
                        && pos > 0
                    {
                        search_from = pos;
                    }
                }
                Key::Backspace => {
                    query.pop();
                    search_from = self.history.len();
                }
                Key::Char(c) => {
                    query.push(c);
                    search_from = self.history.len();
                }
                _ => {}
            }
        }
    }

    fn render_line(&self, prompt: &str, buf: &[char], cursor: usize) {
        let cols = (tty_cols().max(20)) as usize;
        let pw = visible_width(prompt);
        let avail = cols.saturating_sub(pw + 1).max(8);

        let (slice, vis_cursor) = if buf.len() <= avail {
            (buf, cursor)
        } else {
            let start = cursor
                .saturating_sub(avail / 2)
                .min(buf.len().saturating_sub(avail));
            let end = (start + avail).min(buf.len());
            (&buf[start..end], cursor.saturating_sub(start))
        };

        let text: String = slice.iter().collect();
        let target_col = pw + vis_cursor;
        let mut frame = String::with_capacity(prompt.len() + text.len() + 32);
        frame.push_str("\r\x1b[K");
        frame.push_str(prompt);
        frame.push_str(&text);
        frame.push('\r');
        if target_col > 0 {
            frame.push_str(&format!("\x1b[{target_col}C"));
        }
        let _ = io::stdout().write_all(frame.as_bytes());
        let _ = io::stdout().flush();
    }
}

fn find_history_match_idx(history: &[String], query: &str, before_idx: usize) -> Option<usize> {
    if query.is_empty() {
        return before_idx.checked_sub(1);
    }
    let end = before_idx.min(history.len());
    (0..end).rev().find(|&i| history[i].contains(query))
}

fn find_history_match(history: &[String], query: &str, before_idx: usize) -> Option<String> {
    find_history_match_idx(history, query, before_idx).map(|i| history[i].clone())
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn extract_completion_token(buf: &[char], cursor: usize) -> (usize, String) {
    let mut start = cursor;
    while start > 0 {
        let c = buf[start - 1];
        if c.is_whitespace() || matches!(c, '|' | '&' | ';' | '(' | ')' | '<' | '>') {
            break;
        }
        start -= 1;
    }
    (start, buf[start..cursor].iter().collect())
}

fn is_command_position(buf: &[char], tok_start: usize) -> bool {
    let before: String = buf[..tok_start].iter().collect();
    let trimmed = before.trim_end();
    trimmed.is_empty()
        || trimmed.ends_with('|')
        || trimmed.ends_with('&')
        || trimmed.ends_with(';')
        || trimmed.ends_with('(')
        || trimmed.ends_with('{')
}

fn compute_completions(buf: &[char], tok_start: usize, tok: &str, shell: &Shell) -> Vec<String> {
    let mut out = BTreeSet::new();

    // 1. Variable completion (`$VAR` or `${VAR`)
    if let Some(rest) = tok.strip_prefix("${") {
        for k in shell.vars.keys() {
            if k.starts_with(rest) {
                out.insert(format!("${{{k}}}"));
            }
        }
        return out.into_iter().collect();
    }
    if let Some(rest) = tok.strip_prefix('$')
        && !rest.contains('/')
    {
        for k in shell.vars.keys() {
            if k.starts_with(rest) {
                out.insert(format!("${k}"));
            }
        }
        return out.into_iter().collect();
    }

    // 2. Command completion (builtins, functions, aliases, tekbox applets, $PATH)
    if is_command_position(buf, tok_start) && !tok.contains('/') {
        for &b in SHELL_BUILTINS {
            if b.starts_with(tok) {
                out.insert(b.to_string());
            }
        }
        for &a in ALL_TEKBOX_APPLETS {
            if a.starts_with(tok) {
                out.insert(a.to_string());
            }
        }
        for f in shell.functions.keys() {
            if f.starts_with(tok) {
                out.insert(f.clone());
            }
        }
        for al in shell.aliases.keys() {
            if al.starts_with(tok) {
                out.insert(al.clone());
            }
        }
        if let Some(path_val) = shell.get_var("PATH") {
            for dir in path_val.split(':').filter(|d| !d.is_empty()) {
                if let Ok(rd) = fs::read_dir(dir) {
                    for ent in rd.flatten() {
                        if let Some(name) = ent.file_name().to_str()
                            && name.starts_with(tok)
                            && is_executable(&ent.path())
                        {
                            out.insert(name.to_string());
                        }
                    }
                }
            }
        }
        return out.into_iter().collect();
    }

    // 3. Filesystem path completion
    let (expanded_prefix, display_prefix) = if let Some(rest) = tok.strip_prefix("~/") {
        let home = shell.get_var("HOME").unwrap_or_default();
        (format!("{home}/{rest}"), "~/".to_string())
    } else {
        (tok.to_string(), String::new())
    };
    let (dir_part, base_part) = match expanded_prefix.rfind('/') {
        Some(pos) => (&expanded_prefix[..=pos], &expanded_prefix[pos + 1..]),
        None => ("", expanded_prefix.as_str()),
    };
    let search_dir = if dir_part.is_empty() { "." } else { dir_part };
    if let Ok(rd) = fs::read_dir(search_dir) {
        for ent in rd.flatten() {
            let Some(name) = ent.file_name().to_str().map(ToString::to_string) else {
                continue;
            };
            if name.starts_with('.') && !base_part.starts_with('.') {
                continue;
            }
            if !name.starts_with(base_part) {
                continue;
            }
            let is_dir = ent.path().is_dir();
            let mut candidate = if !display_prefix.is_empty() {
                let home = shell.get_var("HOME").unwrap_or_default();
                let rel_dir = dir_part
                    .strip_prefix(&format!("{home}/"))
                    .unwrap_or(dir_part);
                format!("~/{rel_dir}{name}")
            } else {
                format!("{dir_part}{name}")
            };
            if is_dir {
                candidate.push('/');
            }
            out.insert(candidate);
        }
    }
    out.into_iter().collect()
}

fn longest_common_prefix(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let first: Vec<char> = items[0].chars().collect();
    let mut len = first.len();
    for item in &items[1..] {
        let mut i = 0;
        for c in item.chars() {
            if i >= len || first[i] != c {
                break;
            }
            i += 1;
        }
        len = i;
    }
    first[..len].iter().collect()
}

fn print_completion_grid(candidates: &[String]) {
    let cols = (tty_cols().max(40)) as usize;
    let max_len = candidates.iter().map(String::len).max().unwrap_or(1) + 2;
    let per_row = (cols / max_len).max(1);
    let mut out = String::from("\r\n");
    for (idx, item) in candidates.iter().enumerate() {
        out.push_str(item);
        if (idx + 1) % per_row == 0 || idx + 1 == candidates.len() {
            out.push_str("\r\n");
        } else {
            for _ in item.len()..max_len {
                out.push(' ');
            }
        }
    }
    let _ = io::stdout().write_all(out.as_bytes());
    let _ = io::stdout().flush();
}

// ============================================================================
// POSIX Shell Lexer & AST
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Word(String),
    IoNumber(i32),
    Newline,
    Semi,
    Dsemi, // ;;
    Amp,
    AndIf,                 // &&
    OrIf,                  // ||
    Pipe,                  // |
    LParen,                // (
    RParen,                // )
    Less,                  // <
    Great,                 // >
    Dgreat,                // >>
    Clobber,               // >|
    LessAnd,               // <&
    GreatAnd,              // >&
    LessGreat,             // <>
    AndGreat,              // &>
    HereDoc(String, bool), // (body, expand)
    HereStr,               // <<<
}

fn lex_shell(input: &str) -> Result<Vec<Tok>, String> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut pending_heredocs: Vec<(usize, String, bool, bool)> = Vec::new(); // (tok_idx, delim, strip_tabs, expand)

    while i < bytes.len() {
        let b = bytes[i];
        // Line continuation outside quotes
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            continue;
        }
        // Horizontal whitespace
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        // Comment
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Newline (also consumes pending here-doc bodies!)
        if b == b'\n' {
            i += 1;
            tokens.push(Tok::Newline);
            for (tok_idx, delim, strip_tabs, expand) in pending_heredocs.drain(..) {
                let mut body = String::new();
                while i < bytes.len() {
                    let line_start = i;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    let line = &input[line_start..i];
                    if i < bytes.len() && bytes[i] == b'\n' {
                        i += 1;
                    }
                    let check = if strip_tabs {
                        line.trim_start_matches('\t')
                    } else {
                        line
                    };
                    if check == delim {
                        break;
                    }
                    body.push_str(check);
                    body.push('\n');
                }
                tokens[tok_idx] = Tok::HereDoc(body, expand);
            }
            continue;
        }
        // Multi-char operators
        if b == b'&' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                tokens.push(Tok::AndIf);
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                tokens.push(Tok::AndGreat);
                i += 2;
            } else {
                tokens.push(Tok::Amp);
                i += 1;
            }
            continue;
        }
        if b == b'|' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                tokens.push(Tok::OrIf);
                i += 2;
            } else {
                tokens.push(Tok::Pipe);
                i += 1;
            }
            continue;
        }
        if b == b';' {
            if i + 1 < bytes.len() && bytes[i + 1] == b';' {
                tokens.push(Tok::Dsemi);
                i += 2;
            } else {
                tokens.push(Tok::Semi);
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            tokens.push(Tok::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            tokens.push(Tok::RParen);
            i += 1;
            continue;
        }
        if b == b'<' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'<' && bytes[i + 2] == b'<' {
                tokens.push(Tok::HereStr);
                i += 3;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'<' {
                i += 2;
                let strip_tabs = if i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                    true
                } else {
                    false
                };
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    i += 1;
                }
                let raw_delim = lex_word(input, &mut i)?;
                let quoted =
                    raw_delim.contains('\'') || raw_delim.contains('"') || raw_delim.contains('\\');
                let clean_delim = strip_quotes_simple(&raw_delim);
                let idx = tokens.len();
                tokens.push(Tok::HereDoc(String::new(), !quoted));
                pending_heredocs.push((idx, clean_delim, strip_tabs, !quoted));
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                tokens.push(Tok::LessAnd);
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                tokens.push(Tok::LessGreat);
                i += 2;
            } else {
                tokens.push(Tok::Less);
                i += 1;
            }
            continue;
        }
        if b == b'>' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                tokens.push(Tok::Dgreat);
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                tokens.push(Tok::Clobber);
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                tokens.push(Tok::GreatAnd);
                i += 2;
            } else {
                tokens.push(Tok::Great);
                i += 1;
            }
            continue;
        }

        // Check for IO_NUMBER (all digits immediately followed by `<` or `>`)
        if b.is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < bytes.len()
                && (bytes[j] == b'<' || bytes[j] == b'>')
                && let Ok(fd) = input[i..j].parse::<i32>()
            {
                tokens.push(Tok::IoNumber(fd));
                i = j;
                continue;
            }
        }

        let word = lex_word(input, &mut i)?;
        tokens.push(Tok::Word(word));
    }

    if !pending_heredocs.is_empty() {
        return Err("unterminated here-document".to_string());
    }
    Ok(tokens)
}

fn lex_word(input: &str, i: &mut usize) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut word = String::new();

    while *i < bytes.len() {
        let b = bytes[*i];
        if matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>'
        ) {
            break;
        }
        if b == b'\\' {
            if *i + 1 < bytes.len() && bytes[*i + 1] == b'\n' {
                *i += 2;
                continue;
            }
            word.push('\\');
            *i += 1;
            if *i < bytes.len() {
                let ch = input[*i..].chars().next().unwrap();
                word.push(ch);
                *i += ch.len_utf8();
            }
            continue;
        }
        if b == b'\'' {
            word.push('\'');
            *i += 1;
            let mut closed = false;
            while *i < bytes.len() {
                let ch = input[*i..].chars().next().unwrap();
                word.push(ch);
                *i += ch.len_utf8();
                if ch == '\'' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err("unterminated single quote".to_string());
            }
            continue;
        }
        if b == b'"' {
            word.push('"');
            *i += 1;
            let mut closed = false;
            while *i < bytes.len() {
                let cb = bytes[*i];
                if cb == b'\\' && *i + 1 < bytes.len() {
                    if bytes[*i + 1] == b'\n' {
                        *i += 2;
                        continue;
                    }
                    word.push('\\');
                    *i += 1;
                    let ch = input[*i..].chars().next().unwrap();
                    word.push(ch);
                    *i += ch.len_utf8();
                    continue;
                }
                if cb == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'(' {
                    lex_balanced_dollar_paren(input, i, &mut word)?;
                    continue;
                }
                if cb == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
                    lex_balanced_dollar_brace(input, i, &mut word)?;
                    continue;
                }
                if cb == b'`' {
                    lex_backtick(input, i, &mut word)?;
                    continue;
                }
                let ch = input[*i..].chars().next().unwrap();
                word.push(ch);
                *i += ch.len_utf8();
                if ch == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err("unterminated double quote".to_string());
            }
            continue;
        }
        if b == b'$' && *i + 1 < bytes.len() {
            match bytes[*i + 1] {
                b'(' => {
                    lex_balanced_dollar_paren(input, i, &mut word)?;
                    continue;
                }
                b'{' => {
                    lex_balanced_dollar_brace(input, i, &mut word)?;
                    continue;
                }
                b'\'' => {
                    // ANSI-C $'...'
                    word.push('$');
                    word.push('\'');
                    *i += 2;
                    let mut closed = false;
                    while *i < bytes.len() {
                        let ch = input[*i..].chars().next().unwrap();
                        word.push(ch);
                        *i += ch.len_utf8();
                        if ch == '\\' && *i < bytes.len() {
                            let nxt = input[*i..].chars().next().unwrap();
                            word.push(nxt);
                            *i += nxt.len_utf8();
                        } else if ch == '\'' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err("unterminated $'...' quote".to_string());
                    }
                    continue;
                }
                _ => {}
            }
        }
        if b == b'`' {
            lex_backtick(input, i, &mut word)?;
            continue;
        }
        let ch = input[*i..].chars().next().unwrap();
        word.push(ch);
        *i += ch.len_utf8();
    }
    Ok(word)
}

/// Advance `i` past the balanced body of `$(...)` or `$((...))` (with `i` positioned right after
/// the opening `$(` or `$((`), handling nested quotes, backslashes, and POSIX `case ... in pat)`).
fn scan_balanced_dollar_paren(
    input: &str,
    i: &mut usize,
    is_arith: bool,
    mut out: Option<&mut String>,
) -> Result<(), String> {
    let bytes = input.as_bytes();
    let mut depth = if is_arith { 2usize } else { 1usize };
    let mut in_sq = false;
    let mut in_dq = false;
    let mut cur_word = String::new();
    let mut case_stack: Vec<u8> = Vec::new(); // 0=expecting `in`, 1=in pattern, 2=in body

    while *i < bytes.len() && depth > 0 {
        let b = bytes[*i];
        if !in_sq && b == b'\\' && *i + 1 < bytes.len() {
            if let Some(ref mut o) = out {
                o.push('\\');
            }
            *i += 1;
            let ch = input[*i..].chars().next().unwrap();
            if let Some(ref mut o) = out {
                o.push(ch);
            }
            *i += ch.len_utf8();
            cur_word.clear();
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = !in_sq;
            cur_word.clear();
        } else if !in_sq && b == b'"' {
            in_dq = !in_dq;
            cur_word.clear();
        } else if !in_sq && !in_dq {
            if b.is_ascii_alphanumeric() || b == b'_' {
                cur_word.push(b as char);
            } else {
                if !is_arith && !cur_word.is_empty() {
                    match cur_word.as_str() {
                        "case" => case_stack.push(0),
                        "in" if case_stack.last() == Some(&0) => {
                            *case_stack.last_mut().unwrap() = 1;
                        }
                        "esac" if !case_stack.is_empty() => {
                            case_stack.pop();
                        }
                        _ => {}
                    }
                    cur_word.clear();
                }
                if !is_arith
                    && b == b';'
                    && *i + 1 < bytes.len()
                    && bytes[*i + 1] == b';'
                    && case_stack.last() == Some(&2)
                {
                    *case_stack.last_mut().unwrap() = 1;
                } else if b == b'(' {
                    if !is_arith && case_stack.last() == Some(&1) {
                        // Optional leading `(` on POSIX case pattern `(a|b))`
                    } else {
                        depth += 1;
                    }
                } else if b == b')' {
                    if !is_arith && case_stack.last() == Some(&1) {
                        *case_stack.last_mut().unwrap() = 2;
                    } else {
                        depth -= 1;
                    }
                }
            }
        }
        let ch = input[*i..].chars().next().unwrap();
        if let Some(ref mut o) = out {
            o.push(ch);
        }
        *i += ch.len_utf8();
    }
    if depth != 0 {
        return Err("unterminated $(...) substitution".to_string());
    }
    Ok(())
}

fn lex_balanced_dollar_paren(input: &str, i: &mut usize, out: &mut String) -> Result<(), String> {
    let bytes = input.as_bytes();
    out.push('$');
    out.push('(');
    *i += 2;
    let is_arith = *i < bytes.len() && bytes[*i] == b'(';
    if is_arith {
        out.push('(');
        *i += 1;
    }
    scan_balanced_dollar_paren(input, i, is_arith, Some(out))
}

fn lex_balanced_dollar_brace(input: &str, i: &mut usize, out: &mut String) -> Result<(), String> {
    let bytes = input.as_bytes();
    out.push('$');
    out.push('{');
    *i += 2;
    let mut depth = 1usize;
    let mut in_sq = false;
    let mut in_dq = false;
    while *i < bytes.len() && depth > 0 {
        let b = bytes[*i];
        if !in_sq && b == b'\\' && *i + 1 < bytes.len() {
            out.push('\\');
            *i += 1;
            let ch = input[*i..].chars().next().unwrap();
            out.push(ch);
            *i += ch.len_utf8();
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = !in_sq;
        } else if !in_sq && b == b'"' {
            in_dq = !in_dq;
        } else if !in_sq {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
            }
        }
        let ch = input[*i..].chars().next().unwrap();
        out.push(ch);
        *i += ch.len_utf8();
    }
    if depth != 0 {
        return Err("unterminated ${...} expansion".to_string());
    }
    Ok(())
}

fn lex_backtick(input: &str, i: &mut usize, out: &mut String) -> Result<(), String> {
    let bytes = input.as_bytes();
    out.push('`');
    *i += 1;
    let mut closed = false;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\\' && *i + 1 < bytes.len() {
            out.push('\\');
            *i += 1;
            let ch = input[*i..].chars().next().unwrap();
            out.push(ch);
            *i += ch.len_utf8();
            continue;
        }
        let ch = input[*i..].chars().next().unwrap();
        out.push(ch);
        *i += ch.len_utf8();
        if ch == '`' {
            closed = true;
            break;
        }
    }
    if !closed {
        return Err("unterminated backtick substitution".to_string());
    }
    Ok(())
}

fn strip_quotes_simple(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    let mut in_sq = false;
    let mut in_dq = false;
    while let Some(c) = chars.next() {
        if in_sq {
            if c == '\'' {
                in_sq = false;
            } else {
                out.push(c);
            }
        } else if in_dq {
            if c == '"' {
                in_dq = false;
            } else if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else {
                out.push(c);
            }
        } else if c == '\'' {
            in_sq = true;
        } else if c == '"' {
            in_dq = true;
        } else if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Debug)]
enum RedirKind {
    Read,
    Write,
    Clobber,
    Append,
    ReadWrite,
    DupIn,
    DupOut,
    BothOut,
    HereDoc(String, bool),
    HereStr,
}

#[derive(Clone, Debug)]
struct Redir {
    fd: i32,
    kind: RedirKind,
    target: String,
}

#[derive(Clone, Debug)]
enum Cmd {
    Empty,
    Simple {
        assignments: Vec<(String, String)>,
        words: Vec<String>,
        redirs: Vec<Redir>,
    },
    Pipeline {
        negated: bool,
        stages: Vec<Cmd>,
    },
    AndOr {
        first: Box<Cmd>,
        rest: Vec<(bool, Cmd)>, // true = &&, false = ||
    },
    List(Vec<(Cmd, bool)>), // (cmd, background)
    Subshell(Box<Cmd>, Vec<Redir>),
    BraceGroup(Box<Cmd>, Vec<Redir>),
    If {
        branches: Vec<(Cmd, Cmd)>,
        else_branch: Option<Box<Cmd>>,
        redirs: Vec<Redir>,
    },
    While {
        cond: Box<Cmd>,
        body: Box<Cmd>,
        until: bool,
        redirs: Vec<Redir>,
    },
    For {
        var: String,
        words: Option<Vec<String>>,
        body: Box<Cmd>,
        redirs: Vec<Redir>,
    },
    Case {
        word: String,
        arms: Vec<(Vec<String>, Cmd)>,
        redirs: Vec<Redir>,
    },
    FuncDef {
        name: String,
        body: Box<Cmd>,
    },
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_word(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Word(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), Some(Tok::Newline)) {
            self.pos += 1;
        }
    }

    fn is_stop_keyword(&self, stops: &[&str]) -> bool {
        if let Some(w) = self.peek_word() {
            return stops.contains(&w);
        }
        matches!(self.peek(), Some(Tok::RParen | Tok::Dsemi))
    }

    fn parse_program(&mut self) -> Result<Cmd, String> {
        let cmd = self.parse_list(&[])?;
        self.skip_newlines();
        if self.pos < self.toks.len() {
            return Err(format!("unexpected token `{:?}`", self.toks[self.pos]));
        }
        Ok(cmd)
    }

    fn parse_list(&mut self, stops: &[&str]) -> Result<Cmd, String> {
        let mut items = Vec::new();
        loop {
            self.skip_newlines();
            if self.pos >= self.toks.len() || self.is_stop_keyword(stops) {
                break;
            }
            if matches!(self.peek(), Some(Tok::Semi)) {
                self.pos += 1;
                continue;
            }
            let cmd = self.parse_and_or()?;
            let bg = match self.peek() {
                Some(Tok::Amp) => {
                    self.pos += 1;
                    true
                }
                Some(Tok::Semi | Tok::Newline) => {
                    self.pos += 1;
                    false
                }
                _ => false,
            };
            items.push((cmd, bg));
        }
        if items.is_empty() {
            Ok(Cmd::Empty)
        } else if items.len() == 1 && !items[0].1 {
            Ok(items.into_iter().next().unwrap().0)
        } else {
            Ok(Cmd::List(items))
        }
    }

    fn parse_and_or(&mut self) -> Result<Cmd, String> {
        let first = self.parse_pipeline()?;
        let mut rest = Vec::new();
        while matches!(self.peek(), Some(Tok::AndIf | Tok::OrIf)) {
            let is_and = matches!(self.peek(), Some(Tok::AndIf));
            self.pos += 1;
            self.skip_newlines();
            let rhs = self.parse_pipeline()?;
            rest.push((is_and, rhs));
        }
        if rest.is_empty() {
            Ok(first)
        } else {
            Ok(Cmd::AndOr {
                first: Box::new(first),
                rest,
            })
        }
    }

    fn parse_pipeline(&mut self) -> Result<Cmd, String> {
        let mut negated = false;
        while self.peek_word() == Some("!") {
            negated = !negated;
            self.pos += 1;
        }
        let first = self.parse_command()?;
        let mut stages = vec![first];
        while matches!(self.peek(), Some(Tok::Pipe)) {
            self.pos += 1;
            self.skip_newlines();
            stages.push(self.parse_command()?);
        }
        if !negated && stages.len() == 1 {
            Ok(stages.into_iter().next().unwrap())
        } else {
            Ok(Cmd::Pipeline { negated, stages })
        }
    }

    fn parse_command(&mut self) -> Result<Cmd, String> {
        // Check `function name { ... }`
        if self.peek_word() == Some("function")
            && matches!(self.toks.get(self.pos + 1), Some(Tok::Word(_)))
        {
            self.pos += 1;
            let name = match self.toks[self.pos].clone() {
                Tok::Word(s) => s,
                _ => unreachable!(),
            };
            self.pos += 1;
            if matches!(self.peek(), Some(Tok::LParen))
                && matches!(self.toks.get(self.pos + 1), Some(Tok::RParen))
            {
                self.pos += 2;
            }
            self.skip_newlines();
            let body = self.parse_command()?;
            return Ok(Cmd::FuncDef {
                name,
                body: Box::new(body),
            });
        }

        // Check `name() { ... }`
        if let Some(Tok::Word(name)) = self.peek().cloned()
            && is_valid_ident(&name)
            && matches!(self.toks.get(self.pos + 1), Some(Tok::LParen))
            && matches!(self.toks.get(self.pos + 2), Some(Tok::RParen))
        {
            self.pos += 3;
            self.skip_newlines();
            let body = self.parse_command()?;
            return Ok(Cmd::FuncDef {
                name,
                body: Box::new(body),
            });
        }

        match self.peek() {
            Some(Tok::LParen) => {
                self.pos += 1;
                let inner = self.parse_list(&[])?;
                self.skip_newlines();
                if !matches!(self.peek(), Some(Tok::RParen)) {
                    return Err("expected `)` to close subshell".to_string());
                }
                self.pos += 1;
                let redirs = self.parse_trailing_redirs()?;
                Ok(Cmd::Subshell(Box::new(inner), redirs))
            }
            Some(Tok::Word(w)) if w == "{" => {
                self.pos += 1;
                let inner = self.parse_list(&["}"])?;
                self.skip_newlines();
                if self.peek_word() != Some("}") {
                    return Err("expected `}` to close brace group".to_string());
                }
                self.pos += 1;
                let redirs = self.parse_trailing_redirs()?;
                Ok(Cmd::BraceGroup(Box::new(inner), redirs))
            }
            Some(Tok::Word(w)) if w == "if" => self.parse_if(),
            Some(Tok::Word(w)) if w == "while" => self.parse_while(false),
            Some(Tok::Word(w)) if w == "until" => self.parse_while(true),
            Some(Tok::Word(w)) if w == "for" => self.parse_for(),
            Some(Tok::Word(w)) if w == "case" => self.parse_case(),
            _ => self.parse_simple(),
        }
    }

    fn parse_if(&mut self) -> Result<Cmd, String> {
        self.pos += 1; // `if`
        let mut branches = Vec::new();
        loop {
            let cond = self.parse_list(&["then"])?;
            if self.peek_word() != Some("then") {
                return Err("expected `then` in `if` statement".to_string());
            }
            self.pos += 1;
            let body = self.parse_list(&["elif", "else", "fi"])?;
            branches.push((cond, body));
            if self.peek_word() == Some("elif") {
                self.pos += 1;
                continue;
            }
            break;
        }
        let else_branch = if self.peek_word() == Some("else") {
            self.pos += 1;
            Some(Box::new(self.parse_list(&["fi"])?))
        } else {
            None
        };
        if self.peek_word() != Some("fi") {
            return Err("expected `fi` to close `if` statement".to_string());
        }
        self.pos += 1;
        let redirs = self.parse_trailing_redirs()?;
        Ok(Cmd::If {
            branches,
            else_branch,
            redirs,
        })
    }

    fn parse_while(&mut self, until: bool) -> Result<Cmd, String> {
        self.pos += 1; // `while` or `until`
        let cond = self.parse_list(&["do"])?;
        if self.peek_word() != Some("do") {
            return Err("expected `do` in loop".to_string());
        }
        self.pos += 1;
        let body = self.parse_list(&["done"])?;
        if self.peek_word() != Some("done") {
            return Err("expected `done` to close loop".to_string());
        }
        self.pos += 1;
        let redirs = self.parse_trailing_redirs()?;
        Ok(Cmd::While {
            cond: Box::new(cond),
            body: Box::new(body),
            until,
            redirs,
        })
    }

    fn parse_for(&mut self) -> Result<Cmd, String> {
        self.pos += 1; // `for`
        let var = match self.peek().cloned() {
            Some(Tok::Word(w)) if is_valid_ident(&w) => {
                self.pos += 1;
                w
            }
            _ => return Err("expected variable name after `for`".to_string()),
        };
        self.skip_newlines();
        let words = if self.peek_word() == Some("in") {
            self.pos += 1;
            let mut ws = Vec::new();
            while let Some(Tok::Word(w)) = self.peek().cloned() {
                ws.push(w);
                self.pos += 1;
            }
            if matches!(self.peek(), Some(Tok::Semi | Tok::Newline)) {
                self.pos += 1;
            }
            Some(ws)
        } else {
            if matches!(self.peek(), Some(Tok::Semi | Tok::Newline)) {
                self.pos += 1;
            }
            None
        };
        self.skip_newlines();
        if self.peek_word() != Some("do") {
            return Err("expected `do` in `for` loop".to_string());
        }
        self.pos += 1;
        let body = self.parse_list(&["done"])?;
        if self.peek_word() != Some("done") {
            return Err("expected `done` to close `for` loop".to_string());
        }
        self.pos += 1;
        let redirs = self.parse_trailing_redirs()?;
        Ok(Cmd::For {
            var,
            words,
            body: Box::new(body),
            redirs,
        })
    }

    fn parse_case(&mut self) -> Result<Cmd, String> {
        self.pos += 1; // `case`
        let word = match self.peek().cloned() {
            Some(Tok::Word(w)) => {
                self.pos += 1;
                w
            }
            _ => return Err("expected word after `case`".to_string()),
        };
        self.skip_newlines();
        if self.peek_word() != Some("in") {
            return Err("expected `in` after `case` word".to_string());
        }
        self.pos += 1;
        let mut arms = Vec::new();
        loop {
            self.skip_newlines();
            if self.peek_word() == Some("esac") {
                self.pos += 1;
                break;
            }
            if self.pos >= self.toks.len() {
                return Err("expected `esac` to close `case` statement".to_string());
            }
            if matches!(self.peek(), Some(Tok::LParen)) {
                self.pos += 1;
            }
            let mut pats = Vec::new();
            loop {
                match self.peek().cloned() {
                    Some(Tok::Word(p)) => {
                        pats.push(p);
                        self.pos += 1;
                    }
                    _ => return Err("expected pattern in `case` arm".to_string()),
                }
                if matches!(self.peek(), Some(Tok::Pipe)) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !matches!(self.peek(), Some(Tok::RParen)) {
                return Err("expected `)` after `case` pattern".to_string());
            }
            self.pos += 1;
            let body = self.parse_list(&["esac"])?;
            if matches!(self.peek(), Some(Tok::Dsemi)) {
                self.pos += 1;
            }
            arms.push((pats, body));
        }
        let redirs = self.parse_trailing_redirs()?;
        Ok(Cmd::Case { word, arms, redirs })
    }

    fn parse_simple(&mut self) -> Result<Cmd, String> {
        let mut assignments = Vec::new();
        let mut words = Vec::new();
        let mut redirs = Vec::new();

        loop {
            if let Some(r) = self.try_parse_redir()? {
                redirs.push(r);
                continue;
            }
            match self.peek().cloned() {
                Some(Tok::Word(w)) => {
                    if words.is_empty()
                        && let Some((k, v)) = split_assignment(&w)
                    {
                        assignments.push((k.to_string(), v.to_string()));
                        self.pos += 1;
                        continue;
                    }
                    words.push(w);
                    self.pos += 1;
                }
                _ => break,
            }
        }

        if assignments.is_empty() && words.is_empty() && redirs.is_empty() {
            return Err(format!(
                "syntax error near `{:?}`",
                self.peek().unwrap_or(&Tok::Newline)
            ));
        }
        Ok(Cmd::Simple {
            assignments,
            words,
            redirs,
        })
    }

    fn parse_trailing_redirs(&mut self) -> Result<Vec<Redir>, String> {
        let mut redirs = Vec::new();
        while let Some(r) = self.try_parse_redir()? {
            redirs.push(r);
        }
        Ok(redirs)
    }

    fn try_parse_redir(&mut self) -> Result<Option<Redir>, String> {
        let start = self.pos;
        let explicit_fd = if let Some(Tok::IoNumber(fd)) = self.peek() {
            let f = *fd;
            self.pos += 1;
            Some(f)
        } else {
            None
        };

        let kind = match self.peek().cloned() {
            Some(Tok::Less) => RedirKind::Read,
            Some(Tok::Great) => RedirKind::Write,
            Some(Tok::Clobber) => RedirKind::Clobber,
            Some(Tok::Dgreat) => RedirKind::Append,
            Some(Tok::LessGreat) => RedirKind::ReadWrite,
            Some(Tok::LessAnd) => RedirKind::DupIn,
            Some(Tok::GreatAnd) => RedirKind::DupOut,
            Some(Tok::AndGreat) => RedirKind::BothOut,
            Some(Tok::HereStr) => RedirKind::HereStr,
            Some(Tok::HereDoc(body, expand)) => {
                self.pos += 1;
                return Ok(Some(Redir {
                    fd: explicit_fd.unwrap_or(0),
                    kind: RedirKind::HereDoc(body, expand),
                    target: String::new(),
                }));
            }
            _ => {
                self.pos = start;
                return Ok(None);
            }
        };
        self.pos += 1;
        let target = match self.peek().cloned() {
            Some(Tok::Word(w)) => {
                self.pos += 1;
                w
            }
            _ => return Err("expected redirection target".to_string()),
        };
        let default_fd = match kind {
            RedirKind::Read | RedirKind::ReadWrite | RedirKind::DupIn | RedirKind::HereStr => 0,
            _ => 1,
        };
        Ok(Some(Redir {
            fd: explicit_fd.unwrap_or(default_fd),
            kind,
            target,
        }))
    }
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn split_assignment(word: &str) -> Option<(&str, &str)> {
    let eq = word.find('=')?;
    let name = &word[..eq];
    if is_valid_ident(name) {
        Some((name, &word[eq + 1..]))
    } else {
        None
    }
}

fn is_incomplete_input(src: &str) -> bool {
    let trimmed = src.trim_end_matches([' ', '\t']);
    if trimmed.ends_with('\\') && !trimmed.ends_with("\\\\") {
        return true;
    }
    match lex_shell(src) {
        Err(e) => e.contains("unterminated"),
        Ok(toks) => {
            if let Some(last) = toks.last()
                && matches!(last, Tok::Pipe | Tok::AndIf | Tok::OrIf)
            {
                return true;
            }
            let mut p = Parser::new(toks);
            match p.parse_program() {
                Ok(_) => false,
                Err(e) => e.contains("expected `") || e.contains("syntax error near `Newline`"),
            }
        }
    }
}

// ============================================================================
// Shell State & Execution Engine
// ============================================================================

#[derive(Clone, Default)]
struct ShellOpts {
    errexit: bool,   // -e
    nounset: bool,   // -u
    xtrace: bool,    // -x
    verbose: bool,   // -v
    noexec: bool,    // -n
    noglob: bool,    // -f
    noclobber: bool, // -C
    allexport: bool, // -a
    pipefail: bool,  // -o pipefail
    interactive: bool,
}

impl ShellOpts {
    fn flags_str(&self) -> String {
        let mut s = String::new();
        if self.allexport {
            s.push('a');
        }
        if self.noclobber {
            s.push('C');
        }
        if self.errexit {
            s.push('e');
        }
        if self.noglob {
            s.push('f');
        }
        if self.interactive {
            s.push('i');
        }
        if self.noexec {
            s.push('n');
        }
        if self.nounset {
            s.push('u');
        }
        if self.verbose {
            s.push('v');
        }
        if self.xtrace {
            s.push('x');
        }
        s
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ControlFlow {
    None,
    Break(usize),
    Continue(usize),
    Return(i32),
    Exit(i32),
}

struct Shell {
    vars: HashMap<String, String>,
    exported: HashSet<String>,
    readonly: HashSet<String>,
    local_scopes: Vec<HashMap<String, Option<String>>>,
    functions: HashMap<String, Cmd>,
    aliases: HashMap<String, String>,
    traps: HashMap<i32, String>,
    pos_params: Vec<String>,
    arg0: String,
    last_status: i32,
    last_bg_pid: Option<u32>,
    bg_jobs: Vec<(usize, u32, String)>,
    opts: ShellOpts,
    flow: ControlFlow,
    loop_depth: usize,
    fn_depth: usize,
    getopts_ind: usize,
    getopts_char_off: usize,
    self_exe: Option<PathBuf>,
}

impl Shell {
    fn new(arg0: String, pos_params: Vec<String>, opts: ShellOpts) -> Self {
        let mut vars = HashMap::new();
        let mut exported = HashSet::new();
        for (k, v) in std::env::vars() {
            vars.insert(k.clone(), v);
            exported.insert(k);
        }
        if !vars.contains_key("IFS") {
            vars.insert("IFS".to_string(), " \t\n".to_string());
        }
        if !vars.contains_key("OPTIND") {
            vars.insert("OPTIND".to_string(), "1".to_string());
        }
        if !vars.contains_key("PS1") {
            vars.insert(
                "PS1".to_string(),
                "\x1b[1;32m\\u@\\h\x1b[0m:\x1b[1;34m\\w\x1b[0m\\$ ".to_string(),
            );
        }
        if !vars.contains_key("PS2") {
            vars.insert("PS2".to_string(), "> ".to_string());
        }
        if let Ok(cwd) = std::env::current_dir() {
            let p = cwd.display().to_string();
            vars.insert("PWD".to_string(), p);
            exported.insert("PWD".to_string());
        }
        Self {
            vars,
            exported,
            readonly: HashSet::new(),
            local_scopes: Vec::new(),
            functions: HashMap::new(),
            aliases: HashMap::new(),
            traps: HashMap::new(),
            pos_params,
            arg0,
            last_status: 0,
            last_bg_pid: None,
            bg_jobs: Vec::new(),
            opts,
            flow: ControlFlow::None,
            loop_depth: 0,
            fn_depth: 0,
            getopts_ind: 1,
            getopts_char_off: 0,
            self_exe: std::env::current_exe().ok(),
        }
    }

    fn get_var(&self, name: &str) -> Option<String> {
        match name {
            "?" => Some(self.last_status.to_string()),
            "$" => {
                #[cfg(unix)]
                {
                    Some(unsafe { getpid() }.to_string())
                }
                #[cfg(not(unix))]
                {
                    Some(std::process::id().to_string())
                }
            }
            "!" => self.last_bg_pid.map(|p| p.to_string()),
            "#" => Some(self.pos_params.len().to_string()),
            "0" => Some(self.arg0.clone()),
            "-" => Some(self.opts.flags_str()),
            "*" => {
                let ifs = self.vars.get("IFS").map_or(" ", String::as_str);
                let sep = ifs
                    .chars()
                    .next()
                    .map(|c| c.to_string())
                    .unwrap_or_default();
                Some(self.pos_params.join(&sep))
            }
            "@" => Some(self.pos_params.join(" ")),
            "LINENO" => Some("1".to_string()),
            "RANDOM" => {
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_nanos());
                Some(((t ^ (t >> 16)) & 0x7fff).to_string())
            }
            _ => {
                if let Ok(idx) = name.parse::<usize>()
                    && idx >= 1
                {
                    return self.pos_params.get(idx - 1).cloned();
                }
                self.vars.get(name).cloned()
            }
        }
    }

    fn set_var(&mut self, name: &str, val: String) -> Result<(), String> {
        if self.readonly.contains(name) {
            return Err(format!("{name}: readonly variable"));
        }
        if name == "OPTIND"
            && let Ok(n) = val.parse::<usize>()
        {
            self.getopts_ind = n.max(1);
            self.getopts_char_off = 0;
        }
        self.vars.insert(name.to_string(), val);
        if self.opts.allexport {
            self.exported.insert(name.to_string());
        }
        Ok(())
    }

    fn export_env(&self, temp_overrides: &[(String, String)]) -> Vec<(String, String)> {
        let mut env_map: HashMap<String, String> = HashMap::new();
        for k in &self.exported {
            if let Some(v) = self.vars.get(k) {
                env_map.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in temp_overrides {
            env_map.insert(k.clone(), v.clone());
        }
        env_map.into_iter().collect()
    }

    fn render_prompt(&self, var_name: &str) -> String {
        let raw = self.vars.get(var_name).cloned().unwrap_or_else(|| {
            if var_name == "PS1" {
                "$ ".to_string()
            } else {
                "> ".to_string()
            }
        });
        let user = self.get_var("USER").unwrap_or_else(|| {
            #[cfg(unix)]
            {
                crate::coreutils_core::sys_username(i64::from(unsafe { geteuid() }))
            }
            #[cfg(not(unix))]
            {
                "user".to_string()
            }
        });
        let host = {
            #[cfg(unix)]
            {
                let mut buf = [0u8; 256];
                if unsafe { gethostname(buf.as_mut_ptr(), buf.len()) } == 0 {
                    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    let s = String::from_utf8_lossy(&buf[..end]).into_owned();
                    s.split('.').next().unwrap_or("localhost").to_string()
                } else {
                    "localhost".to_string()
                }
            }
            #[cfg(not(unix))]
            {
                "localhost".to_string()
            }
        };
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "/".to_string());
        let home = self.get_var("HOME").unwrap_or_default();
        let nice_cwd = if !home.is_empty() && cwd == home {
            "~".to_string()
        } else if !home.is_empty() && cwd.starts_with(&format!("{home}/")) {
            format!("~{}", &cwd[home.len()..])
        } else {
            cwd.clone()
        };
        let base_cwd = if nice_cwd == "~" || nice_cwd == "/" {
            nice_cwd.clone()
        } else {
            Path::new(&nice_cwd)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&nice_cwd)
                .to_string()
        };
        #[cfg(unix)]
        let sigil = if unsafe { geteuid() } == 0 { '#' } else { '$' };
        #[cfg(not(unix))]
        let sigil = '$';

        let mut out = String::with_capacity(raw.len() + 32);
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('u') => out.push_str(&user),
                    Some('h') | Some('H') => out.push_str(&host),
                    Some('w') => out.push_str(&nice_cwd),
                    Some('W') => out.push_str(&base_cwd),
                    Some('$') => out.push(sigil),
                    Some('n') => out.push('\n'),
                    Some('e') => out.push('\x1b'),
                    Some('[') | Some(']') => {}
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn eval_string(&mut self, src: &str) -> i32 {
        if self.opts.verbose {
            let _ = io::stderr().write_all(src.as_bytes());
        }
        let toks = match lex_shell(src) {
            Ok(t) => t,
            Err(e) => {
                let _ = writeln!(io::stderr(), "sh: syntax error: {e}");
                self.last_status = 2;
                return 2;
            }
        };
        if toks.is_empty() {
            return self.last_status;
        }
        let mut parser = Parser::new(toks);
        let ast = match parser.parse_program() {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(io::stderr(), "sh: syntax error: {e}");
                self.last_status = 2;
                return 2;
            }
        };
        if self.opts.noexec {
            return 0;
        }
        self.exec_cmd(&ast, true)
    }

    fn check_pending_traps(&mut self) {
        let mask = SH_PENDING_TRAPS.swap(0, Ordering::SeqCst);
        if mask == 0 {
            return;
        }
        for sig in 1..64i32 {
            if (mask & (1u64 << (sig as u32))) != 0
                && let Some(cmd) = self.traps.get(&sig).cloned()
            {
                let saved_st = self.last_status;
                let saved_flow = self.flow.clone();
                self.flow = ControlFlow::None;
                self.eval_string(&cmd);
                if self.flow == ControlFlow::None {
                    self.flow = saved_flow;
                    self.last_status = saved_st;
                }
            }
        }
    }

    fn exec_cmd(&mut self, cmd: &Cmd, allow_errexit: bool) -> i32 {
        self.check_pending_traps();
        if self.flow != ControlFlow::None {
            return self.last_status;
        }
        let status = match cmd {
            Cmd::Empty => self.last_status,
            Cmd::List(items) => {
                let mut st = self.last_status;
                for (c, bg) in items {
                    if *bg {
                        st = self.exec_background(c);
                    } else {
                        st = self.exec_cmd(c, allow_errexit);
                    }
                    if self.flow != ControlFlow::None {
                        break;
                    }
                }
                st
            }
            Cmd::AndOr { first, rest } => {
                let mut st = self.exec_cmd(first, rest.is_empty() && allow_errexit);
                for (idx, (is_and, next_cmd)) in rest.iter().enumerate() {
                    if self.flow != ControlFlow::None {
                        break;
                    }
                    let run = if *is_and { st == 0 } else { st != 0 };
                    if run {
                        let is_last = idx + 1 == rest.len();
                        st = self.exec_cmd(next_cmd, is_last && allow_errexit);
                    }
                }
                st
            }
            Cmd::Pipeline { negated, stages } => {
                let mut st = self.exec_pipeline(stages, !*negated && allow_errexit);
                if *negated {
                    st = i32::from(st == 0);
                }
                self.last_status = st;
                st
            }
            Cmd::Subshell(inner, redirs) => self.exec_subshell(inner, redirs),
            Cmd::BraceGroup(inner, redirs) => {
                let saved = match self.apply_redirs(redirs) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        self.last_status = 1;
                        return 1;
                    }
                };
                let st = self.exec_cmd(inner, allow_errexit);
                restore_fds(saved);
                st
            }
            Cmd::If {
                branches,
                else_branch,
                redirs,
            } => {
                let saved = match self.apply_redirs(redirs) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        self.last_status = 1;
                        return 1;
                    }
                };
                let mut st = 0;
                let mut matched = false;
                for (cond, body) in branches {
                    if self.exec_cmd(cond, false) == 0 {
                        st = self.exec_cmd(body, allow_errexit);
                        matched = true;
                        break;
                    }
                    if self.flow != ControlFlow::None {
                        break;
                    }
                }
                if !matched
                    && self.flow == ControlFlow::None
                    && let Some(eb) = else_branch
                {
                    st = self.exec_cmd(eb, allow_errexit);
                }
                restore_fds(saved);
                st
            }
            Cmd::While {
                cond,
                body,
                until,
                redirs,
            } => {
                let saved = match self.apply_redirs(redirs) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        self.last_status = 1;
                        return 1;
                    }
                };
                self.loop_depth += 1;
                let mut st = 0;
                loop {
                    let c = self.exec_cmd(cond, false);
                    if self.flow != ControlFlow::None {
                        break;
                    }
                    let keep_going = if *until { c != 0 } else { c == 0 };
                    if !keep_going {
                        break;
                    }
                    st = self.exec_cmd(body, allow_errexit);
                    match self.flow {
                        ControlFlow::None => {}
                        ControlFlow::Break(n) => {
                            if n <= 1 {
                                self.flow = ControlFlow::None;
                            } else {
                                self.flow = ControlFlow::Break(n - 1);
                            }
                            break;
                        }
                        ControlFlow::Continue(n) => {
                            if n <= 1 {
                                self.flow = ControlFlow::None;
                                continue;
                            }
                            self.flow = ControlFlow::Continue(n - 1);
                            break;
                        }
                        ControlFlow::Return(_) | ControlFlow::Exit(_) => break,
                    }
                }
                self.loop_depth -= 1;
                restore_fds(saved);
                st
            }
            Cmd::For {
                var,
                words,
                body,
                redirs,
            } => {
                let saved = match self.apply_redirs(redirs) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        self.last_status = 1;
                        return 1;
                    }
                };
                let items = match words {
                    Some(ws) => match self.expand_words(ws) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = writeln!(io::stderr(), "sh: {e}");
                            restore_fds(saved);
                            self.last_status = 1;
                            return 1;
                        }
                    },
                    None => self.pos_params.clone(),
                };
                self.loop_depth += 1;
                let mut st = 0;
                for item in items {
                    if let Err(e) = self.set_var(var, item) {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        st = 1;
                        break;
                    }
                    st = self.exec_cmd(body, allow_errexit);
                    match self.flow {
                        ControlFlow::None => {}
                        ControlFlow::Break(n) => {
                            if n <= 1 {
                                self.flow = ControlFlow::None;
                            } else {
                                self.flow = ControlFlow::Break(n - 1);
                            }
                            break;
                        }
                        ControlFlow::Continue(n) => {
                            if n <= 1 {
                                self.flow = ControlFlow::None;
                                continue;
                            }
                            self.flow = ControlFlow::Continue(n - 1);
                            break;
                        }
                        ControlFlow::Return(_) | ControlFlow::Exit(_) => break,
                    }
                }
                self.loop_depth -= 1;
                restore_fds(saved);
                st
            }
            Cmd::Case { word, arms, redirs } => {
                let saved = match self.apply_redirs(redirs) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        self.last_status = 1;
                        return 1;
                    }
                };
                let subject = match self.expand_word_single(word) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        restore_fds(saved);
                        self.last_status = 1;
                        return 1;
                    }
                };
                let mut st = 0;
                'arms: for (pats, body) in arms {
                    for p in pats {
                        let exp_p = match self.expand_word_single(p) {
                            Ok(s) => s,
                            Err(_) => p.clone(),
                        };
                        if glob_match(&exp_p, &subject) {
                            st = self.exec_cmd(body, allow_errexit);
                            break 'arms;
                        }
                    }
                }
                restore_fds(saved);
                st
            }
            Cmd::FuncDef { name, body } => {
                self.functions.insert(name.clone(), (**body).clone());
                0
            }
            Cmd::Simple {
                assignments,
                words,
                redirs,
            } => self.exec_simple(assignments, words, redirs, allow_errexit),
        };
        self.last_status = status;
        if allow_errexit
            && self.opts.errexit
            && status != 0
            && self.flow == ControlFlow::None
            && !matches!(
                cmd,
                Cmd::If { .. } | Cmd::While { .. } | Cmd::AndOr { .. } | Cmd::List(_)
            )
        {
            self.flow = ControlFlow::Exit(status);
        }
        status
    }

    fn exec_subshell(&mut self, inner: &Cmd, redirs: &[Redir]) -> i32 {
        #[cfg(unix)]
        {
            flush_all_stdio();
            let pid = unsafe { fork() };
            if pid < 0 {
                let _ = writeln!(io::stderr(), "sh: fork failed");
                return 1;
            }
            if pid == 0 {
                restore_child_signals();
                if let Err(e) = self.apply_redirs(redirs) {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    unsafe { _exit(1) };
                }
                let code = self.exec_cmd(inner, true);
                self.run_exit_trap();
                flush_all_stdio();
                unsafe { _exit(code) };
            }
            let mut status = 0i32;
            unsafe {
                waitpid(pid, &mut status, 0);
            }
            wait_status_to_exit_code(status)
        }
        #[cfg(not(unix))]
        {
            let _ = redirs;
            self.exec_cmd(inner, true)
        }
    }

    fn exec_background(&mut self, cmd: &Cmd) -> i32 {
        #[cfg(unix)]
        {
            flush_all_stdio();
            let pid = unsafe { fork() };
            if pid < 0 {
                let _ = writeln!(io::stderr(), "sh: fork failed");
                return 1;
            }
            if pid == 0 {
                restore_child_signals();
                let code = self.exec_cmd(cmd, true);
                flush_all_stdio();
                unsafe { _exit(code) };
            }
            let job_id = self.bg_jobs.len() + 1;
            self.last_bg_pid = Some(pid as u32);
            self.bg_jobs
                .push((job_id, pid as u32, format!("job {job_id}")));
            if self.opts.interactive {
                let _ = writeln!(io::stderr(), "[{job_id}] {pid}");
            }
            0
        }
        #[cfg(not(unix))]
        {
            self.exec_cmd(cmd, false)
        }
    }

    fn exec_pipeline(&mut self, stages: &[Cmd], allow_errexit: bool) -> i32 {
        if stages.len() == 1 {
            return self.exec_cmd(&stages[0], allow_errexit);
        }
        #[cfg(unix)]
        {
            flush_all_stdio();
            let mut pids = Vec::with_capacity(stages.len());
            let mut prev_read: Option<i32> = None;

            for (idx, stage) in stages.iter().enumerate() {
                let is_last = idx + 1 == stages.len();
                let mut pipe_fds = [0i32; 2];
                if !is_last && unsafe { pipe(pipe_fds.as_mut_ptr()) } != 0 {
                    let _ = writeln!(io::stderr(), "sh: pipe failed");
                    if let Some(fd) = prev_read {
                        unsafe {
                            close(fd);
                        }
                    }
                    return 1;
                }

                let pid = unsafe { fork() };
                if pid < 0 {
                    let _ = writeln!(io::stderr(), "sh: fork failed");
                    if let Some(fd) = prev_read {
                        unsafe {
                            close(fd);
                        }
                    }
                    if !is_last {
                        unsafe {
                            close(pipe_fds[0]);
                            close(pipe_fds[1]);
                        }
                    }
                    return 1;
                }
                if pid == 0 {
                    restore_child_signals();
                    if let Some(rfd) = prev_read {
                        unsafe {
                            dup2(rfd, 0);
                            close(rfd);
                        }
                    }
                    if !is_last {
                        unsafe {
                            close(pipe_fds[0]);
                            dup2(pipe_fds[1], 1);
                            close(pipe_fds[1]);
                        }
                    }
                    let code = self.exec_cmd(stage, true);
                    flush_all_stdio();
                    unsafe { _exit(code) };
                }

                if let Some(rfd) = prev_read {
                    unsafe {
                        close(rfd);
                    }
                }
                if !is_last {
                    unsafe {
                        close(pipe_fds[1]);
                    }
                    prev_read = Some(pipe_fds[0]);
                } else {
                    prev_read = None;
                }
                pids.push(pid);
            }

            let mut statuses = Vec::with_capacity(pids.len());
            for pid in pids {
                let mut st = 0i32;
                unsafe {
                    waitpid(pid, &mut st, 0);
                }
                statuses.push(wait_status_to_exit_code(st));
            }
            if self.opts.pipefail {
                statuses
                    .iter()
                    .rev()
                    .copied()
                    .find(|&s| s != 0)
                    .unwrap_or(0)
            } else {
                *statuses.last().unwrap_or(&0)
            }
        }
        #[cfg(not(unix))]
        {
            let mut st = 0;
            for stage in stages {
                st = self.exec_cmd(stage, allow_errexit);
            }
            st
        }
    }

    fn expand_aliases(&self, raw_words: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let mut idx = 0usize;
        let mut expand_next = true;
        let mut seen = HashSet::new();

        while idx < raw_words.len() {
            let w = &raw_words[idx];
            if expand_next
                && !seen.contains(w)
                && let Some(alias_val) = self.aliases.get(w)
            {
                seen.insert(w.clone());
                let chain = alias_val.ends_with(' ') || alias_val.ends_with('\t');
                if let Ok(atoks) = lex_shell(alias_val) {
                    for t in atoks {
                        if let Tok::Word(aw) = t {
                            out.push(aw);
                        }
                    }
                }
                expand_next = chain;
                idx += 1;
                continue;
            }
            out.push(w.clone());
            expand_next = false;
            idx += 1;
        }
        out
    }

    fn exec_simple(
        &mut self,
        assignments: &[(String, String)],
        raw_words: &[String],
        redirs: &[Redir],
        allow_errexit: bool,
    ) -> i32 {
        let expanded_raw_words = self.expand_aliases(raw_words);

        let words = match self.expand_words(&expanded_raw_words) {
            Ok(w) => w,
            Err(e) => {
                let _ = writeln!(io::stderr(), "sh: {e}");
                return 1;
            }
        };

        // Pure assignments (no command word)
        if words.is_empty() {
            let mut exp_assigns = Vec::new();
            for (k, v) in assignments {
                match self.expand_assignment_value(v) {
                    Ok(ev) => exp_assigns.push((k.clone(), ev)),
                    Err(e) => {
                        let _ = writeln!(io::stderr(), "sh: {e}");
                        return 1;
                    }
                }
            }
            let saved = match self.apply_redirs(redirs) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    return 1;
                }
            };
            for (k, ev) in exp_assigns {
                if self.opts.xtrace {
                    let _ = writeln!(io::stderr(), "+ {k}={ev}");
                }
                if let Err(e) = self.set_var(&k, ev) {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    restore_fds(saved);
                    if !self.opts.interactive {
                        self.flow = ControlFlow::Exit(1);
                    }
                    return 1;
                }
            }
            restore_fds(saved);
            return self.last_status;
        }

        // Expand temporary prefix assignments
        let mut temp_env = Vec::new();
        for (k, v) in assignments {
            match self.expand_assignment_value(v) {
                Ok(ev) => temp_env.push((k.clone(), ev)),
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    return 1;
                }
            }
        }

        if self.opts.xtrace {
            let _ = writeln!(io::stderr(), "+ {}", words.join(" "));
        }

        let cmd_name = &words[0];
        let cmd_args = &words[1..];

        // Special case: `exec` with redirections permanently modifies shell FDs
        if cmd_name == "exec" && cmd_args.is_empty() {
            if let Err(e) = self.apply_redirs(redirs) {
                let _ = writeln!(io::stderr(), "sh: {e}");
                return 1;
            }
            return 0;
        }

        // 1. POSIX Special Builtins (precede functions; prefix assignments persist!)
        if SPECIAL_BUILTINS.contains(&cmd_name.as_str()) {
            let saved_fds = match self.apply_redirs(redirs) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    if !self.opts.interactive {
                        self.flow = ControlFlow::Exit(1);
                    }
                    return 1;
                }
            };
            for (k, v) in &temp_env {
                if let Err(e) = self.set_var(k, v.clone()) {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    restore_fds(saved_fds);
                    if !self.opts.interactive {
                        self.flow = ControlFlow::Exit(1);
                    }
                    return 1;
                }
                self.exported.insert(k.clone());
            }
            let st = self.run_builtin(cmd_name, cmd_args);
            flush_all_stdio();
            restore_fds(saved_fds);
            return st;
        }

        // 2. Shell functions (unless bypassed by `command`)
        if let Some(func_body) = self.functions.get(cmd_name).cloned() {
            let saved_fds = match self.apply_redirs(redirs) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    return 1;
                }
            };
            let st = self.call_function(&func_body, cmd_args, &temp_env, allow_errexit);
            restore_fds(saved_fds);
            return st;
        }

        // 3. Regular shell builtins
        if self.is_builtin(cmd_name) {
            let saved_fds = match self.apply_redirs(redirs) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    return 1;
                }
            };
            // Save/restore prefix env vars for regular builtins
            let mut prev_vars = Vec::new();
            for (k, v) in &temp_env {
                prev_vars.push((
                    k.clone(),
                    self.vars.get(k).cloned(),
                    self.exported.contains(k),
                ));
                self.vars.insert(k.clone(), v.clone());
                self.exported.insert(k.clone());
            }
            let st = self.run_builtin(cmd_name, cmd_args);
            for (k, old_v, was_exp) in prev_vars {
                match old_v {
                    Some(v) => {
                        self.vars.insert(k.clone(), v);
                    }
                    None => {
                        self.vars.remove(&k);
                    }
                }
                if !was_exp {
                    self.exported.remove(&k);
                }
            }
            flush_all_stdio();
            restore_fds(saved_fds);
            return st;
        }

        // 3. External command or standalone `tekbox` applet!
        self.exec_external(cmd_name, cmd_args, &temp_env, redirs)
    }

    fn call_function(
        &mut self,
        body: &Cmd,
        args: &[String],
        temp_env: &[(String, String)],
        allow_errexit: bool,
    ) -> i32 {
        let saved_params = std::mem::replace(&mut self.pos_params, args.to_vec());
        self.local_scopes.push(HashMap::new());
        let mut prev_temp = Vec::new();
        for (k, v) in temp_env {
            prev_temp.push((
                k.clone(),
                self.vars.get(k).cloned(),
                self.exported.contains(k),
            ));
            self.vars.insert(k.clone(), v.clone());
            self.exported.insert(k.clone());
        }
        self.fn_depth += 1;
        let mut st = self.exec_cmd(body, allow_errexit);
        if let ControlFlow::Return(rc) = self.flow {
            st = rc;
            self.flow = ControlFlow::None;
        }
        self.fn_depth -= 1;
        for (k, old_v, was_exp) in prev_temp {
            match old_v {
                Some(v) => {
                    self.vars.insert(k.clone(), v);
                }
                None => {
                    self.vars.remove(&k);
                }
            }
            if !was_exp {
                self.exported.remove(&k);
            }
        }
        if let Some(scope) = self.local_scopes.pop() {
            for (k, old) in scope {
                match old {
                    Some(v) => {
                        self.vars.insert(k, v);
                    }
                    None => {
                        self.vars.remove(&k);
                    }
                }
            }
        }
        self.pos_params = saved_params;
        st
    }

    fn resolve_external(&self, name: &str) -> Option<(PathBuf, Vec<String>)> {
        if name.contains('/') {
            let p = PathBuf::from(name);
            if p.exists() {
                return Some((p, Vec::new()));
            }
            return None;
        }
        let standalone_first = self
            .get_var("TEKBOX_STANDALONE")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        if standalone_first
            && ALL_TEKBOX_APPLETS.contains(&name)
            && let Some(ref exe) = self.self_exe
        {
            return Some((exe.clone(), vec![name.to_string()]));
        }

        if let Some(path_val) = self.get_var("PATH") {
            for dir in path_val.split(':').filter(|d| !d.is_empty()) {
                let cand = Path::new(dir).join(name);
                if is_executable(&cand) {
                    return Some((cand, Vec::new()));
                }
            }
        }

        // Transparent standalone fallback to built-in `tekbox` applets!
        if ALL_TEKBOX_APPLETS.contains(&name)
            && let Some(ref exe) = self.self_exe
        {
            return Some((exe.clone(), vec![name.to_string()]));
        }
        None
    }

    fn exec_external(
        &mut self,
        cmd_name: &str,
        args: &[String],
        temp_env: &[(String, String)],
        redirs: &[Redir],
    ) -> i32 {
        let Some((prog, prefix_args)) = self.resolve_external(cmd_name) else {
            let _ = writeln!(io::stderr(), "sh: {cmd_name}: not found");
            return 127;
        };

        #[cfg(unix)]
        {
            flush_all_stdio();
            let env_pairs = self.export_env(temp_env);
            let saved_fds = match self.apply_redirs(redirs) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {e}");
                    return 1;
                }
            };
            let mut c = Command::new(&prog);
            c.args(&prefix_args);
            c.args(args);
            c.env_clear();
            for (k, v) in env_pairs {
                c.env(k, v);
            }
            c.stdin(Stdio::inherit());
            c.stdout(Stdio::inherit());
            c.stderr(Stdio::inherit());
            // Restore default signals in child via pre_exec
            use std::os::unix::process::CommandExt;
            unsafe {
                c.pre_exec(|| {
                    restore_child_signals();
                    Ok(())
                });
            }
            let st = match c.status() {
                Ok(status) => {
                    use std::os::unix::process::ExitStatusExt;
                    status
                        .code()
                        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sh: {cmd_name}: {e}");
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        126
                    } else {
                        127
                    }
                }
            };
            restore_fds(saved_fds);
            st
        }
        #[cfg(not(unix))]
        {
            let _ = redirs;
            let mut c = Command::new(&prog);
            c.args(&prefix_args);
            c.args(args);
            for (k, v) in self.export_env(temp_env) {
                c.env(k, v);
            }
            c.status().map(|s| s.code().unwrap_or(1)).unwrap_or(127)
        }
    }

    // ========================================================================
    // Redirection Handling
    // ========================================================================

    #[cfg(unix)]
    fn apply_redirs(&mut self, redirs: &[Redir]) -> Result<Vec<(i32, Option<i32>)>, String> {
        let mut saved = Vec::new();
        match self.apply_redirs_inner(redirs, &mut saved) {
            Ok(()) => Ok(saved),
            Err(e) => {
                restore_fds(saved);
                Err(e)
            }
        }
    }

    #[cfg(unix)]
    fn apply_redirs_inner(
        &mut self,
        redirs: &[Redir],
        saved: &mut Vec<(i32, Option<i32>)>,
    ) -> Result<(), String> {
        use std::os::unix::io::IntoRawFd;
        let move_fd = |raw: i32, dst: i32| unsafe {
            if raw != dst {
                dup2(raw, dst);
                close(raw);
            }
        };
        for r in redirs {
            // Save original fd (for BothOut we save both 1 and 2)
            let save_fd = |fd: i32, list: &mut Vec<(i32, Option<i32>)>| {
                if !list.iter().any(|(f, _)| *f == fd) {
                    let duped = unsafe { dup(fd) };
                    list.push((fd, if duped >= 0 { Some(duped) } else { None }));
                }
            };

            match &r.kind {
                RedirKind::HereDoc(body, expand) => {
                    save_fd(r.fd, saved);
                    let content = if *expand {
                        self.expand_heredoc(body)?
                    } else {
                        body.clone()
                    };
                    let pipe_fd = create_mem_pipe(&content)?;
                    move_fd(pipe_fd, r.fd);
                }
                RedirKind::HereStr => {
                    save_fd(r.fd, saved);
                    let mut content = self.expand_word_single(&r.target)?;
                    content.push('\n');
                    let pipe_fd = create_mem_pipe(&content)?;
                    move_fd(pipe_fd, r.fd);
                }
                RedirKind::DupIn | RedirKind::DupOut => {
                    save_fd(r.fd, saved);
                    let tgt = self.expand_word_single(&r.target)?;
                    if tgt == "-" {
                        unsafe {
                            close(r.fd);
                        }
                    } else if let Ok(src_fd) = tgt.parse::<i32>() {
                        if unsafe { dup2(src_fd, r.fd) } < 0 {
                            return Err(format!("{src_fd}: bad file descriptor"));
                        }
                    } else {
                        return Err(format!("ambiguous redirect: {tgt}"));
                    }
                }
                RedirKind::BothOut => {
                    save_fd(1, saved);
                    save_fd(2, saved);
                    let tgt = self.expand_word_single(&r.target)?;
                    let file = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&tgt)
                        .map_err(|e| format!("{tgt}: {e}"))?;
                    let raw = file.into_raw_fd();
                    unsafe {
                        if raw != 1 {
                            dup2(raw, 1);
                        }
                        if raw != 2 {
                            dup2(raw, 2);
                        }
                        if raw != 1 && raw != 2 {
                            close(raw);
                        }
                    }
                }
                RedirKind::Read => {
                    save_fd(r.fd, saved);
                    let tgt = self.expand_word_single(&r.target)?;
                    let file = File::open(&tgt).map_err(|e| format!("{tgt}: {e}"))?;
                    let raw = file.into_raw_fd();
                    move_fd(raw, r.fd);
                }
                RedirKind::Write | RedirKind::Clobber => {
                    save_fd(r.fd, saved);
                    let tgt = self.expand_word_single(&r.target)?;
                    if matches!(r.kind, RedirKind::Write)
                        && self.opts.noclobber
                        && Path::new(&tgt).is_file()
                    {
                        return Err(format!("{tgt}: cannot overwrite existing file"));
                    }
                    let file = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&tgt)
                        .map_err(|e| format!("{tgt}: {e}"))?;
                    let raw = file.into_raw_fd();
                    move_fd(raw, r.fd);
                }
                RedirKind::Append => {
                    save_fd(r.fd, saved);
                    let tgt = self.expand_word_single(&r.target)?;
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&tgt)
                        .map_err(|e| format!("{tgt}: {e}"))?;
                    let raw = file.into_raw_fd();
                    move_fd(raw, r.fd);
                }
                RedirKind::ReadWrite => {
                    save_fd(r.fd, saved);
                    let tgt = self.expand_word_single(&r.target)?;
                    let file = OpenOptions::new()
                        .create(true)
                        .read(true)
                        .write(true)
                        .truncate(false)
                        .open(&tgt)
                        .map_err(|e| format!("{tgt}: {e}"))?;
                    let raw = file.into_raw_fd();
                    move_fd(raw, r.fd);
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn apply_redirs(&mut self, _redirs: &[Redir]) -> Result<Vec<(i32, Option<i32>)>, String> {
        Ok(Vec::new())
    }

    // ========================================================================
    // Word Expansion Engine (Tilde, Parameter, CmdSubst, Arith, IFS, Glob)
    // ========================================================================

    fn expand_words(&mut self, words: &[String]) -> Result<Vec<String>, String> {
        let mut result = Vec::new();
        for w in words {
            let expanded = self.expand_word_multi(w)?;
            result.extend(expanded);
        }
        Ok(result)
    }

    fn expand_word_single(&mut self, word: &str) -> Result<String, String> {
        let segs = self.expand_word_segments(word, false, false)?;
        Ok(segs.into_iter().map(|(c, _, _)| c).collect())
    }

    fn expand_word_single_in_dq(&mut self, word: &str) -> Result<String, String> {
        let segs = self.expand_word_segments(word, false, true)?;
        Ok(segs.into_iter().map(|(c, _, _)| c).collect())
    }

    fn expand_assignment_value(&mut self, val: &str) -> Result<String, String> {
        // POSIX: tilde expansion applies at the start of an assignment value AND after every unquoted `:`.
        let mut parts = Vec::new();
        let bytes = val.as_bytes();
        let mut start = 0usize;
        let mut i = 0usize;
        let mut in_sq = false;
        let mut in_dq = false;
        while i < bytes.len() {
            let b = bytes[i];
            if !in_sq && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if !in_dq && b == b'\'' {
                in_sq = !in_sq;
            } else if !in_sq && b == b'"' {
                in_dq = !in_dq;
            } else if !in_sq && !in_dq && b == b':' {
                parts.push(&val[start..i]);
                start = i + 1;
            }
            i += 1;
        }
        parts.push(&val[start..]);
        let mut expanded = Vec::with_capacity(parts.len());
        for p in parts {
            expanded.push(self.expand_word_single(p)?);
        }
        Ok(expanded.join(":"))
    }

    fn expand_heredoc(&mut self, body: &str) -> Result<String, String> {
        let segs = self.expand_word_segments(body, true, false)?;
        Ok(segs.into_iter().map(|(c, _, _)| c).collect())
    }

    fn expand_word_multi(&mut self, word: &str) -> Result<Vec<String>, String> {
        // Fast exact POSIX handling for `"$@"` alone
        if word == "\"$@\"" {
            return Ok(self.pos_params.clone());
        }
        // Handle `"prefix$@suffix"` when `$@` has multiple params
        if word.starts_with('"')
            && word.ends_with('"')
            && word.contains("$@")
            && self.pos_params.len() > 1
        {
            let inner = &word[1..word.len() - 1];
            if let Some(pos) = inner.find("$@") {
                let pre = self.expand_word_single(&format!("\"{}\"", &inner[..pos]))?;
                let suf = self.expand_word_single(&format!("\"{}\"", &inner[pos + 2..]))?;
                let mut out = Vec::new();
                for (idx, p) in self.pos_params.iter().enumerate() {
                    let mut s = String::new();
                    if idx == 0 {
                        s.push_str(&pre);
                    }
                    s.push_str(p);
                    if idx + 1 == self.pos_params.len() {
                        s.push_str(&suf);
                    }
                    out.push(s);
                }
                return Ok(out);
            }
        }

        let had_quotes = word.contains('\'') || word.contains('"') || word.contains('\\');
        let segs = self.expand_word_segments(word, false, false)?;
        if segs.is_empty() {
            return if had_quotes {
                Ok(vec![String::new()])
            } else {
                Ok(Vec::new())
            };
        }

        // POSIX Field splitting: ONLY split characters produced by unquoted expansions (`splittable == true`)!
        let ifs = self
            .vars
            .get("IFS")
            .map_or(" \t\n", String::as_str)
            .to_string();
        let fields = split_ifs_segments(&segs, &ifs, had_quotes);

        // Pathname globbing on unquoted glob characters (unless `set -f`)
        if self.opts.noglob {
            return Ok(fields
                .into_iter()
                .map(|f| f.into_iter().map(|(c, _)| c).collect())
                .collect());
        }
        let mut out = Vec::new();
        for f in fields {
            let has_unquoted_glob = f
                .iter()
                .any(|&(c, quoted)| !quoted && matches!(c, '*' | '?' | '['));
            if has_unquoted_glob {
                let matches = expand_glob_segments(&f);
                if matches.is_empty() {
                    out.push(f.into_iter().map(|(c, _)| c).collect());
                } else {
                    out.extend(matches);
                }
            } else {
                out.push(f.into_iter().map(|(c, _)| c).collect());
            }
        }
        Ok(out)
    }

    fn resolve_tilde(&self, user: &str) -> Option<String> {
        if user.is_empty() {
            return self.get_var("HOME");
        }
        let passwd = fs::read_to_string("/etc/passwd").ok()?;
        for line in passwd.lines() {
            let mut parts = line.split(':');
            if parts.next() == Some(user) {
                return parts.nth(4).map(ToString::to_string);
            }
        }
        None
    }

    /// Expand word into `(char, was_quoted, from_unquoted_expansion)` triples.
    fn expand_word_segments(
        &mut self,
        word: &str,
        heredoc_mode: bool,
        in_outer_dq: bool,
    ) -> Result<Vec<(char, bool, bool)>, String> {
        let mut out: Vec<(char, bool, bool)> = Vec::new();
        let bytes = word.as_bytes();
        let mut i = 0usize;

        // Tilde expansion (`~` or `~user`) at start of unquoted word
        if !heredoc_mode && !in_outer_dq && word.starts_with('~') {
            let slash_pos = word.find('/').unwrap_or(word.len());
            let prefix = &word[1..slash_pos];
            let unquoted = !prefix.contains(['\'', '"', '\\']);
            if unquoted && let Some(home) = self.resolve_tilde(prefix) {
                for c in home.chars() {
                    out.push((c, true, false));
                }
                i = slash_pos;
            }
        }

        while i < bytes.len() {
            let b = bytes[i];
            if !heredoc_mode && !in_outer_dq && b == b'\'' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    let ch = word[i..].chars().next().unwrap();
                    out.push((ch, true, false));
                    i += ch.len_utf8();
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if !heredoc_mode && b == b'"' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    let cb = bytes[i];
                    if cb == b'\\' && i + 1 < bytes.len() {
                        let next = bytes[i + 1];
                        if matches!(next, b'$' | b'`' | b'"' | b'\\' | b'\n') {
                            i += 1;
                            if next != b'\n' {
                                out.push((next as char, true, false));
                            }
                            i += 1;
                            continue;
                        }
                    }
                    if cb == b'$' {
                        let exp = self.expand_dollar(word, &mut i, true)?;
                        for c in exp.chars() {
                            out.push((c, true, false));
                        }
                        continue;
                    }
                    if cb == b'`' {
                        let exp = self.expand_backtick(word, &mut i)?;
                        for c in exp.chars() {
                            out.push((c, true, false));
                        }
                        continue;
                    }
                    let ch = word[i..].chars().next().unwrap();
                    out.push((ch, true, false));
                    i += ch.len_utf8();
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if b == b'\\' {
                if i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if (heredoc_mode || in_outer_dq)
                        && !matches!(next, b'$' | b'`' | b'"' | b'\\' | b'\n')
                    {
                        out.push(('\\', true, false));
                        i += 1;
                        continue;
                    }
                    i += 1;
                    if next != b'\n' {
                        let ch = word[i..].chars().next().unwrap();
                        out.push((ch, true, false));
                        i += ch.len_utf8();
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
                continue;
            }
            if b == b'$' {
                if !heredoc_mode && !in_outer_dq && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    let decoded = decode_ansi_c_quote(word, &mut i);
                    for c in decoded.chars() {
                        out.push((c, true, false));
                    }
                    continue;
                }
                let exp = self.expand_dollar(word, &mut i, in_outer_dq)?;
                let quoted = heredoc_mode || in_outer_dq;
                for c in exp.chars() {
                    out.push((c, quoted, !quoted));
                }
                continue;
            }
            if b == b'`' {
                let exp = self.expand_backtick(word, &mut i)?;
                let quoted = heredoc_mode || in_outer_dq;
                for c in exp.chars() {
                    out.push((c, quoted, !quoted));
                }
                continue;
            }
            let ch = word[i..].chars().next().unwrap();
            out.push((ch, heredoc_mode || in_outer_dq, false));
            i += ch.len_utf8();
        }
        Ok(out)
    }

    fn expand_dollar(&mut self, word: &str, i: &mut usize, in_dq: bool) -> Result<String, String> {
        let bytes = word.as_bytes();
        *i += 1; // skip `$`
        if *i >= bytes.len() {
            return Ok("$".to_string());
        }
        match bytes[*i] {
            b'(' => {
                if *i + 1 < bytes.len() && bytes[*i + 1] == b'(' {
                    // Arithmetic `$(( ... ))`
                    *i += 2;
                    let start = *i;
                    scan_balanced_dollar_paren(word, i, true, None)?;
                    let expr_raw = &word[start..(*i).saturating_sub(2)];
                    let expr_exp = self.expand_heredoc(expr_raw)?;
                    let val = self.eval_arith(&expr_exp)?;
                    Ok(val.to_string())
                } else {
                    // Command substitution `$( ... )` (supports `case ... in pat)`)
                    *i += 1;
                    let start = *i;
                    scan_balanced_dollar_paren(word, i, false, None)?;
                    let inner = &word[start..(*i).saturating_sub(1)];
                    self.capture_command_subst(inner)
                }
            }
            b'{' => {
                *i += 1;
                let start = *i;
                let mut depth = 1usize;
                let mut in_sq = false;
                let mut in_inner_dq = false;
                while *i < bytes.len() && depth > 0 {
                    let b = bytes[*i];
                    if !in_sq && b == b'\\' && *i + 1 < bytes.len() {
                        *i += 2;
                        continue;
                    }
                    if !in_dq && !in_inner_dq && b == b'\'' {
                        in_sq = !in_sq;
                    } else if !in_sq && b == b'"' {
                        in_inner_dq = !in_inner_dq;
                    } else if !in_sq {
                        if b == b'{' {
                            depth += 1;
                        } else if b == b'}' {
                            depth -= 1;
                        }
                    }
                    *i += 1;
                }
                let spec = &word[start..(*i).saturating_sub(1)];
                self.expand_braced_param(spec, in_dq)
            }
            b'?' | b'$' | b'!' | b'#' | b'*' | b'@' | b'-' | b'0'..=b'9' => {
                let name = (bytes[*i] as char).to_string();
                *i += 1;
                Ok(self.get_var(&name).unwrap_or_default())
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = *i;
                while *i < bytes.len() && (bytes[*i].is_ascii_alphanumeric() || bytes[*i] == b'_') {
                    *i += 1;
                }
                let name = &word[start..*i];
                match self.get_var(name) {
                    Some(v) => Ok(v),
                    None if self.opts.nounset => Err(format!("{name}: unbound variable")),
                    None => Ok(String::new()),
                }
            }
            _ => Ok("$".to_string()),
        }
    }

    fn expand_backtick(&mut self, word: &str, i: &mut usize) -> Result<String, String> {
        let bytes = word.as_bytes();
        *i += 1; // opening `
        let mut inner = String::new();
        while *i < bytes.len() && bytes[*i] != b'`' {
            if bytes[*i] == b'\\'
                && *i + 1 < bytes.len()
                && matches!(bytes[*i + 1], b'$' | b'`' | b'\\')
            {
                *i += 1;
            }
            let ch = word[*i..].chars().next().unwrap();
            inner.push(ch);
            *i += ch.len_utf8();
        }
        if *i < bytes.len() {
            *i += 1;
        }
        self.capture_command_subst(&inner)
    }

    fn expand_braced_param(&mut self, spec: &str, in_dq: bool) -> Result<String, String> {
        if spec.is_empty() {
            return Err("bad substitution".to_string());
        }
        // Length `${#var}`
        if let Some(rest) = spec.strip_prefix('#')
            && !rest.is_empty()
            && !rest.starts_with([':', '-', '=', '?', '+'])
        {
            if rest == "@" || rest == "*" {
                return Ok(self.pos_params.len().to_string());
            }
            let val = self.get_var(rest).unwrap_or_default();
            return Ok(val.chars().count().to_string());
        }

        // Parse parameter name
        let bytes = spec.as_bytes();
        let name_end = if matches!(bytes[0], b'?' | b'$' | b'!' | b'#' | b'*' | b'@' | b'-') {
            1
        } else if bytes[0].is_ascii_digit() {
            bytes
                .iter()
                .position(|b| !b.is_ascii_digit())
                .unwrap_or(bytes.len())
        } else {
            bytes
                .iter()
                .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
                .unwrap_or(bytes.len())
        };
        let name = &spec[..name_end];
        let rest = &spec[name_end..];
        let val_opt = self.get_var(name);

        if rest.is_empty() {
            return match val_opt {
                Some(v) => Ok(v),
                None if self.opts.nounset => Err(format!("{name}: unbound variable")),
                None => Ok(String::new()),
            };
        }

        // Default / assign / error / alt operators (`:-`, `-`, `:=`, `=`, `:?`, `?`, `:+`, `+`)
        let (check_empty, op_rest) = if let Some(r) = rest.strip_prefix(':') {
            (true, r)
        } else {
            (false, rest)
        };
        if let Some(first) = op_rest.chars().next()
            && matches!(first, '-' | '=' | '?' | '+')
        {
            let word = &op_rest[1..];
            let is_unset_or_empty = match &val_opt {
                None => true,
                Some(s) if check_empty => s.is_empty(),
                Some(_) => false,
            };
            return match first {
                '-' => {
                    if is_unset_or_empty {
                        if in_dq {
                            self.expand_word_single_in_dq(word)
                        } else {
                            self.expand_word_single(word)
                        }
                    } else {
                        Ok(val_opt.unwrap_or_default())
                    }
                }
                '=' => {
                    if is_unset_or_empty {
                        let ev = if in_dq {
                            self.expand_word_single_in_dq(word)?
                        } else {
                            self.expand_word_single(word)?
                        };
                        self.set_var(name, ev.clone())?;
                        Ok(ev)
                    } else {
                        Ok(val_opt.unwrap_or_default())
                    }
                }
                '?' => {
                    if is_unset_or_empty {
                        let msg = if word.is_empty() {
                            "parameter null or not set".to_string()
                        } else if in_dq {
                            self.expand_word_single_in_dq(word)?
                        } else {
                            self.expand_word_single(word)?
                        };
                        Err(format!("{name}: {msg}"))
                    } else {
                        Ok(val_opt.unwrap_or_default())
                    }
                }
                '+' => {
                    if !is_unset_or_empty {
                        if in_dq {
                            self.expand_word_single_in_dq(word)
                        } else {
                            self.expand_word_single(word)
                        }
                    } else {
                        Ok(String::new())
                    }
                }
                _ => unreachable!(),
            };
        }

        // Substring slicing `${var:offset[:length]}`
        if let Some(slice_spec) = rest.strip_prefix(':') {
            let val = val_opt.unwrap_or_default();
            let chars: Vec<char> = val.chars().collect();
            let mut parts = slice_spec.splitn(2, ':');
            let off_s = self.expand_word_single(parts.next().unwrap_or("0"))?;
            let off = self.eval_arith(&off_s)?;
            let start = if off < 0 {
                (chars.len() as i64 + off).max(0) as usize
            } else {
                (off as usize).min(chars.len())
            };
            let end = if let Some(len_raw) = parts.next() {
                let len_s = self.expand_word_single(len_raw)?;
                let len = self.eval_arith(&len_s)?;
                if len < 0 {
                    (chars.len() as i64 + len).max(start as i64) as usize
                } else {
                    (start + len as usize).min(chars.len())
                }
            } else {
                chars.len()
            };
            return Ok(chars[start..end].iter().collect());
        }

        // Prefix / suffix stripping (`#`, `##`, `%`, `%%`)
        let val = val_opt.unwrap_or_default();
        if let Some(pat_raw) = rest.strip_prefix("##") {
            let pat = self.expand_word_single(pat_raw)?;
            return Ok(strip_prefix_glob(&val, &pat, true));
        }
        if let Some(pat_raw) = rest.strip_prefix('#') {
            let pat = self.expand_word_single(pat_raw)?;
            return Ok(strip_prefix_glob(&val, &pat, false));
        }
        if let Some(pat_raw) = rest.strip_prefix("%%") {
            let pat = self.expand_word_single(pat_raw)?;
            return Ok(strip_suffix_glob(&val, &pat, true));
        }
        if let Some(pat_raw) = rest.strip_prefix('%') {
            let pat = self.expand_word_single(pat_raw)?;
            return Ok(strip_suffix_glob(&val, &pat, false));
        }

        // Pattern replacement `${var/pat/rep}` & `${var//pat/rep}`
        if let Some(r_all) = rest.strip_prefix("//") {
            let (p, rep) = r_all.split_once('/').unwrap_or((r_all, ""));
            let ep = self.expand_word_single(p)?;
            let erep = self.expand_word_single(rep)?;
            return Ok(if ep.is_empty() {
                val
            } else {
                val.replace(&ep, &erep)
            });
        }
        if let Some(r_one) = rest.strip_prefix('/') {
            let (p, rep) = r_one.split_once('/').unwrap_or((r_one, ""));
            let ep = self.expand_word_single(p)?;
            let erep = self.expand_word_single(rep)?;
            return Ok(if ep.is_empty() {
                val
            } else {
                val.replacen(&ep, &erep, 1)
            });
        }

        Err(format!("bad substitution: ${{{spec}}}"))
    }

    fn capture_command_subst(&mut self, cmd_src: &str) -> Result<String, String> {
        #[cfg(unix)]
        {
            flush_all_stdio();
            let mut fds = [0i32; 2];
            if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
                return Err("pipe failed".to_string());
            }
            let pid = unsafe { fork() };
            if pid < 0 {
                unsafe {
                    close(fds[0]);
                    close(fds[1]);
                }
                return Err("fork failed".to_string());
            }
            if pid == 0 {
                restore_child_signals();
                unsafe {
                    close(fds[0]);
                    dup2(fds[1], 1);
                    close(fds[1]);
                }
                let code = self.eval_string(cmd_src);
                flush_all_stdio();
                unsafe { _exit(code) };
            }
            unsafe {
                close(fds[1]);
            }
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe { read(fds[0], buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n as usize]);
            }
            unsafe {
                close(fds[0]);
            }
            let mut st = 0i32;
            unsafe {
                waitpid(pid, &mut st, 0);
            }
            self.last_status = wait_status_to_exit_code(st);
            let mut s = String::from_utf8_lossy(&out).into_owned();
            while s.ends_with('\n') {
                s.pop();
            }
            Ok(s)
        }
        #[cfg(not(unix))]
        {
            let _ = cmd_src;
            Ok(String::new())
        }
    }

    // ========================================================================
    // Full 64-bit POSIX Arithmetic Evaluator (`$(( ... ))`)
    // ========================================================================

    fn eval_arith(&mut self, expr: &str) -> Result<i64, String> {
        let mut p = ArithParser::new(expr);
        p.skip_ws();
        if p.at_end() {
            return Ok(0);
        }
        let val = p.parse_comma(self)?;
        p.skip_ws();
        if !p.at_end() {
            return Err(format!("arithmetic syntax error near `{}`", p.rest()));
        }
        Ok(val)
    }

    // ========================================================================
    // POSIX Builtins
    // ========================================================================

    fn is_builtin(&self, name: &str) -> bool {
        SHELL_BUILTINS.contains(&name)
    }

    fn run_builtin(&mut self, name: &str, args: &[String]) -> i32 {
        match name {
            ":" | "true" => 0,
            "false" => 1,
            "echo" => {
                let mut no_nl = false;
                let mut interpret_esc = false;
                let mut idx = 0;
                while idx < args.len() {
                    let a = &args[idx];
                    if a.starts_with('-')
                        && a.len() > 1
                        && a[1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E'))
                    {
                        for c in a[1..].chars() {
                            match c {
                                'n' => no_nl = true,
                                'e' => interpret_esc = true,
                                'E' => interpret_esc = false,
                                _ => {}
                            }
                        }
                        idx += 1;
                    } else {
                        break;
                    }
                }
                let mut out = String::new();
                let mut stop = false;
                for (j, arg) in args[idx..].iter().enumerate() {
                    if j > 0 {
                        out.push(' ');
                    }
                    if interpret_esc {
                        let (s, had_c) = decode_echo_escapes(arg);
                        out.push_str(&s);
                        if had_c {
                            stop = true;
                            break;
                        }
                    } else {
                        out.push_str(arg);
                    }
                }
                if !no_nl && !stop {
                    out.push('\n');
                }
                write_stdout_all(out.as_bytes());
                0
            }
            "printf" => crate::toolbox_extra::run_printf(args) as i32,
            "test" => run_test(args, false) as i32,
            "[" => run_test(args, true) as i32,
            "pwd" => {
                let physical = args.iter().any(|a| a == "-P");
                let dir = if !physical
                    && let Some(pwd) = self.get_var("PWD")
                    && Path::new(&pwd).is_dir()
                {
                    pwd
                } else {
                    std::env::current_dir()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| "/".to_string())
                };
                write_stdout_all(format!("{dir}\n").as_bytes());
                0
            }
            "cd" => {
                let mut idx = 0;
                while idx < args.len()
                    && (args[idx] == "-L" || args[idx] == "-P" || args[idx] == "--")
                {
                    let is_dd = args[idx] == "--";
                    idx += 1;
                    if is_dd {
                        break;
                    }
                }
                let target = if idx >= args.len() {
                    match self.get_var("HOME") {
                        Some(h) if !h.is_empty() => h,
                        _ => {
                            let _ = writeln!(io::stderr(), "sh: cd: HOME not set");
                            return 1;
                        }
                    }
                } else if args[idx] == "-" {
                    match self.get_var("OLDPWD") {
                        Some(o) if !o.is_empty() => {
                            write_stdout_all(format!("{o}\n").as_bytes());
                            o
                        }
                        _ => {
                            let _ = writeln!(io::stderr(), "sh: cd: OLDPWD not set");
                            return 1;
                        }
                    }
                } else {
                    args[idx].clone()
                };
                let old = std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                if let Err(e) = std::env::set_current_dir(&target) {
                    let _ = writeln!(io::stderr(), "sh: cd: {target}: {e}");
                    return 1;
                }
                let new_pwd = std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or(target);
                self.vars.insert("OLDPWD".to_string(), old);
                self.exported.insert("OLDPWD".to_string());
                self.vars.insert("PWD".to_string(), new_pwd);
                self.exported.insert("PWD".to_string());
                0
            }
            "export" => {
                if args.is_empty() || (args.len() == 1 && args[0] == "-p") {
                    let mut keys: Vec<&String> = self.exported.iter().collect();
                    keys.sort();
                    for k in keys {
                        if let Some(v) = self.vars.get(k) {
                            let escaped = v.replace('\'', "'\\''");
                            write_stdout_all(format!("export {k}='{escaped}'\n").as_bytes());
                        }
                    }
                    return 0;
                }
                for a in args {
                    if a == "-p" {
                        continue;
                    }
                    if let Some((k, v)) = split_assignment(a) {
                        if let Err(e) = self.set_var(k, v.to_string()) {
                            let _ = writeln!(io::stderr(), "sh: export: {e}");
                            return 1;
                        }
                        self.exported.insert(k.to_string());
                    } else if is_valid_ident(a) {
                        self.exported.insert(a.clone());
                    } else {
                        let _ = writeln!(io::stderr(), "sh: export: `{a}': not a valid identifier");
                        return 1;
                    }
                }
                0
            }
            "readonly" => {
                if args.is_empty() || (args.len() == 1 && args[0] == "-p") {
                    let mut keys: Vec<&String> = self.readonly.iter().collect();
                    keys.sort();
                    for k in keys {
                        let v = self.vars.get(k).map_or("", String::as_str);
                        write_stdout_all(format!("readonly {k}='{v}'\n").as_bytes());
                    }
                    return 0;
                }
                for a in args {
                    if let Some((k, v)) = split_assignment(a) {
                        if let Err(e) = self.set_var(k, v.to_string()) {
                            let _ = writeln!(io::stderr(), "sh: readonly: {e}");
                            return 1;
                        }
                        self.readonly.insert(k.to_string());
                    } else if is_valid_ident(a) {
                        self.readonly.insert(a.clone());
                    }
                }
                0
            }
            "local" => {
                if self.local_scopes.is_empty() {
                    let _ = writeln!(io::stderr(), "sh: local: can only be used in a function");
                    return 1;
                }
                for a in args {
                    let (k, val_opt) = if let Some((k, v)) = split_assignment(a) {
                        (k, Some(v.to_string()))
                    } else if is_valid_ident(a) {
                        (a.as_str(), None)
                    } else {
                        let _ = writeln!(io::stderr(), "sh: local: `{a}': not a valid identifier");
                        return 1;
                    };
                    if let Some(scope) = self.local_scopes.last_mut()
                        && !scope.contains_key(k)
                    {
                        scope.insert(k.to_string(), self.vars.get(k).cloned());
                    }
                    if let Some(v) = val_opt
                        && let Err(e) = self.set_var(k, v)
                    {
                        let _ = writeln!(io::stderr(), "sh: local: {e}");
                        return 1;
                    }
                }
                0
            }
            "unset" => {
                let mut unset_fn = false;
                let mut idx = 0;
                while idx < args.len() && args[idx].starts_with('-') {
                    if args[idx] == "-f" {
                        unset_fn = true;
                    } else if args[idx] == "--" {
                        idx += 1;
                        break;
                    }
                    idx += 1;
                }
                for name in &args[idx..] {
                    if unset_fn {
                        self.functions.remove(name);
                    } else {
                        if self.readonly.contains(name) {
                            let _ = writeln!(io::stderr(), "sh: unset: {name}: readonly variable");
                            return 1;
                        }
                        self.vars.remove(name);
                        self.exported.remove(name);
                    }
                }
                0
            }
            "set" => self.builtin_set(args),
            "shift" => {
                let n = if let Some(a) = args.first() {
                    match a.parse::<usize>() {
                        Ok(v) => v,
                        Err(_) => {
                            let _ = writeln!(io::stderr(), "sh: shift: illegal number: {a}");
                            return 2;
                        }
                    }
                } else {
                    1
                };
                if n > self.pos_params.len() {
                    return 1;
                }
                self.pos_params.drain(..n);
                0
            }
            "exit" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                self.flow = ControlFlow::Exit(code & 0xff);
                code & 0xff
            }
            "return" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                if self.fn_depth > 0 {
                    self.flow = ControlFlow::Return(code & 0xff);
                } else {
                    self.flow = ControlFlow::Exit(code & 0xff);
                }
                code & 0xff
            }
            "break" => {
                let n = args
                    .first()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .max(1);
                if self.loop_depth > 0 {
                    self.flow = ControlFlow::Break(n);
                }
                0
            }
            "continue" => {
                let n = args
                    .first()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .max(1);
                if self.loop_depth > 0 {
                    self.flow = ControlFlow::Continue(n);
                }
                0
            }
            "eval" => {
                let joined = args.join(" ");
                if joined.trim().is_empty() {
                    0
                } else {
                    self.eval_string(&joined)
                }
            }
            "." | "source" => {
                let Some(file) = args.first() else {
                    let _ = writeln!(io::stderr(), "sh: {name}: filename argument required");
                    return 2;
                };
                let resolved = if file.contains('/') || Path::new(file).exists() {
                    PathBuf::from(file)
                } else if let Some(pv) = self.get_var("PATH") {
                    pv.split(':')
                        .map(|d| Path::new(d).join(file))
                        .find(|p| p.is_file())
                        .unwrap_or_else(|| PathBuf::from(file))
                } else {
                    PathBuf::from(file)
                };
                let Ok(src) = fs::read_to_string(&resolved) else {
                    let _ = writeln!(io::stderr(), "sh: {name}: {file}: No such file");
                    return 1;
                };
                let saved_params = if args.len() > 1 {
                    Some(std::mem::replace(&mut self.pos_params, args[1..].to_vec()))
                } else {
                    None
                };
                self.fn_depth += 1;
                let mut st = self.eval_string(&src);
                if let ControlFlow::Return(rc) = self.flow {
                    st = rc;
                    self.flow = ControlFlow::None;
                }
                self.fn_depth -= 1;
                if let Some(p) = saved_params {
                    self.pos_params = p;
                }
                st
            }
            "read" => self.builtin_read(args),
            "alias" => {
                if args.is_empty() {
                    let mut keys: Vec<&String> = self.aliases.keys().collect();
                    keys.sort();
                    for k in keys {
                        write_stdout_all(format!("alias {k}='{}'\n", self.aliases[k]).as_bytes());
                    }
                    return 0;
                }
                let mut rc = 0;
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.aliases.insert(k.to_string(), v.to_string());
                    } else if let Some(v) = self.aliases.get(a) {
                        write_stdout_all(format!("alias {a}='{v}'\n").as_bytes());
                    } else {
                        let _ = writeln!(io::stderr(), "sh: alias: {a}: not found");
                        rc = 1;
                    }
                }
                rc
            }
            "unalias" => {
                for a in args {
                    if a == "-a" {
                        self.aliases.clear();
                    } else {
                        self.aliases.remove(a);
                    }
                }
                0
            }
            "type" | "command" => self.builtin_type_or_command(name == "command", args),
            "umask" => {
                #[cfg(unix)]
                {
                    let symbolic = args.iter().any(|a| a == "-S");
                    let spec = args.iter().find(|a| !a.starts_with('-'));
                    if let Some(s) = spec {
                        let Ok(val) = u32::from_str_radix(s, 8) else {
                            let _ = writeln!(io::stderr(), "sh: umask: invalid octal mask `{s}`");
                            return 1;
                        };
                        unsafe {
                            umask(val & 0o777);
                        }
                    } else {
                        let cur = unsafe {
                            let m = umask(0o022);
                            umask(m);
                            m
                        };
                        if symbolic {
                            let inv = !cur & 0o777;
                            let fmt_rwx = |bits: u32| -> String {
                                let mut s = String::new();
                                if bits & 4 != 0 {
                                    s.push('r');
                                }
                                if bits & 2 != 0 {
                                    s.push('w');
                                }
                                if bits & 1 != 0 {
                                    s.push('x');
                                }
                                s
                            };
                            write_stdout_all(
                                format!(
                                    "u={},g={},o={}\n",
                                    fmt_rwx((inv >> 6) & 7),
                                    fmt_rwx((inv >> 3) & 7),
                                    fmt_rwx(inv & 7)
                                )
                                .as_bytes(),
                            );
                        } else {
                            write_stdout_all(format!("{cur:04o}\n").as_bytes());
                        }
                    }
                    0
                }
                #[cfg(not(unix))]
                {
                    0
                }
            }
            "trap" => {
                if args.is_empty() || (args.len() == 1 && args[0] == "-p") {
                    let mut keys: Vec<i32> = self.traps.keys().copied().collect();
                    keys.sort();
                    for sig in keys {
                        let sname = if sig == 0 {
                            "EXIT"
                        } else {
                            signal_name(i64::from(sig))
                        };
                        write_stdout_all(
                            format!("trap -- '{}' {sname}\n", self.traps[&sig]).as_bytes(),
                        );
                    }
                    return 0;
                }
                let action = &args[0];
                if args.len() == 1 {
                    let sig = parse_trap_sig(action);
                    self.traps.remove(&sig);
                    return 0;
                }
                for sig_arg in &args[1..] {
                    let sig = parse_trap_sig(sig_arg);
                    if action == "-" {
                        self.traps.remove(&sig);
                        #[cfg(unix)]
                        if sig > 0 {
                            unsafe {
                                signal(sig, 0);
                            }
                        }
                    } else {
                        self.traps.insert(sig, action.clone());
                        #[cfg(unix)]
                        if sig > 0 {
                            unsafe {
                                if action.is_empty() {
                                    signal(sig, 1); // SIG_IGN
                                } else {
                                    signal(sig, sh_trap_handler as *const () as usize);
                                }
                            }
                        }
                    }
                }
                0
            }
            "wait" => {
                #[cfg(unix)]
                {
                    if args.is_empty() {
                        let jobs = std::mem::take(&mut self.bg_jobs);
                        for (_, pid, _) in jobs {
                            let mut st = 0i32;
                            unsafe {
                                waitpid(pid as i32, &mut st, 0);
                            }
                        }
                        0
                    } else {
                        let mut last = 0;
                        for a in args {
                            let pid_s = a.strip_prefix('%').unwrap_or(a);
                            if let Ok(pid) = pid_s.parse::<i32>() {
                                let mut st = 0i32;
                                let r = unsafe { waitpid(pid, &mut st, 0) };
                                if r > 0 {
                                    last = wait_status_to_exit_code(st);
                                    self.bg_jobs.retain(|(_, p, _)| *p != pid as u32);
                                } else {
                                    last = 127;
                                }
                            }
                        }
                        last
                    }
                }
                #[cfg(not(unix))]
                {
                    0
                }
            }
            "jobs" => {
                #[cfg(unix)]
                {
                    let mut remaining = Vec::new();
                    for (jid, pid, desc) in std::mem::take(&mut self.bg_jobs) {
                        let mut st = 0i32;
                        let r = unsafe { waitpid(pid as i32, &mut st, 1) }; // WNOHANG = 1
                        if r == 0 {
                            write_stdout_all(
                                format!("[{jid}]  Running  {pid} {desc}\n").as_bytes(),
                            );
                            remaining.push((jid, pid, desc));
                        } else {
                            write_stdout_all(
                                format!("[{jid}]  Done     {pid} {desc}\n").as_bytes(),
                            );
                        }
                    }
                    self.bg_jobs = remaining;
                }
                0
            }
            "kill" => {
                let sv = crate::coreutils_core::svec_from(args.to_vec());
                let rc = crate::swiss_core::swiss_kill(sv) as i32;
                crate::coreutils_core::svec_free(sv);
                rc
            }
            "exec" => {
                if args.is_empty() {
                    return 0;
                }
                #[cfg(unix)]
                {
                    let Some((prog, prefix_args)) = self.resolve_external(&args[0]) else {
                        let _ = writeln!(io::stderr(), "sh: exec: {}: not found", args[0]);
                        return 127;
                    };
                    let mut c_args: Vec<CString> = Vec::new();
                    let Ok(c_prog) = CString::new(prog.to_string_lossy().as_bytes()) else {
                        return 126;
                    };
                    c_args.push(c_prog.clone());
                    for p in &prefix_args {
                        if let Ok(cs) = CString::new(p.as_str()) {
                            c_args.push(cs);
                        }
                    }
                    for a in &args[1..] {
                        if let Ok(cs) = CString::new(a.as_str()) {
                            c_args.push(cs);
                        }
                    }
                    let mut ptrs: Vec<*const core::ffi::c_char> =
                        c_args.iter().map(|c| c.as_ptr()).collect();
                    ptrs.push(std::ptr::null());
                    let c_envs: Vec<CString> = self
                        .export_env(&[])
                        .into_iter()
                        .filter_map(|(k, v)| CString::new(format!("{k}={v}")).ok())
                        .collect();
                    let mut env_ptrs: Vec<*const core::ffi::c_char> =
                        c_envs.iter().map(|c| c.as_ptr()).collect();
                    env_ptrs.push(std::ptr::null());
                    restore_child_signals();
                    unsafe {
                        execve(c_prog.as_ptr(), ptrs.as_ptr(), env_ptrs.as_ptr());
                    }
                    let _ = writeln!(io::stderr(), "sh: exec: {}: failed", args[0]);
                    126
                }
                #[cfg(not(unix))]
                {
                    self.exec_external(&args[0], &args[1..], &[], &[])
                }
            }
            "getopts" => self.builtin_getopts(args),
            "hash" | "times" => 0,
            "history" => {
                let hist_path = self.history_file_path();
                if let Some(p) = hist_path
                    && let Ok(c) = fs::read_to_string(p)
                {
                    for (idx, line) in c.lines().enumerate() {
                        write_stdout_all(format!("{:5}  {line}\n", idx + 1).as_bytes());
                    }
                }
                0
            }
            _ => 127,
        }
    }

    fn builtin_set(&mut self, args: &[String]) -> i32 {
        if args.is_empty() {
            let mut keys: Vec<&String> = self.vars.keys().collect();
            keys.sort();
            for k in keys {
                write_stdout_all(format!("{k}={}\n", self.vars[k]).as_bytes());
            }
            return 0;
        }
        let mut idx = 0;
        while idx < args.len() {
            let a = &args[idx];
            if a == "--" {
                self.pos_params = args[idx + 1..].to_vec();
                return 0;
            }
            if a == "-o" || a == "+o" {
                let enable = a.starts_with('-');
                if idx + 1 >= args.len() {
                    write_stdout_all(
                        format!(
                            "errexit   {}\nnounset   {}\nxtrace    {}\nnoglob    {}\npipefail  {}\n",
                            if self.opts.errexit { "on" } else { "off" },
                            if self.opts.nounset { "on" } else { "off" },
                            if self.opts.xtrace { "on" } else { "off" },
                            if self.opts.noglob { "on" } else { "off" },
                            if self.opts.pipefail { "on" } else { "off" },
                        )
                        .as_bytes(),
                    );
                    return 0;
                }
                idx += 1;
                match args[idx].as_str() {
                    "errexit" => self.opts.errexit = enable,
                    "nounset" => self.opts.nounset = enable,
                    "xtrace" => self.opts.xtrace = enable,
                    "verbose" => self.opts.verbose = enable,
                    "noexec" => self.opts.noexec = enable,
                    "noglob" => self.opts.noglob = enable,
                    "noclobber" => self.opts.noclobber = enable,
                    "allexport" => self.opts.allexport = enable,
                    "pipefail" => self.opts.pipefail = enable,
                    other => {
                        let _ = writeln!(io::stderr(), "sh: set: unknown option `{other}`");
                        return 2;
                    }
                }
                idx += 1;
                continue;
            }
            if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 {
                let enable = a.starts_with('-');
                for c in a[1..].chars() {
                    match c {
                        'e' => self.opts.errexit = enable,
                        'u' => self.opts.nounset = enable,
                        'x' => self.opts.xtrace = enable,
                        'v' => self.opts.verbose = enable,
                        'n' => self.opts.noexec = enable,
                        'f' => self.opts.noglob = enable,
                        'C' => self.opts.noclobber = enable,
                        'a' => self.opts.allexport = enable,
                        'h' => {}
                        _ => {
                            let _ = writeln!(io::stderr(), "sh: set: unknown flag `-{c}`");
                            return 2;
                        }
                    }
                }
                idx += 1;
                continue;
            }
            self.pos_params = args[idx..].to_vec();
            return 0;
        }
        0
    }

    fn builtin_read(&mut self, args: &[String]) -> i32 {
        let mut raw_mode = false;
        let mut prompt: Option<String> = None;
        let mut nchars: Option<usize> = None;
        let mut idx = 0;
        while idx < args.len() && args[idx].starts_with('-') {
            match args[idx].as_str() {
                "-r" => {
                    raw_mode = true;
                    idx += 1;
                }
                "-p" if idx + 1 < args.len() => {
                    prompt = Some(args[idx + 1].clone());
                    idx += 2;
                }
                "-n" if idx + 1 < args.len() => {
                    nchars = args[idx + 1].parse().ok();
                    idx += 2;
                }
                "--" => {
                    idx += 1;
                    break;
                }
                _ => {
                    idx += 1;
                }
            }
        }
        if let Some(p) = prompt
            && io_isatty(0) != 0
        {
            let _ = io::stderr().write_all(p.as_bytes());
            let _ = io::stderr().flush();
        }
        let var_names: Vec<String> = if idx < args.len() {
            args[idx..].to_vec()
        } else {
            vec!["REPLY".to_string()]
        };

        // Read line byte-by-byte from fd 0 (so redirected stdin & pipelines work without over-buffering!)
        let mut line = Vec::new();
        let mut eof = false;
        let mut escaped = false;
        loop {
            if let Some(lim) = nchars
                && line.len() >= lim
            {
                break;
            }
            let mut b = [0u8; 1];
            #[cfg(unix)]
            let n = unsafe { read(0, b.as_mut_ptr().cast(), 1) };
            #[cfg(not(unix))]
            let n = io::stdin().read(&mut b).map(|x| x as isize).unwrap_or(0);
            if n <= 0 {
                eof = true;
                break;
            }
            let ch = b[0];
            if !raw_mode && escaped {
                escaped = false;
                if ch != b'\n' {
                    line.push(ch);
                }
                continue;
            }
            if !raw_mode && ch == b'\\' {
                escaped = true;
                continue;
            }
            if ch == b'\n' {
                break;
            }
            line.push(ch);
        }
        if eof && line.is_empty() {
            for vn in &var_names {
                let _ = self.set_var(vn, String::new());
            }
            return 1;
        }
        let text = String::from_utf8_lossy(&line)
            .trim_end_matches('\r')
            .to_string();
        let ifs = self
            .vars
            .get("IFS")
            .map_or(" \t\n", String::as_str)
            .to_string();
        if var_names.len() == 1 {
            let trimmed = trim_ifs_ws(&text, &ifs);
            let _ = self.set_var(&var_names[0], trimmed.to_string());
        } else {
            let parts = split_read_fields(&text, &ifs, var_names.len());
            for (i, vn) in var_names.iter().enumerate() {
                let val = parts.get(i).cloned().unwrap_or_default();
                let _ = self.set_var(vn, val);
            }
        }
        if eof { 1 } else { 0 }
    }

    fn builtin_type_or_command(&mut self, is_command: bool, args: &[String]) -> i32 {
        let mut opt_v = false;
        let mut opt_cap_v = false;
        let mut idx = 0;
        while idx < args.len() && args[idx].starts_with('-') {
            match args[idx].as_str() {
                "-v" => opt_v = true,
                "-V" => opt_cap_v = true,
                "-p" => {}
                "--" => {
                    idx += 1;
                    break;
                }
                _ => break,
            }
            idx += 1;
        }
        if is_command && !opt_v && !opt_cap_v {
            // `command CMD ARGS...`: bypass functions, run builtin or external
            if idx >= args.len() {
                return 0;
            }
            let cmd = &args[idx];
            let rest = &args[idx + 1..];
            if self.is_builtin(cmd) {
                return self.run_builtin(cmd, rest);
            }
            return self.exec_external(cmd, rest, &[], &[]);
        }
        let verbose = !is_command || opt_cap_v;
        let mut rc = 0;
        for name in &args[idx..] {
            if let Some(al) = self.aliases.get(name) {
                if verbose {
                    write_stdout_all(format!("{name} is an alias for `{al}`\n").as_bytes());
                } else {
                    write_stdout_all(format!("alias {name}='{al}'\n").as_bytes());
                }
            } else if self.functions.contains_key(name) {
                if verbose {
                    write_stdout_all(format!("{name} is a shell function\n").as_bytes());
                } else {
                    write_stdout_all(format!("{name}\n").as_bytes());
                }
            } else if self.is_builtin(name) {
                if verbose {
                    write_stdout_all(format!("{name} is a shell builtin\n").as_bytes());
                } else {
                    write_stdout_all(format!("{name}\n").as_bytes());
                }
            } else if let Some((path, prefix)) = self.resolve_external(name) {
                if verbose {
                    if prefix.is_empty() {
                        write_stdout_all(format!("{name} is {}\n", path.display()).as_bytes());
                    } else {
                        write_stdout_all(
                            format!("{name} is a tekbox applet ({})\n", path.display()).as_bytes(),
                        );
                    }
                } else if prefix.is_empty() {
                    write_stdout_all(format!("{}\n", path.display()).as_bytes());
                } else {
                    write_stdout_all(format!("{name}\n").as_bytes());
                }
            } else {
                if verbose {
                    let _ = writeln!(io::stderr(), "{name}: not found");
                }
                rc = 1;
            }
        }
        rc
    }

    fn builtin_getopts(&mut self, args: &[String]) -> i32 {
        if args.len() < 2 {
            let _ = writeln!(
                io::stderr(),
                "sh: getopts: usage: getopts optstring name [args]"
            );
            return 2;
        }
        let optstring = &args[0];
        let varname = &args[1];
        let silent = optstring.starts_with(':');
        let spec = optstring.strip_prefix(':').unwrap_or(optstring);
        let search_args: Vec<String> = if args.len() > 2 {
            args[2..].to_vec()
        } else {
            self.pos_params.clone()
        };

        let idx = self.getopts_ind.saturating_sub(1);
        if idx >= search_args.len() {
            let _ = self.set_var(varname, "?".to_string());
            return 1;
        }
        let cur = &search_args[idx];
        if !cur.starts_with('-') || cur == "-" {
            let _ = self.set_var(varname, "?".to_string());
            return 1;
        }
        if cur == "--" {
            self.getopts_ind += 1;
            self.getopts_char_off = 0;
            let _ = self.set_var("OPTIND", self.getopts_ind.to_string());
            let _ = self.set_var(varname, "?".to_string());
            return 1;
        }
        let chars: Vec<char> = cur[1..].chars().collect();
        let ch = chars[self.getopts_char_off];
        let mut takes_arg = false;
        let mut found = false;
        let spec_chars: Vec<char> = spec.chars().collect();
        for (si, &sc) in spec_chars.iter().enumerate() {
            if sc == ch && sc != ':' {
                found = true;
                takes_arg = spec_chars.get(si + 1) == Some(&':');
                break;
            }
        }
        if !found {
            self.advance_getopts(chars.len());
            let _ = self.set_var(varname, "?".to_string());
            if silent {
                let _ = self.set_var("OPTARG", ch.to_string());
            } else {
                let _ = writeln!(io::stderr(), "sh: illegal option -{ch}");
                self.vars.remove("OPTARG");
            }
            return 0;
        }
        if takes_arg {
            if self.getopts_char_off + 1 < chars.len() {
                let rest: String = chars[self.getopts_char_off + 1..].iter().collect();
                self.getopts_ind += 1;
                self.getopts_char_off = 0;
                let _ = self.set_var("OPTIND", self.getopts_ind.to_string());
                let _ = self.set_var("OPTARG", rest);
                let _ = self.set_var(varname, ch.to_string());
            } else if idx + 1 < search_args.len() {
                let val = search_args[idx + 1].clone();
                self.getopts_ind += 2;
                self.getopts_char_off = 0;
                let _ = self.set_var("OPTIND", self.getopts_ind.to_string());
                let _ = self.set_var("OPTARG", val);
                let _ = self.set_var(varname, ch.to_string());
            } else {
                self.getopts_ind += 1;
                self.getopts_char_off = 0;
                let _ = self.set_var("OPTIND", self.getopts_ind.to_string());
                if silent {
                    let _ = self.set_var(varname, ":".to_string());
                    let _ = self.set_var("OPTARG", ch.to_string());
                } else {
                    let _ = writeln!(io::stderr(), "sh: option requires an argument -- {ch}");
                    let _ = self.set_var(varname, "?".to_string());
                    self.vars.remove("OPTARG");
                }
            }
        } else {
            self.advance_getopts(chars.len());
            self.vars.remove("OPTARG");
            let _ = self.set_var(varname, ch.to_string());
        }
        0
    }

    fn advance_getopts(&mut self, char_count: usize) {
        if self.getopts_char_off + 1 < char_count {
            self.getopts_char_off += 1;
        } else {
            self.getopts_ind += 1;
            self.getopts_char_off = 0;
            let _ = self.set_var("OPTIND", self.getopts_ind.to_string());
        }
    }

    fn run_exit_trap(&mut self) {
        if let Some(cmd) = self.traps.remove(&0) {
            let saved = self.last_status;
            self.flow = ControlFlow::None;
            self.eval_string(&cmd);
            self.last_status = saved;
        }
    }

    fn history_file_path(&self) -> Option<PathBuf> {
        if let Some(hf) = self.get_var("HISTFILE") {
            return if hf.is_empty() {
                None
            } else {
                Some(PathBuf::from(hf))
            };
        }
        self.get_var("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| Path::new(&h).join(".tekbox_history"))
    }
}

// ============================================================================
// Arithmetic Parser (`$(( ... ))`)
// ============================================================================

struct ArithParser<'a> {
    src: &'a str,
    pos: usize,
    active: bool,
}

impl<'a> ArithParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            active: true,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn at_end(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src.as_bytes()[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn starts_with(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn consume(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn parse_comma(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut val = self.parse_assign(sh)?;
        while self.consume(",") {
            val = self.parse_assign(sh)?;
        }
        Ok(val)
    }

    fn parse_assign(&mut self, sh: &mut Shell) -> Result<i64, String> {
        self.skip_ws();
        let save = self.pos;
        if let Some(ident) = self.try_ident() {
            self.skip_ws();
            let op = if self.starts_with("<<=") {
                Some("<<=")
            } else if self.starts_with(">>=") {
                Some(">>=")
            } else if self.starts_with("+=") {
                Some("+=")
            } else if self.starts_with("-=") {
                Some("-=")
            } else if self.starts_with("*=") {
                Some("*=")
            } else if self.starts_with("/=") {
                Some("/=")
            } else if self.starts_with("%=") {
                Some("%=")
            } else if self.starts_with("&=") {
                Some("&=")
            } else if self.starts_with("^=") {
                Some("^=")
            } else if self.starts_with("|=") {
                Some("|=")
            } else if self.starts_with("=") && !self.starts_with("==") {
                Some("=")
            } else {
                None
            };
            if let Some(op) = op {
                self.pos += op.len();
                let rhs = self.parse_assign(sh)?;
                if !self.active {
                    return Ok(0);
                }
                let cur = sh
                    .get_var(&ident)
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                let new_val = match op {
                    "=" => rhs,
                    "+=" => cur.wrapping_add(rhs),
                    "-=" => cur.wrapping_sub(rhs),
                    "*=" => cur.wrapping_mul(rhs),
                    "/=" => {
                        if rhs == 0 {
                            return Err("division by zero".to_string());
                        }
                        cur.wrapping_div(rhs)
                    }
                    "%=" => {
                        if rhs == 0 {
                            return Err("division by zero".to_string());
                        }
                        cur.wrapping_rem(rhs)
                    }
                    "<<=" => cur.wrapping_shl(rhs as u32),
                    ">>=" => cur.wrapping_shr(rhs as u32),
                    "&=" => cur & rhs,
                    "^=" => cur ^ rhs,
                    "|=" => cur | rhs,
                    _ => unreachable!(),
                };
                sh.set_var(&ident, new_val.to_string())?;
                return Ok(new_val);
            }
        }
        self.pos = save;
        self.parse_ternary(sh)
    }

    fn parse_ternary(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let cond = self.parse_lor(sh)?;
        if self.consume("?") {
            let saved = self.active;
            self.active = saved && (cond != 0);
            let t = self.parse_comma(sh)?;
            if !self.consume(":") {
                self.active = saved;
                return Err("expected `:` in ternary expression".to_string());
            }
            self.active = saved && (cond == 0);
            let f = self.parse_ternary(sh)?;
            self.active = saved;
            Ok(if cond != 0 { t } else { f })
        } else {
            Ok(cond)
        }
    }

    fn parse_lor(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_land(sh)?;
        while self.consume("||") {
            let saved = self.active;
            self.active = saved && (lhs == 0);
            let rhs = self.parse_land(sh)?;
            self.active = saved;
            lhs = i64::from(lhs != 0 || rhs != 0);
        }
        Ok(lhs)
    }

    fn parse_land(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_bor(sh)?;
        while self.consume("&&") {
            let saved = self.active;
            self.active = saved && (lhs != 0);
            let rhs = self.parse_bor(sh)?;
            self.active = saved;
            lhs = i64::from(lhs != 0 && rhs != 0);
        }
        Ok(lhs)
    }

    fn parse_bor(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_bxor(sh)?;
        loop {
            self.skip_ws();
            if self.starts_with("|") && !self.starts_with("||") && !self.starts_with("|=") {
                self.pos += 1;
                lhs |= self.parse_bxor(sh)?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_bxor(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_band(sh)?;
        loop {
            self.skip_ws();
            if self.starts_with("^") && !self.starts_with("^=") {
                self.pos += 1;
                lhs ^= self.parse_band(sh)?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_band(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_eq(sh)?;
        loop {
            self.skip_ws();
            if self.starts_with("&") && !self.starts_with("&&") && !self.starts_with("&=") {
                self.pos += 1;
                lhs &= self.parse_eq(sh)?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_rel(sh)?;
        loop {
            if self.consume("==") {
                let rhs = self.parse_rel(sh)?;
                lhs = i64::from(lhs == rhs);
            } else if self.consume("!=") {
                let rhs = self.parse_rel(sh)?;
                lhs = i64::from(lhs != rhs);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_rel(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_shift(sh)?;
        loop {
            self.skip_ws();
            if self.consume("<=") {
                let rhs = self.parse_shift(sh)?;
                lhs = i64::from(lhs <= rhs);
            } else if self.consume(">=") {
                let rhs = self.parse_shift(sh)?;
                lhs = i64::from(lhs >= rhs);
            } else if self.starts_with("<") && !self.starts_with("<<") {
                self.pos += 1;
                let rhs = self.parse_shift(sh)?;
                lhs = i64::from(lhs < rhs);
            } else if self.starts_with(">") && !self.starts_with(">>") {
                self.pos += 1;
                let rhs = self.parse_shift(sh)?;
                lhs = i64::from(lhs > rhs);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_add(sh)?;
        loop {
            if self.consume("<<") {
                let rhs = self.parse_add(sh)?;
                lhs = lhs.wrapping_shl(rhs as u32);
            } else if self.consume(">>") {
                let rhs = self.parse_add(sh)?;
                lhs = lhs.wrapping_shr(rhs as u32);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_mul(sh)?;
        loop {
            self.skip_ws();
            if self.starts_with("+") && !self.starts_with("++") && !self.starts_with("+=") {
                self.pos += 1;
                lhs = lhs.wrapping_add(self.parse_mul(sh)?);
            } else if self.starts_with("-") && !self.starts_with("--") && !self.starts_with("-=") {
                self.pos += 1;
                lhs = lhs.wrapping_sub(self.parse_mul(sh)?);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let mut lhs = self.parse_pow(sh)?;
        loop {
            self.skip_ws();
            if self.starts_with("*") && !self.starts_with("**") && !self.starts_with("*=") {
                self.pos += 1;
                lhs = lhs.wrapping_mul(self.parse_pow(sh)?);
            } else if self.starts_with("/") && !self.starts_with("/=") {
                self.pos += 1;
                let rhs = self.parse_pow(sh)?;
                if self.active {
                    if rhs == 0 {
                        return Err("division by zero".to_string());
                    }
                    lhs = lhs.wrapping_div(rhs);
                }
            } else if self.starts_with("%") && !self.starts_with("%=") {
                self.pos += 1;
                let rhs = self.parse_pow(sh)?;
                if self.active {
                    if rhs == 0 {
                        return Err("division by zero".to_string());
                    }
                    lhs = lhs.wrapping_rem(rhs);
                }
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_pow(&mut self, sh: &mut Shell) -> Result<i64, String> {
        let base = self.parse_unary(sh)?;
        if self.consume("**") {
            let exp = self.parse_pow(sh)?;
            if !self.active {
                return Ok(0);
            }
            if exp < 0 {
                return Err("exponent less than 0".to_string());
            }
            Ok(base.wrapping_pow(exp as u32))
        } else {
            Ok(base)
        }
    }

    fn parse_unary(&mut self, sh: &mut Shell) -> Result<i64, String> {
        self.skip_ws();
        if self.consume("++") {
            let ident = self.try_ident().ok_or("expected variable after `++`")?;
            if !self.active {
                return Ok(0);
            }
            let cur = sh
                .get_var(&ident)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0)
                .wrapping_add(1);
            sh.set_var(&ident, cur.to_string())?;
            return Ok(cur);
        }
        if self.consume("--") {
            let ident = self.try_ident().ok_or("expected variable after `--`")?;
            if !self.active {
                return Ok(0);
            }
            let cur = sh
                .get_var(&ident)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0)
                .wrapping_sub(1);
            sh.set_var(&ident, cur.to_string())?;
            return Ok(cur);
        }
        if self.consume("+") {
            return self.parse_unary(sh);
        }
        if self.consume("-") {
            return Ok(self.parse_unary(sh)?.wrapping_neg());
        }
        if self.consume("~") {
            return Ok(!self.parse_unary(sh)?);
        }
        if self.consume("!") {
            return Ok(i64::from(self.parse_unary(sh)? == 0));
        }
        self.parse_primary(sh)
    }

    fn parse_primary(&mut self, sh: &mut Shell) -> Result<i64, String> {
        self.skip_ws();
        if self.consume("(") {
            let v = self.parse_comma(sh)?;
            if !self.consume(")") {
                return Err("missing `)` in arithmetic expression".to_string());
            }
            return Ok(v);
        }
        if let Some(b) = self.rest().as_bytes().first().copied()
            && b.is_ascii_digit()
        {
            let start = self.pos;
            while self.pos < self.src.len()
                && (self.src.as_bytes()[self.pos].is_ascii_alphanumeric()
                    || self.src.as_bytes()[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let lit = &self.src[start..self.pos];
            return parse_c_int(lit);
        }
        if let Some(ident) = self.try_ident() {
            if !self.active {
                self.skip_ws();
                let _ = self.consume("++") || self.consume("--");
                return Ok(0);
            }
            let cur = match sh.get_var(&ident) {
                Some(s) => {
                    let t = s.trim();
                    if t.is_empty() {
                        0
                    } else {
                        parse_c_int(t).unwrap_or(0)
                    }
                }
                None if sh.opts.nounset => return Err(format!("{ident}: unbound variable")),
                None => 0,
            };
            self.skip_ws();
            if self.consume("++") {
                sh.set_var(&ident, cur.wrapping_add(1).to_string())?;
            } else if self.consume("--") {
                sh.set_var(&ident, cur.wrapping_sub(1).to_string())?;
            }
            return Ok(cur);
        }
        Err(format!("unexpected token `{}`", self.rest()))
    }

    fn try_ident(&mut self) -> Option<String> {
        self.skip_ws();
        let bytes = self.src.as_bytes();
        if self.pos < bytes.len()
            && (bytes[self.pos].is_ascii_alphabetic() || bytes[self.pos] == b'_')
        {
            let start = self.pos;
            while self.pos < bytes.len()
                && (bytes[self.pos].is_ascii_alphanumeric() || bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
            Some(self.src[start..self.pos].to_string())
        } else {
            None
        }
    }
}

fn parse_c_int(s: &str) -> Result<i64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex literal `{s}`"))
    } else if s.len() > 1 && s.starts_with('0') && s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        i64::from_str_radix(&s[1..], 8).map_err(|_| format!("invalid octal literal `{s}`"))
    } else {
        s.parse::<i64>()
            .map_err(|_| format!("invalid integer `{s}`"))
    }
}

// ============================================================================
// Helper Functions (IFS, Globbing, Prefix/Suffix Strip, FDs, Escapes)
// ============================================================================

#[cfg(unix)]
fn restore_fds(saved: Vec<(i32, Option<i32>)>) {
    for (orig_fd, duped) in saved.into_iter().rev() {
        match duped {
            Some(d) => unsafe {
                dup2(d, orig_fd);
                close(d);
            },
            None => unsafe {
                close(orig_fd);
            },
        }
    }
}

#[cfg(not(unix))]
fn restore_fds(_saved: Vec<(i32, Option<i32>)>) {}

#[cfg(unix)]
fn create_mem_pipe(content: &str) -> Result<i32, String> {
    let mut fds = [0i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err("pipe failed".to_string());
    }
    let bytes = content.as_bytes();
    if bytes.len() <= 60_000 {
        let mut written = 0usize;
        while written < bytes.len() {
            let n = unsafe {
                write(
                    fds[1],
                    bytes[written..].as_ptr().cast(),
                    bytes.len() - written,
                )
            };
            if n <= 0 {
                break;
            }
            written += n as usize;
        }
        unsafe {
            close(fds[1]);
        }
        Ok(fds[0])
    } else {
        // Large here-doc: fork writer child to avoid pipe deadlock
        let pid = unsafe { fork() };
        if pid == 0 {
            unsafe {
                close(fds[0]);
            }
            let mut written = 0usize;
            while written < bytes.len() {
                let n = unsafe {
                    write(
                        fds[1],
                        bytes[written..].as_ptr().cast(),
                        bytes.len() - written,
                    )
                };
                if n <= 0 {
                    break;
                }
                written += n as usize;
            }
            unsafe {
                close(fds[1]);
                _exit(0);
            }
        }
        unsafe {
            close(fds[1]);
        }
        Ok(fds[0])
    }
}

fn split_ifs_segments(
    segs: &[(char, bool, bool)],
    ifs: &str,
    had_quotes: bool,
) -> Vec<Vec<(char, bool)>> {
    if ifs.is_empty() || !segs.iter().any(|&(_, q, split)| !q && split) {
        return vec![segs.iter().map(|&(c, q, _)| (c, q)).collect()];
    }
    let is_ifs = |c: char| ifs.contains(c);
    let is_ifs_ws = |c: char| matches!(c, ' ' | '\t' | '\n') && ifs.contains(c);
    let can_split = |s: (char, bool, bool)| !s.1 && s.2;

    let mut fields: Vec<Vec<(char, bool)>> = Vec::new();
    let mut cur: Vec<(char, bool)> = Vec::new();
    let mut i = 0usize;

    // Skip leading splittable IFS whitespace
    while i < segs.len() && can_split(segs[i]) && is_ifs_ws(segs[i].0) {
        i += 1;
    }

    while i < segs.len() {
        let seg = segs[i];
        if can_split(seg) && is_ifs(seg.0) {
            fields.push(std::mem::take(&mut cur));
            // Skip consecutive splittable IFS whitespace, plus at most one non-ws IFS delimiter
            while i < segs.len() && can_split(segs[i]) && is_ifs_ws(segs[i].0) {
                i += 1;
            }
            if i < segs.len() && can_split(segs[i]) && is_ifs(segs[i].0) && !is_ifs_ws(segs[i].0) {
                i += 1;
                while i < segs.len() && can_split(segs[i]) && is_ifs_ws(segs[i].0) {
                    i += 1;
                }
            }
        } else {
            cur.push((seg.0, seg.1));
            i += 1;
        }
    }
    if !cur.is_empty() || (fields.is_empty() && had_quotes) {
        fields.push(cur);
    }
    fields
}

fn expand_glob_segments(segs: &[(char, bool)]) -> Vec<String> {
    let raw: String = segs.iter().map(|(c, _)| *c).collect();
    let is_abs = raw.starts_with('/');
    let parts: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    let mut current: Vec<PathBuf> = if is_abs {
        vec![PathBuf::from("/")]
    } else {
        vec![PathBuf::new()]
    };

    for part in parts {
        let has_glob = part.contains('*') || part.contains('?') || part.contains('[');
        let mut next = Vec::new();
        for base in &current {
            if !has_glob {
                let cand = if base.as_os_str().is_empty() {
                    PathBuf::from(part)
                } else {
                    base.join(part)
                };
                if cand.exists() || fs::symlink_metadata(&cand).is_ok() {
                    next.push(cand);
                }
            } else {
                let read_target = if base.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    base.as_path()
                };
                if let Ok(rd) = fs::read_dir(read_target) {
                    for ent in rd.flatten() {
                        let Some(name) = ent.file_name().to_str().map(ToString::to_string) else {
                            continue;
                        };
                        if name.starts_with('.') && !part.starts_with('.') {
                            continue;
                        }
                        if glob_match(part, &name) {
                            let cand = if base.as_os_str().is_empty() {
                                PathBuf::from(&name)
                            } else {
                                base.join(&name)
                            };
                            next.push(cand);
                        }
                    }
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    let mut res: Vec<String> = current
        .into_iter()
        .map(|p| {
            let mut s = p.display().to_string();
            if raw.ends_with('/') && !s.ends_with('/') {
                s.push('/');
            }
            s
        })
        .collect();
    res.sort();
    res
}

fn strip_prefix_glob(val: &str, pat: &str, longest: bool) -> String {
    let indices: Vec<usize> = val
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(val.len()))
        .collect();
    if longest {
        for &idx in indices.iter().rev() {
            if glob_match(pat, &val[..idx]) {
                return val[idx..].to_string();
            }
        }
    } else {
        for &idx in &indices {
            if glob_match(pat, &val[..idx]) {
                return val[idx..].to_string();
            }
        }
    }
    val.to_string()
}

fn strip_suffix_glob(val: &str, pat: &str, longest: bool) -> String {
    let indices: Vec<usize> = val
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(val.len()))
        .collect();
    if longest {
        for &idx in &indices {
            if glob_match(pat, &val[idx..]) {
                return val[..idx].to_string();
            }
        }
    } else {
        for &idx in indices.iter().rev() {
            if glob_match(pat, &val[idx..]) {
                return val[..idx].to_string();
            }
        }
    }
    val.to_string()
}

fn trim_ifs_ws<'a>(s: &'a str, ifs: &str) -> &'a str {
    let is_ws = |c: char| matches!(c, ' ' | '\t' | '\n') && ifs.contains(c);
    s.trim_matches(is_ws)
}

fn split_read_fields(s: &str, ifs: &str, max_fields: usize) -> Vec<String> {
    if ifs.is_empty() {
        return vec![s.to_string()];
    }
    let is_ifs = |c: char| ifs.contains(c);
    let is_ws = |c: char| matches!(c, ' ' | '\t' | '\n') && ifs.contains(c);
    let mut out = Vec::new();
    let mut rest = s.trim_start_matches(is_ws);
    while out.len() + 1 < max_fields && !rest.is_empty() {
        if let Some(pos) = rest.find(is_ifs) {
            out.push(rest[..pos].to_string());
            rest = &rest[pos..];
            rest = rest.trim_start_matches(is_ws);
            if let Some(first) = rest.chars().next()
                && is_ifs(first)
                && !is_ws(first)
            {
                rest = &rest[first.len_utf8()..];
                rest = rest.trim_start_matches(is_ws);
            }
        } else {
            out.push(rest.to_string());
            rest = "";
            break;
        }
    }
    if !rest.is_empty() {
        out.push(rest.trim_end_matches(is_ws).to_string());
    }
    out
}

fn decode_echo_escapes(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('a') => out.push('\x07'),
                Some('b') => out.push('\x08'),
                Some('c') => return (out, true),
                Some('e') | Some('E') => out.push('\x1b'),
                Some('f') => out.push('\x0c'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('v') => out.push('\x0b'),
                Some('\\') => out.push('\\'),
                Some('0') => {
                    let mut val = 0u32;
                    for _ in 0..3 {
                        if let Some(d) = chars.clone().next().filter(|d| ('0'..='7').contains(d)) {
                            chars.next();
                            val = val * 8 + (d as u32 - '0' as u32);
                        } else {
                            break;
                        }
                    }
                    if let Some(ch) = char::from_u32(val) {
                        out.push(ch);
                    }
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    (out, false)
}

fn decode_ansi_c_quote(word: &str, i: &mut usize) -> String {
    let bytes = word.as_bytes();
    *i += 2; // skip $'
    let mut out = String::new();
    while *i < bytes.len() && bytes[*i] != b'\'' {
        if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
            *i += 1;
            match bytes[*i] {
                b'a' => out.push('\x07'),
                b'b' => out.push('\x08'),
                b'e' | b'E' => out.push('\x1b'),
                b'f' => out.push('\x0c'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'v' => out.push('\x0b'),
                b'\\' => out.push('\\'),
                b'\'' => out.push('\''),
                b'"' => out.push('"'),
                b'x' => {
                    let start = *i + 1;
                    let mut end = start;
                    while end < bytes.len() && end < start + 2 && bytes[end].is_ascii_hexdigit() {
                        end += 1;
                    }
                    if end > start
                        && let Ok(s) = std::str::from_utf8(&bytes[start..end])
                        && let Ok(v) = u8::from_str_radix(s, 16)
                    {
                        out.push(v as char);
                        *i = end - 1;
                    }
                }
                other => out.push(other as char),
            }
            *i += 1;
        } else {
            let ch = word[*i..].chars().next().unwrap();
            out.push(ch);
            *i += ch.len_utf8();
        }
    }
    if *i < bytes.len() {
        *i += 1;
    }
    out
}

fn parse_trap_sig(spec: &str) -> i32 {
    let up = spec.trim().to_ascii_uppercase();
    if up == "EXIT" || up == "0" {
        0
    } else {
        parse_signal_num(&up)
    }
}

fn is_executable(path: &Path) -> bool {
    let Ok(m) = fs::metadata(path) else {
        return false;
    };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (m.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

// ============================================================================
// Public Entry Point: `run_sh`
// ============================================================================

pub fn run_sh(args: &[String]) -> i64 {
    if args.first().map(String::as_str) == Some("--help") {
        let h = crate::toolbox_help::applet_help("sh");
        write_stdout_all(h.as_bytes());
        return 0;
    }

    let mut opts = ShellOpts::default();
    let mut cmd_string: Option<String> = None;
    let mut read_stdin = false;
    let mut force_interactive = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let a = &args[idx];
        if a == "--" {
            idx += 1;
            break;
        }
        if a == "-c" {
            idx += 1;
            if idx >= args.len() {
                let _ = writeln!(io::stderr(), "sh: -c: option requires an argument");
                return 2;
            }
            cmd_string = Some(args[idx].clone());
            idx += 1;
            break;
        }
        if a == "-o" || a == "+o" {
            let enable = a.starts_with('-');
            idx += 1;
            if idx < args.len() {
                match args[idx].as_str() {
                    "errexit" => opts.errexit = enable,
                    "nounset" => opts.nounset = enable,
                    "xtrace" => opts.xtrace = enable,
                    "verbose" => opts.verbose = enable,
                    "noexec" => opts.noexec = enable,
                    "noglob" => opts.noglob = enable,
                    "noclobber" => opts.noclobber = enable,
                    "allexport" => opts.allexport = enable,
                    "pipefail" => opts.pipefail = enable,
                    _ => {}
                }
                idx += 1;
                continue;
            }
        }
        if a.starts_with('-') && a.len() > 1 {
            let mut had_c = false;
            for c in a[1..].chars() {
                match c {
                    'e' => opts.errexit = true,
                    'u' => opts.nounset = true,
                    'x' => opts.xtrace = true,
                    'v' => opts.verbose = true,
                    'n' => opts.noexec = true,
                    'f' => opts.noglob = true,
                    'C' => opts.noclobber = true,
                    'a' => opts.allexport = true,
                    'i' => force_interactive = true,
                    's' => read_stdin = true,
                    'l' | 'h' => {}
                    'c' => had_c = true,
                    _ => {
                        let _ = writeln!(io::stderr(), "sh: invalid option `-{c}`");
                        return 2;
                    }
                }
            }
            idx += 1;
            if had_c {
                if idx >= args.len() {
                    let _ = writeln!(io::stderr(), "sh: -c: option requires an argument");
                    return 2;
                }
                cmd_string = Some(args[idx].clone());
                idx += 1;
                break;
            }
            continue;
        }
        break;
    }

    // 1. `sh -c COMMAND [arg0 [args...]]`
    if let Some(script) = cmd_string {
        let arg0 = args.get(idx).cloned().unwrap_or_else(|| "sh".to_string());
        let params = if idx + 1 < args.len() {
            args[idx + 1..].to_vec()
        } else {
            Vec::new()
        };
        let mut sh = Shell::new(arg0, params, opts);
        let code = sh.eval_string(&script);
        let final_code = match sh.flow {
            ControlFlow::Exit(c) => c,
            _ => code,
        };
        sh.run_exit_trap();
        return i64::from(final_code);
    }

    // 2. `sh SCRIPT [args...]`
    if !read_stdin && idx < args.len() {
        let script_path = &args[idx];
        let Ok(script) = fs::read_to_string(script_path) else {
            let _ = writeln!(io::stderr(), "sh: cannot open `{script_path}`");
            return 127;
        };
        let params = args[idx + 1..].to_vec();
        let mut sh = Shell::new(script_path.clone(), params, opts);
        let code = sh.eval_string(&script);
        let final_code = match sh.flow {
            ControlFlow::Exit(c) => c,
            _ => code,
        };
        sh.run_exit_trap();
        return i64::from(final_code);
    }

    // 3. Interactive TTY REPL (with readline!) or piped stdin script
    let is_tty = force_interactive || (io_isatty(0) != 0 && io_isatty(1) != 0);
    opts.interactive = is_tty;
    let params = if idx < args.len() {
        args[idx..].to_vec()
    } else {
        Vec::new()
    };
    let mut sh = Shell::new("sh".to_string(), params, opts);

    if !is_tty {
        let mut script = String::new();
        let _ = io::stdin().read_to_string(&mut script);
        let code = sh.eval_string(&script);
        let final_code = match sh.flow {
            ControlFlow::Exit(c) => c,
            _ => code,
        };
        sh.run_exit_trap();
        return i64::from(final_code);
    }

    #[cfg(unix)]
    unsafe {
        signal(2, sh_sigint_handler as *const () as usize);
    }

    let mut editor = LineEditor::new(sh.history_file_path());
    let mut pending = String::new();
    loop {
        SH_GOT_SIGINT.store(false, Ordering::SeqCst);
        let prompt = if pending.is_empty() {
            sh.render_prompt("PS1")
        } else {
            sh.render_prompt("PS2")
        };
        match editor.read_line(&prompt, &sh) {
            ReadLineResult::Line(line) => {
                if !pending.is_empty() {
                    pending.push('\n');
                }
                pending.push_str(&line);
                if pending.trim().is_empty() {
                    pending.clear();
                    continue;
                }
                if is_incomplete_input(&pending) {
                    continue;
                }
                let full_cmd = std::mem::take(&mut pending);
                editor.push_history(&full_cmd);
                sh.eval_string(&full_cmd);
                if let ControlFlow::Exit(code) = sh.flow {
                    sh.run_exit_trap();
                    return i64::from(code);
                }
                sh.flow = ControlFlow::None;
            }
            ReadLineResult::Interrupted => {
                pending.clear();
                sh.last_status = 130;
            }
            ReadLineResult::Eof => {
                if !pending.is_empty() {
                    let full_cmd = std::mem::take(&mut pending);
                    sh.eval_string(&full_cmd);
                }
                break;
            }
        }
    }
    sh.run_exit_trap();
    i64::from(sh.last_status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_out(script: &str) -> (i32, String) {
        let mut sh = Shell::new("sh".to_string(), vec![], ShellOpts::default());
        let out = sh.capture_command_subst(script).expect("subst");
        (sh.last_status, out)
    }

    #[test]
    fn posix_sh_variables_arith_control_flow_and_functions() {
        let (rc, out) = eval_out(
            r#"
            x=10
            y=$((x * 3 + 12 / 4))
            echo "y=$y"
            "#,
        );
        assert_eq!(rc, 0);
        assert_eq!(out, "y=33");

        let (rc, out) = eval_out(
            r#"
            sum=0
            for i in 1 2 3 4 5; do
                sum=$((sum + i))
            done
            if [ "$sum" -eq 15 ]; then
                echo "ok:$sum"
            else
                echo "bad"
            fi
            "#,
        );
        assert_eq!(rc, 0);
        assert_eq!(out, "ok:15");

        let (rc, out) = eval_out(
            r#"
            greet() {
                local who="$1"
                echo "hi ${who:-world} len=${#who}"
                return 0
            }
            who="outer"
            greet "tekbox"
            echo "after:$who"
            "#,
        );
        assert_eq!(rc, 0);
        assert_eq!(out, "hi tekbox len=6\nafter:outer");
    }

    #[test]
    fn posix_sh_param_expansion_case_heredoc_and_subshell() {
        let (rc, out) = eval_out(
            r#"
            p="/usr/local/bin/tekbox.tar.gz"
            echo "${p##*/} | ${p%.*} | ${p%%.*}"
            case "$p" in
                *.tar.gz) echo "tarball" ;;
                *) echo "other" ;;
            esac
            "#,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            out,
            "tekbox.tar.gz | /usr/local/bin/tekbox.tar | /usr/local/bin/tekbox\ntarball"
        );

        let (rc, out) = eval_out(
            r#"
            v=outer
            ( v=inner; echo "sub:$v" )
            echo "main:$v"
            "#,
        );
        assert_eq!(rc, 0);
        assert_eq!(out, "sub:inner\nmain:outer");

        let (rc, out) = eval_out(
            "name=world\nwhile IFS= read -r line; do echo \"L:$line\"; done <<EOF\nhello $name\nline2\nEOF\n",
        );
        assert_eq!(rc, 0);
        assert_eq!(out, "L:hello world\nL:line2");
    }

    #[test]
    fn expr_and_test_work() {
        assert_eq!(run_test(&["-n".into(), "abc".into()], false), 0);
        assert_eq!(
            run_test(&["5".into(), "-gt".into(), "3".into(), "]".into()], true),
            0
        );
        assert_eq!(
            eval_test_expr(&[
                "(".into(),
                "a".into(),
                "=".into(),
                "a".into(),
                ")".into(),
                "-a".into(),
                "2".into(),
                "-lt".into(),
                "10".into(),
            ]),
            Ok(true)
        );
        assert_eq!(
            expr_match_bre("foobar123", r"foo\([a-z]*\)").as_str(),
            "bar"
        );
    }

    #[test]
    fn readline_completion_and_history_search() {
        let sh = Shell::new("sh".to_string(), vec![], ShellOpts::default());
        let buf: Vec<char> = "tekb".chars().collect();
        let (start, tok) = extract_completion_token(&buf, buf.len());
        assert_eq!(start, 0);
        assert_eq!(tok, "tekb");

        let buf2: Vec<char> = "pi".chars().collect();
        let cands = compute_completions(&buf2, 0, "pi", &sh);
        assert!(cands.iter().any(|i| i == "ping"));

        let hist = vec![
            "ls -la".to_string(),
            "ping -c 3 1.1.1.1".to_string(),
            "ip addr".to_string(),
        ];
        assert_eq!(
            find_history_match(&hist, "ping", hist.len()),
            Some("ping -c 3 1.1.1.1".to_string())
        );
    }
}
