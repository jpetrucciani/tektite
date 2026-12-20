//! Zero-dependency cross-platform Terminal UI (TUI) engine for standalone static Tektite binaries:
//! - Cross-platform POSIX `termios` raw mode (Linux + macOS/BSD) + alternate screen + bracketed paste
//! - Async-signal-safe `SIGWINCH` live terminal resize detection (`"resize:<cols>:<rows>"`)
//! - Full event parser (`tui_poll_event`): arrows, Home/End/PgUp/PgDn/Ins/Del/Tab/Shift-Tab/Backspace/F1-F12,
//!   Ctrl-A..Z, Alt+<key>, UTF-8 scalars, SGR 1006 mouse (`down`/`up`/`drag`/`scroll_up`/`scroll_down`),
//!   and bracketed paste (`"paste:..."`)
//! - Zero-flicker DEC 2026 synchronized line-diff renderer (`tui_render_diff`)
//! - Terminal dimensions via `TIOCGWINSZ` (Linux + macOS/BSD)
//! - Unicode box drawing (`tui_box`), sparklines (`▁▂▃▄▅▆▇█`), progress bars, & live `/proc` telemetry

use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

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
#[repr(C)]
struct WinSize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

#[cfg(unix)]
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(unix)]
unsafe extern "C" {
    fn tcgetattr(fd: i32, termios_p: *mut core::ffi::c_void) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const core::ffi::c_void) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
}

#[cfg(unix)]
static ORIG_TERMIOS: OnceLock<Mutex<Option<Termios>>> = OnceLock::new();

#[cfg(unix)]
static RESIZE_PENDING: AtomicBool = AtomicBool::new(false);

static PREV_FRAME_LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
static INPUT_QUEUE: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

#[cfg(unix)]
extern "C" fn handle_sigwinch(_sig: i32) {
    RESIZE_PENDING.store(true, Ordering::SeqCst);
}

fn prev_frame_lines() -> &'static Mutex<Vec<String>> {
    PREV_FRAME_LINES.get_or_init(|| Mutex::new(Vec::new()))
}

fn input_queue() -> &'static Mutex<Vec<u8>> {
    INPUT_QUEUE.get_or_init(|| Mutex::new(Vec::new()))
}

fn reset_diff_cache() {
    if let Ok(mut prev) = prev_frame_lines().lock() {
        prev.clear();
    }
}

pub fn tui_enter() -> i64 {
    reset_diff_cache();
    if let Ok(mut q) = input_queue().lock() {
        q.clear();
    }
    #[cfg(unix)]
    {
        RESIZE_PENDING.store(false, Ordering::SeqCst);
        // Install async-signal-safe SIGWINCH handler (SIGWINCH = 28 on Linux and macOS).
        // SAFETY: `handle_sigwinch` only performs an atomic store.
        unsafe {
            let _ = signal(28, handle_sigwinch as *const () as usize);
        }

        // SAFETY: zero-initialized Termios filled by tcgetattr(0, ...).
        let mut orig: Termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd 0 is stdin.
        if unsafe { tcgetattr(0, (&mut orig as *mut Termios).cast()) } == 0 {
            if let Ok(mut slot) = ORIG_TERMIOS.get_or_init(|| Mutex::new(None)).lock() {
                *slot = Some(orig);
            }
            let mut raw = orig;
            #[cfg(target_os = "macos")]
            {
                // Disable ICANON (0x0100), ECHO (0x0008), ISIG (0x0080), IEXTEN (0x0400)
                raw.c_lflag &= !(0x0100 | 0x0008 | 0x0080 | 0x0400);
                // Disable IXON (0x0200), ICRNL (0x0100)
                raw.c_iflag &= !(0x0200 | 0x0100);
                raw.c_cc[16] = 0; // VMIN = 0
                raw.c_cc[17] = 0; // VTIME = 0
            }
            #[cfg(target_os = "linux")]
            {
                // Disable ICANON (0x0002), ECHO (0x0008), ISIG (0x0001), IEXTEN (0x8000)
                raw.c_lflag &= !(0x0002 | 0x0008 | 0x0001 | 0x8000);
                // Disable IXON (0x0400), ICRNL (0x0100)
                raw.c_iflag &= !(0x0400 | 0x0100);
                raw.c_cc[6] = 0; // VMIN = 0
                raw.c_cc[5] = 0; // VTIME = 0
            }
            #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
            {
                raw.c_lflag &= !(0x0002 | 0x0008 | 0x0001);
            }
            // SAFETY: applying raw termios on stdin with TCSANOW (0).
            unsafe {
                tcsetattr(0, 0, (&raw as *const Termios).cast());
            }
        }
    }
    // Enter alt screen, hide cursor, enable bracketed paste, clear screen & home cursor.
    let _ = io::stdout().write_all(b"\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[2J\x1b[H");
    let _ = io::stdout().flush();
    1
}

pub fn tui_leave() -> i64 {
    reset_diff_cache();
    // Disable SGR mouse tracking, bracketed paste, reset attrs, show cursor, leave alt screen.
    let _ = io::stdout()
        .write_all(b"\x1b[?1006l\x1b[?1002l\x1b[?1000l\x1b[?2004l\x1b[0m\x1b[?25h\x1b[?1049l");
    let _ = io::stdout().flush();
    #[cfg(unix)]
    if let Some(m) = ORIG_TERMIOS.get()
        && let Ok(mut slot) = m.lock()
        && let Some(orig) = slot.take()
    {
        // SAFETY: restoring previously saved termios.
        unsafe {
            tcsetattr(0, 0, (&orig as *const Termios).cast());
        }
    }
    0
}

/// Enable (`enable != 0`) or disable (`enable == 0`) SGR 1006 mouse press/release/drag/wheel events.
pub fn tui_enable_mouse(enable: i64) -> i64 {
    let seq: &[u8] = if enable != 0 {
        b"\x1b[?1000h\x1b[?1002h\x1b[?1006h"
    } else {
        b"\x1b[?1006l\x1b[?1002l\x1b[?1000l"
    };
    let _ = io::stdout().write_all(seq);
    let _ = io::stdout().flush();
    if enable != 0 { 1 } else { 0 }
}

/// Set the terminal window title via OSC 0 (`\x1b]0;<title>\x07`).
pub fn tui_set_title(title: &str) -> i64 {
    let clean: String = title
        .chars()
        .filter(|&c| c != '\x07' && c != '\x1b' && c != '\n' && c != '\r')
        .collect();
    let mut out = io::stdout().lock();
    let _ = write!(out, "\x1b]0;{clean}\x07");
    let _ = out.flush();
    1
}

pub fn tui_size() -> (i64, i64) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        const TIOCGWINSZ: u64 = 0x5413;
        #[cfg(target_os = "macos")]
        const TIOCGWINSZ: u64 = 0x4008_7468;

        let mut ws = WinSize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid WinSize pointer for TIOCGWINSZ on stdout (fd 1) or stdin (fd 0).
        if unsafe { ioctl(1, TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return (i64::from(ws.ws_col), i64::from(ws.ws_row));
        }
        if unsafe { ioctl(0, TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return (i64::from(ws.ws_col), i64::from(ws.ws_row));
        }
    }
    (80, 24)
}

pub fn tui_cols() -> i64 {
    tui_size().0
}

pub fn tui_rows() -> i64 {
    tui_size().1
}

#[cfg(unix)]
fn poll_stdin_readable(timeout_ms: i32) -> i32 {
    let mut pfd = PollFd {
        fd: 0,
        events: 1, // POLLIN
        revents: 0,
    };
    // SAFETY: valid PollFd array of length 1.
    unsafe { poll(&mut pfd, 1, timeout_ms) }
}

fn parse_sgr_mouse(seq: &[u8]) -> Option<(String, usize)> {
    // Format: ESC [ < Cb ; Cx ; Cy (M | m)
    if seq.len() < 6 || !seq.starts_with(b"\x1b[<") {
        return None;
    }
    let mut end = 3usize;
    while end < seq.len() {
        let b = seq[end];
        if b == b'M' || b == b'm' {
            let body = std::str::from_utf8(&seq[3..end]).ok()?;
            let mut parts = body.split(';');
            let cb: u32 = parts.next()?.parse().ok()?;
            let cx: u32 = parts.next()?.parse().ok()?;
            let cy: u32 = parts.next()?.parse().ok()?;
            if parts.next().is_some() {
                return None;
            }
            let consumed = end + 1;
            if (cb & 64) != 0 {
                let dir = if (cb & 1) == 0 {
                    "scroll_up"
                } else {
                    "scroll_down"
                };
                return Some((format!("mouse:{dir}:{cx}:{cy}"), consumed));
            }
            let btn = match cb & 3 {
                0 => "left",
                1 => "middle",
                2 => "right",
                _ => "other",
            };
            let action = if b == b'm' {
                "up"
            } else if (cb & 32) != 0 {
                "drag"
            } else {
                "down"
            };
            return Some((format!("mouse:{action}:{btn}:{cx}:{cy}"), consumed));
        }
        if !b.is_ascii_digit() && b != b';' {
            return None;
        }
        end += 1;
    }
    None
}

fn parse_csi_event(seq: &[u8]) -> Option<(String, usize)> {
    if seq.len() < 3 || seq[0] != 0x1b || seq[1] != b'[' {
        return None;
    }
    // Bracketed paste: ESC [ 2 0 0 ~ ... ESC [ 2 0 1 ~
    if seq.starts_with(b"\x1b[200~") {
        const END_MARKER: &[u8] = b"\x1b[201~";
        if let Some(pos) = seq[6..]
            .windows(END_MARKER.len())
            .position(|w| w == END_MARKER)
        {
            let text = String::from_utf8_lossy(&seq[6..6 + pos]);
            return Some((format!("paste:{text}"), 6 + pos + END_MARKER.len()));
        }
        return None;
    }
    // SGR 1006 Mouse
    if seq[2] == b'<' {
        return parse_sgr_mouse(seq);
    }
    // Find CSI final byte in 0x40..=0x7E
    let mut i = 2usize;
    while i < seq.len() {
        let b = seq[i];
        if (0x40..=0x7E).contains(&b) {
            let params = std::str::from_utf8(&seq[2..i]).unwrap_or("");
            let consumed = i + 1;
            let ev = match (params, b) {
                ("", b'A') => "up".to_string(),
                ("", b'B') => "down".to_string(),
                ("", b'C') => "right".to_string(),
                ("", b'D') => "left".to_string(),
                ("", b'H') => "home".to_string(),
                ("", b'F') => "end".to_string(),
                ("", b'Z') => "shift-tab".to_string(),
                ("1", b'~') | ("7", b'~') => "home".to_string(),
                ("2", b'~') => "insert".to_string(),
                ("3", b'~') => "delete".to_string(),
                ("4", b'~') | ("8", b'~') => "end".to_string(),
                ("5", b'~') => "pgup".to_string(),
                ("6", b'~') => "pgdn".to_string(),
                ("15", b'~') => "f5".to_string(),
                ("17", b'~') => "f6".to_string(),
                ("18", b'~') => "f7".to_string(),
                ("19", b'~') => "f8".to_string(),
                ("20", b'~') => "f9".to_string(),
                ("21", b'~') => "f10".to_string(),
                ("23", b'~') => "f11".to_string(),
                ("24", b'~') => "f12".to_string(),
                (p, dir @ (b'A' | b'B' | b'C' | b'D' | b'H' | b'F')) => {
                    let key = match dir {
                        b'A' => "up",
                        b'B' => "down",
                        b'C' => "right",
                        b'D' => "left",
                        b'H' => "home",
                        _ => "end",
                    };
                    let modifier = p.rsplit(';').next().unwrap_or("");
                    match modifier {
                        "2" => format!("shift-{key}"),
                        "3" => format!("alt-{key}"),
                        "5" => format!("ctrl-{key}"),
                        _ => key.to_string(),
                    }
                }
                _ => return Some((String::new(), consumed)),
            };
            return Some((ev, consumed));
        }
        i += 1;
    }
    None
}

/// Pure event parser over an input byte slice. Returns `(event_name, bytes_consumed)`.
/// If `seq` is empty, returns `("", 0)`.
#[must_use]
pub fn parse_input_event(seq: &[u8]) -> (String, usize) {
    if seq.is_empty() {
        return (String::new(), 0);
    }
    match seq[0] {
        0x1b => {
            if seq.len() == 1 {
                return ("esc".to_string(), 1);
            }
            if seq[1] == b'[' {
                if let Some(parsed) = parse_csi_event(seq) {
                    return parsed;
                }
                // Incomplete or malformed CSI sequence: consume ESC only if clearly not a prefix
                return ("esc".to_string(), 1);
            }
            if seq[1] == b'O' && seq.len() >= 3 {
                let ev = match seq[2] {
                    b'P' => "f1",
                    b'Q' => "f2",
                    b'R' => "f3",
                    b'S' => "f4",
                    b'H' => "home",
                    b'F' => "end",
                    b'A' => "up",
                    b'B' => "down",
                    b'C' => "right",
                    b'D' => "left",
                    _ => "",
                };
                return (ev.to_string(), 3);
            }
            // Alt + key
            match seq[1] {
                10 | 13 => ("alt-enter".to_string(), 2),
                127 | 8 => ("alt-backspace".to_string(), 2),
                b if (0x20..=0x7e).contains(&b) => (format!("alt-{}", b as char), 2),
                _ => ("esc".to_string(), 1),
            }
        }
        10 | 13 => ("enter".to_string(), 1),
        9 => ("tab".to_string(), 1),
        127 | 8 => ("backspace".to_string(), 1),
        b @ 1..=26 => {
            let ch = (b'a' + (b - 1)) as char;
            (format!("ctrl-{ch}"), 1)
        }
        0 => ("ctrl-space".to_string(), 1),
        b if b < 0x80 => ((b as char).to_string(), 1),
        _ => {
            // Decode UTF-8 scalar
            let max_len = seq.len().min(4);
            for len in 2..=max_len {
                if let Ok(s) = std::str::from_utf8(&seq[..len])
                    && let Some(ch) = s.chars().next()
                {
                    return (ch.to_string(), ch.len_utf8());
                }
            }
            (String::new(), 1)
        }
    }
}

/// Poll the terminal for the next rich event within `timeout_ms`:
/// - `"resize:<cols>:<rows>"` on `SIGWINCH`
/// - `"mouse:down:<btn>:<x>:<y>"`, `"mouse:up:..."`, `"mouse:drag:..."`, `"mouse:scroll_up:<x>:<y>"`, `"mouse:scroll_down:<x>:<y>"`
/// - `"paste:<text>"` on bracketed paste
/// - Keys: `"up"`, `"down"`, `"left"`, `"right"`, `"home"`, `"end"`, `"pgup"`, `"pgdn"`,
///   `"insert"`, `"delete"`, `"tab"`, `"shift-tab"`, `"enter"`, `"backspace"`, `"esc"`,
///   `"f1"`..`"f12"`, `"ctrl-a"`..`"ctrl-z"`, `"alt-<ch>"`, or UTF-8 character
/// - `""` on timeout
pub fn tui_poll_event(timeout_ms: i64) -> String {
    #[cfg(unix)]
    if RESIZE_PENDING.swap(false, Ordering::SeqCst) {
        reset_diff_cache();
        let (c, r) = tui_size();
        return format!("resize:{c}:{r}");
    }

    // Drain any buffered bytes first so multi-event bursts are never dropped.
    if let Ok(mut q) = input_queue().lock()
        && !q.is_empty()
    {
        let (ev, used) = parse_input_event(&q);
        if used > 0 {
            q.drain(..used);
            if !ev.is_empty() {
                return ev;
            }
        }
    }

    #[cfg(unix)]
    {
        let ready = poll_stdin_readable(timeout_ms.clamp(0, i64::from(i32::MAX)) as i32);
        if RESIZE_PENDING.swap(false, Ordering::SeqCst) {
            reset_diff_cache();
            let (c, r) = tui_size();
            return format!("resize:{c}:{r}");
        }
        if ready <= 0 {
            return String::new();
        }
    }
    #[cfg(not(unix))]
    let _ = timeout_ms;

    let mut chunk = [0u8; 256];
    let Ok(n) = io::stdin().read(&mut chunk) else {
        return String::new();
    };
    if n == 0 {
        return String::new();
    }

    if let Ok(mut q) = input_queue().lock() {
        q.extend_from_slice(&chunk[..n]);
        // If this is the start of a bracketed paste that hasn't terminated yet, keep reading briefly.
        #[cfg(unix)]
        if q.starts_with(b"\x1b[200~") {
            const END_MARKER: &[u8] = b"\x1b[201~";
            while q.len() < 65536 && !q[6..].windows(END_MARKER.len()).any(|w| w == END_MARKER) {
                if poll_stdin_readable(25) <= 0 {
                    break;
                }
                let mut more = [0u8; 512];
                match io::stdin().read(&mut more) {
                    Ok(m) if m > 0 => q.extend_from_slice(&more[..m]),
                    _ => break,
                }
            }
        }
        let (ev, used) = parse_input_event(&q);
        if used > 0 {
            q.drain(..used);
        }
        return ev;
    }
    String::new()
}

/// Backward-compatible key reader (filters out resize/mouse events and returns key names).
pub fn tui_read_key(timeout_ms: i64) -> String {
    let ev = tui_poll_event(timeout_ms);
    if ev.starts_with("resize:") || ev.starts_with("mouse:") {
        return String::new();
    }
    ev
}

pub fn tui_render(frame: &str) -> i64 {
    reset_diff_cache();
    let mut out = io::stdout().lock();
    let _ = out.write_all(b"\x1b[?2026h\x1b[H\x1b[2J");
    let _ = out.write_all(frame.as_bytes());
    let _ = out.write_all(b"\x1b[?2026l");
    let _ = out.flush();
    1
}

/// Compute minimal DEC 2026 synchronized ANSI diff bytes between `prev` and `next` screen lines.
#[must_use]
pub fn build_diff_ansi(prev: &[String], next: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(next.iter().map(|s| s.len() + 16).sum::<usize>().max(64));
    if prev.is_empty() {
        out.extend_from_slice(b"\x1b[?2026h\x1b[H");
        for (idx, line) in next.iter().enumerate() {
            if idx > 0 {
                out.push(b'\n');
            }
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\x1b[0m\x1b[K");
        }
        out.extend_from_slice(b"\x1b[J\x1b[?2026l");
        return out;
    }

    let max_rows = prev.len().max(next.len());
    let mut changed = false;
    for row in 0..max_rows {
        let old = prev.get(row).map(String::as_str);
        let new = next.get(row).map(String::as_str);
        if old == new {
            continue;
        }
        if !changed {
            out.extend_from_slice(b"\x1b[?2026h");
            changed = true;
        }
        let _ = write!(out, "\x1b[{};1H", row + 1);
        if let Some(line) = new {
            out.extend_from_slice(line.as_bytes());
        }
        out.extend_from_slice(b"\x1b[0m\x1b[K");
    }
    if changed {
        out.extend_from_slice(b"\x1b[?2026l");
    }
    out
}

/// Zero-flicker line-diffing renderer using DEC 2026 synchronized updates.
/// Returns the number of bytes written (`0` if the frame is identical to the previous frame).
pub fn tui_render_diff(frame: &str) -> i64 {
    let next_lines: Vec<String> = frame
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    let bytes = if let Ok(mut prev) = prev_frame_lines().lock() {
        let diff = build_diff_ansi(&prev, &next_lines);
        *prev = next_lines;
        diff
    } else {
        build_diff_ansi(&[], &next_lines)
    };
    if bytes.is_empty() {
        return 0;
    }
    let mut out = io::stdout().lock();
    let _ = out.write_all(&bytes);
    let _ = out.flush();
    bytes.len() as i64
}

/// Render a Unicode box (`╭─ Title ─╮ │ ... │ ╰───╯`) of width `width` around multiline `body`.
#[must_use]
pub fn tui_box(title: &str, body: &str, width: i64) -> String {
    let w = width.clamp(12, 240) as usize;
    let inner = w - 2;
    let mut out = String::with_capacity((body.len() + w * 4).max(256));
    let title_part = if title.is_empty() {
        String::new()
    } else {
        format!(" {title} ")
    };
    let title_chars = title_part.chars().count().min(inner);
    let dash_rem = inner.saturating_sub(title_chars);
    out.push('╭');
    out.push_str(&title_part.chars().take(inner).collect::<String>());
    for _ in 0..dash_rem {
        out.push('─');
    }
    out.push_str("╮\n");

    for line in body.lines() {
        out.push('│');
        let vis_len = strip_ansi_len(line);
        if vis_len <= inner {
            out.push_str(line);
            for _ in 0..(inner - vis_len) {
                out.push(' ');
            }
        } else {
            let truncated: String = line.chars().take(inner).collect();
            out.push_str(&truncated);
        }
        out.push_str("│\n");
    }
    out.push('╰');
    for _ in 0..inner {
        out.push('─');
    }
    out.push_str("╯\n");
    out
}

fn strip_ansi_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut in_esc = false;
    for c in s.chars() {
        if in_esc {
            if c.is_ascii_alphabetic() {
                in_esc = false;
            }
        } else if c == '\x1b' {
            in_esc = true;
        } else {
            len += 1;
        }
    }
    len
}

/// Render a Unicode sparkline (`▁▂▃▄▅▆▇█`) from comma-separated numeric values.
#[must_use]
pub fn tui_sparkline(csv_nums: &str) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let vals: Vec<f64> = csv_nums
        .split(',')
        .filter_map(|s| s.trim().parse::<f64>().ok())
        .collect();
    if vals.is_empty() {
        return String::new();
    }
    let min = vals.iter().copied().fold(f64::INFINITY, f64::min);
    let max = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = (max - min).max(1e-9);
    let mut out = String::with_capacity(vals.len() * 3);
    for v in vals {
        let idx = (((v - min) / span) * 7.0).round().clamp(0.0, 7.0) as usize;
        out.push(BARS[idx]);
    }
    out
}

/// Render a progress bar `[████████░░░░░░░░] 50%` for `pct` in `0..=100`.
#[must_use]
pub fn tui_bar(pct: i64, width: i64) -> String {
    let p = pct.clamp(0, 100) as usize;
    let w = width.clamp(4, 120) as usize;
    let filled = (p * w) / 100;
    let mut s = String::with_capacity(w * 3 + 10);
    s.push('[');
    for _ in 0..filled {
        s.push('█');
    }
    for _ in filled..w {
        s.push('░');
    }
    s.push_str(&format!("] {p:>3}%"));
    s
}

/// Return live host CPU/RAM/load/process telemetry formatted cleanly for `tektop` & MCP tools.
#[must_use]
pub fn tui_sys_telemetry() -> String {
    let nproc = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "0.00 0.00 0.00".to_string());
    let mem_txt = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for l in mem_txt.lines() {
        if let Some(rest) = l.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = l.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    let used_kb = total_kb.saturating_sub(avail_kb);
    let mem_pct = (used_kb * 100).checked_div(total_kb).unwrap_or(0) as i64;
    let host = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".to_string());
    let mem_bar = tui_bar(mem_pct, 24);
    let used_gb = used_kb as f64 / (1024.0 * 1024.0);
    let tot_gb = total_kb as f64 / (1024.0 * 1024.0);
    format!(
        "Host: {host}  |  CPUs: {nproc}  |  Load: {load}\nRAM:  {mem_bar}  ({used_gb:.1} GiB / {tot_gb:.1} GiB)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_box_sparkline_bar_and_telemetry_work() {
        let bx = tui_box("tektop", "line 1\nline 2", 24);
        assert!(bx.starts_with("╭ tektop "));
        assert!(bx.contains("│line 1"));
        assert!(bx.ends_with("╯\n"));
        assert_eq!(tui_sparkline("0,5,10"), "▁▅█");
        assert!(tui_bar(50, 10).contains("50%"));
        assert!(tui_sys_telemetry().contains("CPUs:"));
    }

    #[test]
    fn parse_keys_mouse_and_bracketed_paste() {
        assert_eq!(parse_input_event(b"\x1b[A"), ("up".to_string(), 3));
        assert_eq!(parse_input_event(b"\x1b[5~"), ("pgup".to_string(), 4));
        assert_eq!(parse_input_event(b"\x1b[6~"), ("pgdn".to_string(), 4));
        assert_eq!(parse_input_event(b"\x1b[3~"), ("delete".to_string(), 4));
        assert_eq!(parse_input_event(b"\x1b[Z"), ("shift-tab".to_string(), 3));
        assert_eq!(parse_input_event(b"\x1bOP"), ("f1".to_string(), 3));
        assert_eq!(parse_input_event(b"\x1b[24~"), ("f12".to_string(), 5));
        assert_eq!(
            parse_input_event(b"\x1b[1;5C"),
            ("ctrl-right".to_string(), 6)
        );
        assert_eq!(parse_input_event(b"\x03"), ("ctrl-c".to_string(), 1));
        assert_eq!(parse_input_event(b"\x15"), ("ctrl-u".to_string(), 1));
        assert_eq!(parse_input_event(b"\x7f"), ("backspace".to_string(), 1));
        assert_eq!(parse_input_event(b"\t"), ("tab".to_string(), 1));
        assert_eq!(parse_input_event(b"\x1bx"), ("alt-x".to_string(), 2));
        assert_eq!(parse_input_event("λ".as_bytes()), ("λ".to_string(), 2));
        // SGR 1006 mouse events
        assert_eq!(
            parse_input_event(b"\x1b[<0;12;5M"),
            ("mouse:down:left:12:5".to_string(), 10)
        );
        assert_eq!(
            parse_input_event(b"\x1b[<0;12;5m"),
            ("mouse:up:left:12:5".to_string(), 10)
        );
        assert_eq!(
            parse_input_event(b"\x1b[<64;10;3M"),
            ("mouse:scroll_up:10:3".to_string(), 11)
        );
        assert_eq!(
            parse_input_event(b"\x1b[<65;10;3M"),
            ("mouse:scroll_down:10:3".to_string(), 11)
        );
        // Bracketed paste
        assert_eq!(
            parse_input_event(b"\x1b[200~hello world\x1b[201~"),
            ("paste:hello world".to_string(), 23)
        );
    }

    #[test]
    fn diff_renderer_skips_unchanged_lines_and_wraps_sync_update() {
        let f1 = vec![
            "header".to_string(),
            "row 1".to_string(),
            "footer".to_string(),
        ];
        let full = build_diff_ansi(&[], &f1);
        let full_s = String::from_utf8(full).expect("utf8");
        assert!(full_s.starts_with("\x1b[?2026h\x1b[H"));
        assert!(full_s.ends_with("\x1b[J\x1b[?2026l"));

        // Identical frame emits zero bytes
        assert!(build_diff_ansi(&f1, &f1).is_empty());

        // Single changed row only redraws row 2
        let f2 = vec![
            "header".to_string(),
            "row 1 updated".to_string(),
            "footer".to_string(),
        ];
        let diff = String::from_utf8(build_diff_ansi(&f1, &f2)).expect("utf8");
        assert!(diff.starts_with("\x1b[?2026h"));
        assert!(diff.contains("\x1b[2;1Hrow 1 updated\x1b[0m\x1b[K"));
        assert!(!diff.contains("header"));
        assert!(!diff.contains("footer"));
        assert!(diff.ends_with("\x1b[?2026l"));
    }
}
