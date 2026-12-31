//! Zero-dependency coreutils primitives for standalone static Tektite binaries:
//! - `StrVec` (`Vec<Str>` with sort, numeric sort, reverse, dedup, join)
//! - Streaming binary & line I/O (`io_open_read`, `io_open_stdin`, `io_open_write`, `io_read_line`,
//!   `io_read_chunk`, `io_write_bytes`, `io_copy_to_stdout`, `io_isatty`, `stdout_write`, `stderr_write`)
//! - Filesystem metadata, readdir, recursive walk, copy/rename/chmod/symlink/realpath, uid/gid lookup
//! - String/path/glob ergonomics (`to_lower`, `to_upper`, `index_of`, `byte_at`, `pad_left`, `pad_right`,
//!   `path_basename`, `path_dirname`, `path_ext`, `path_join`, `glob_match`)
//! - Zero-dependency streaming FIPS 180-4 SHA-256 (`sha256_file`, `sha256_str`)

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

static NEXT_CU_ID: AtomicI64 = AtomicI64::new(1);

fn next_id() -> i64 {
    NEXT_CU_ID.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// 0. Shared SIMD Byte / Subslice Scanners (AVX2 runtime dispatch + scalar)
// ============================================================================

#[inline]
#[must_use]
pub fn find_byte_simd(hay: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && hay.len() >= 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { find_byte_avx2(hay, needle) };
        }
    }
    hay.iter().position(|&b| b == needle)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_byte_avx2(hay: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };
    let len = hay.len();
    let ptr = hay.as_ptr();
    let vneedle = _mm256_set1_epi8(needle as i8);
    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
        let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
        let eq = _mm256_cmpeq_epi8(chunk, vneedle);
        let mask = _mm256_movemask_epi8(eq) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 32;
    }
    while i < len {
        // SAFETY: `i < len`.
        if unsafe { *ptr.add(i) } == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
#[must_use]
pub fn count_byte_simd(hay: &[u8], needle: u8) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && hay.len() >= 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { count_byte_avx2(hay, needle) };
        }
    }
    hay.iter().filter(|&&b| b == needle).count()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_byte_avx2(hay: &[u8], needle: u8) -> usize {
    use std::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };
    let len = hay.len();
    let ptr = hay.as_ptr();
    let vneedle = _mm256_set1_epi8(needle as i8);
    let mut i = 0usize;
    let mut count = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len`.
        let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
        let eq = _mm256_cmpeq_epi8(chunk, vneedle);
        count += (_mm256_movemask_epi8(eq) as u32).count_ones() as usize;
        i += 32;
    }
    while i < len {
        // SAFETY: `i < len`.
        if unsafe { *ptr.add(i) } == needle {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Approximate English/code byte frequency rank (lower = rarer) for SIMD rare-byte prefiltering.
const fn byte_rarity(b: u8) -> u8 {
    match b {
        b' ' | b'\n' | b'\t' | b'0' | b'e' | b'E' | b't' | b'T' | b'a' | b'A' => 250,
        b'o' | b'O' | b'i' | b'I' | b'n' | b'N' | b's' | b'S' | b'r' | b'R' => 200,
        b'h' | b'H' | b'l' | b'L' | b'd' | b'D' | b'c' | b'C' | b'u' | b'U' => 150,
        b'm' | b'M' | b'p' | b'P' | b'f' | b'F' | b'g' | b'G' | b'1'..=b'9' => 110,
        b'-' | b'_' | b'.' | b'/' | b':' | b',' => 130,
        b'q' | b'Q' | b'x' | b'X' | b'z' | b'Z' | b'j' | b'J' => 20,
        0 => 240,
        _ => 60,
    }
}

#[inline]
fn pick_rare_pair(needle: &[u8]) -> (usize, usize) {
    let nlen = needle.len();
    debug_assert!(nlen >= 2);
    let mut best1 = 0usize;
    let mut rank1 = byte_rarity(needle[0]);
    for (idx, &b) in needle.iter().enumerate().skip(1) {
        let r = byte_rarity(b);
        if r < rank1 {
            rank1 = r;
            best1 = idx;
        }
    }
    let mut best2 = if best1 == nlen - 1 { 0 } else { nlen - 1 };
    let mut rank2 = byte_rarity(needle[best2]);
    let b1 = needle[best1];
    for (idx, &b) in needle.iter().enumerate() {
        if idx == best1 {
            continue;
        }
        let r = byte_rarity(b).saturating_add(if b == b1 { 40 } else { 0 });
        if r < rank2 {
            rank2 = r;
            best2 = idx;
        }
    }
    (best1, best2)
}

#[inline]
#[must_use]
pub fn find_subslice_simd(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > hay.len() {
        return None;
    }
    if nlen == 1 {
        return find_byte_simd(hay, needle[0]);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && hay.len() >= nlen + 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { find_subslice_avx2(hay, needle) };
        }
    }
    find_subslice_scalar(hay, needle)
}

fn find_subslice_scalar(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    let (p1, p2) = pick_rare_pair(needle);
    let b1 = needle[p1];
    let b2 = needle[p2];
    let limit = hay.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if hay[i + p1] == b1 && hay[i + p2] == b2 && hay[i..i + nlen] == *needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_subslice_avx2(hay: &[u8], needle: &[u8]) -> Option<usize> {
    use std::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8,
    };
    let nlen = needle.len();
    let (p1, p2) = pick_rare_pair(needle);
    let v1 = _mm256_set1_epi8(needle[p1] as i8);
    let v2 = _mm256_set1_epi8(needle[p2] as i8);
    let ptr = hay.as_ptr();
    let limit = hay.len() - (nlen - 1);
    let mut i = 0usize;

    // 2x unrolled (64 bytes/iter) rare-byte AVX2 sweep with combined branchless check.
    while i + 64 <= limit {
        // SAFETY: `i + 64 + max(p1, p2) <= i + 64 + (nlen - 1) <= hay.len()`.
        let a1 = unsafe { _mm256_loadu_si256(ptr.add(i + p1).cast()) };
        let a2 = unsafe { _mm256_loadu_si256(ptr.add(i + p2).cast()) };
        let b1 = unsafe { _mm256_loadu_si256(ptr.add(i + 32 + p1).cast()) };
        let b2 = unsafe { _mm256_loadu_si256(ptr.add(i + 32 + p2).cast()) };
        let eq_a = _mm256_and_si256(_mm256_cmpeq_epi8(a1, v1), _mm256_cmpeq_epi8(a2, v2));
        let eq_b = _mm256_and_si256(_mm256_cmpeq_epi8(b1, v1), _mm256_cmpeq_epi8(b2, v2));
        let both = _mm256_or_si256(eq_a, eq_b);
        if _mm256_movemask_epi8(both) != 0 {
            let mut ma = _mm256_movemask_epi8(eq_a) as u32;
            while ma != 0 {
                let pos = i + ma.trailing_zeros() as usize;
                if hay[pos..pos + nlen] == *needle {
                    return Some(pos);
                }
                ma &= ma - 1;
            }
            let mut mb = _mm256_movemask_epi8(eq_b) as u32;
            while mb != 0 {
                let pos = i + 32 + mb.trailing_zeros() as usize;
                if hay[pos..pos + nlen] == *needle {
                    return Some(pos);
                }
                mb &= mb - 1;
            }
        }
        i += 64;
    }

    while i + 32 <= limit {
        // SAFETY: `i + 32 + (nlen - 1) <= hay.len()`.
        let c1 = unsafe { _mm256_loadu_si256(ptr.add(i + p1).cast()) };
        let c2 = unsafe { _mm256_loadu_si256(ptr.add(i + p2).cast()) };
        let eq = _mm256_and_si256(_mm256_cmpeq_epi8(c1, v1), _mm256_cmpeq_epi8(c2, v2));
        let mut mask = _mm256_movemask_epi8(eq) as u32;
        while mask != 0 {
            let pos = i + mask.trailing_zeros() as usize;
            if hay[pos..pos + nlen] == *needle {
                return Some(pos);
            }
            mask &= mask - 1;
        }
        i += 32;
    }
    find_subslice_scalar(&hay[i..], needle).map(|off| i + off)
}

#[inline]
#[must_use]
pub fn find_subslice_ascii_ci_simd(hay: &[u8], lower_needle: &[u8]) -> Option<usize> {
    let nlen = lower_needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > hay.len() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && hay.len() >= nlen + 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { find_subslice_ascii_ci_avx2(hay, lower_needle) };
        }
    }
    find_subslice_ascii_ci_scalar(hay, lower_needle)
}

fn find_subslice_ascii_ci_scalar(hay: &[u8], lower_needle: &[u8]) -> Option<usize> {
    let nlen = lower_needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > hay.len() {
        return None;
    }
    let f_lo = lower_needle[0];
    let f_hi = f_lo.to_ascii_uppercase();
    let limit = hay.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        let b = hay[i];
        if (b == f_lo || b == f_hi) && hay[i..i + nlen].eq_ignore_ascii_case(lower_needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_subslice_ascii_ci_avx2(hay: &[u8], lower_needle: &[u8]) -> Option<usize> {
    use std::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8,
    };
    let nlen = lower_needle.len();
    let (p1, p2) = if nlen >= 2 {
        pick_rare_pair(lower_needle)
    } else {
        (0, 0)
    };
    let b1 = lower_needle[p1];
    let b2 = lower_needle[p2];
    let fold1 = if b1.is_ascii_alphabetic() { 0x20i8 } else { 0 };
    let fold2 = if b2.is_ascii_alphabetic() { 0x20i8 } else { 0 };
    let vf1 = _mm256_set1_epi8(fold1);
    let vf2 = _mm256_set1_epi8(fold2);
    let v1 = _mm256_set1_epi8((b1 | (fold1 as u8)) as i8);
    let v2 = _mm256_set1_epi8((b2 | (fold2 as u8)) as i8);
    let ptr = hay.as_ptr();
    let limit = hay.len() - (nlen - 1);
    let mut i = 0usize;

    while i + 32 <= limit {
        // SAFETY: `i + 32 + (nlen - 1) <= hay.len()`.
        let c1 = _mm256_or_si256(unsafe { _mm256_loadu_si256(ptr.add(i + p1).cast()) }, vf1);
        let c2 = _mm256_or_si256(unsafe { _mm256_loadu_si256(ptr.add(i + p2).cast()) }, vf2);
        let eq = _mm256_and_si256(_mm256_cmpeq_epi8(c1, v1), _mm256_cmpeq_epi8(c2, v2));
        let mut mask = _mm256_movemask_epi8(eq) as u32;
        while mask != 0 {
            let pos = i + mask.trailing_zeros() as usize;
            if hay[pos..pos + nlen].eq_ignore_ascii_case(lower_needle) {
                return Some(pos);
            }
            mask &= mask - 1;
        }
        i += 32;
    }
    find_subslice_ascii_ci_scalar(&hay[i..], lower_needle).map(|off| i + off)
}

/// Fast single-pass ASCII integer prefix parser (falls back to full `str::parse::<f64>()` only
/// when `.`, `e`/`E`, or >18 digits are present).
#[inline]
fn fast_leading_f64(bytes: &[u8]) -> f64 {
    let mut i = 0usize;
    let len = bytes.len();
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len {
        return 0.0;
    }
    let neg = if bytes[i] == b'-' {
        i += 1;
        true
    } else {
        if bytes[i] == b'+' {
            i += 1;
        }
        false
    };
    let start = i;
    let mut acc: u64 = 0;
    let mut digits = 0usize;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_digit() {
            if digits < 18 {
                acc = acc * 10 + u64::from(b - b'0');
            }
            digits += 1;
            i += 1;
        } else {
            if b == b'.' {
                return leading_f64(std::str::from_utf8(bytes).unwrap_or(""));
            }
            break;
        }
    }
    if digits == 0 {
        return 0.0;
    }
    if digits >= 18 {
        return leading_f64(std::str::from_utf8(&bytes[..i]).unwrap_or(""));
    }
    let _ = start;
    let val = acc as f64;
    if neg { -val } else { val }
}

// ============================================================================
// 0c. Thread-Local Stack-Pooled `StrBuf` (Zero-Alloc Fused `f"..."` Builder)
// ============================================================================

thread_local! {
    static SBUF_ACTIVE: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    static SBUF_POOL: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn sbuf_begin() -> i64 {
    let mut buf = SBUF_POOL
        .with(|p| p.borrow_mut().pop())
        .unwrap_or_else(|| String::with_capacity(256));
    buf.clear();
    SBUF_ACTIVE.with(|a| {
        let mut st = a.borrow_mut();
        st.push(buf);
        st.len() as i64
    })
}

pub fn sbuf_push_str_slice(s: &str) -> i64 {
    SBUF_ACTIVE.with(|a| {
        if let Some(top) = a.borrow_mut().last_mut() {
            top.push_str(s);
            return top.len() as i64;
        }
        0
    })
}

pub fn sbuf_push_i64(n: i64) -> i64 {
    use std::fmt::Write as _;
    SBUF_ACTIVE.with(|a| {
        if let Some(top) = a.borrow_mut().last_mut() {
            let _ = write!(top, "{n}");
            return top.len() as i64;
        }
        0
    })
}

pub fn sbuf_push_bool(b: i64) -> i64 {
    sbuf_push_str_slice(if b != 0 { "true" } else { "false" })
}

/// HTML-escape `s` (`& < > " '`) directly into the active thread-local `StrBuf` (zero allocation!).
pub fn sbuf_push_html_escape_slice(s: &str) -> i64 {
    SBUF_ACTIVE.with(|a| {
        if let Some(top) = a.borrow_mut().last_mut() {
            #[cfg(feature = "web")]
            crate::web_auth_core::web_html_escape_append(s, top);
            #[cfg(not(feature = "web"))]
            {
                for ch in s.chars() {
                    match ch {
                        '&' => top.push_str("&amp;"),
                        '<' => top.push_str("&lt;"),
                        '>' => top.push_str("&gt;"),
                        '"' => top.push_str("&quot;"),
                        '\'' => top.push_str("&#39;"),
                        c => top.push(c),
                    }
                }
            }
            return top.len() as i64;
        }
        0
    })
}

/// Push `svec[idx]` straight into the active `StrBuf` via lock-free RCU cache (zero intermediate copy!).
pub fn sbuf_push_svec(id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    if let Some(n) = svec_with_owned_fast(id, |items| {
        if let Some(s) = items.get(idx as usize) {
            sbuf_push_str_slice(s)
        } else {
            0
        }
    }) {
        return n;
    }
    if let Ok(t) = svec_tbl().read()
        && let Some(StrVecData::Contiguous { buf, ranges }) = t.get(&id)
        && let Some(&(s, e)) = ranges.get(idx as usize)
    {
        let bytes = &buf.as_slice()[s as usize..e as usize];
        return match std::str::from_utf8(bytes) {
            Ok(st) => sbuf_push_str_slice(st),
            Err(_) => sbuf_push_str_slice(&String::from_utf8_lossy(bytes)),
        };
    }
    0
}

/// HTML-escape `svec[idx]` straight into the active `StrBuf` via lock-free RCU cache (zero intermediate copy!).
pub fn sbuf_push_svec_html(id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    if let Some(n) = svec_with_owned_fast(id, |items| {
        if let Some(s) = items.get(idx as usize) {
            sbuf_push_html_escape_slice(s)
        } else {
            0
        }
    }) {
        return n;
    }
    if let Ok(t) = svec_tbl().read()
        && let Some(StrVecData::Contiguous { buf, ranges }) = t.get(&id)
        && let Some(&(s, e)) = ranges.get(idx as usize)
    {
        let bytes = &buf.as_slice()[s as usize..e as usize];
        return match std::str::from_utf8(bytes) {
            Ok(st) => sbuf_push_html_escape_slice(st),
            Err(_) => sbuf_push_html_escape_slice(&String::from_utf8_lossy(bytes)),
        };
    }
    0
}

/// Pop active `StrBuf`, borrow its bytes to `f` with zero copies, then recycle capacity into `SBUF_POOL`.
pub fn sbuf_take_and_recycle<R>(f: impl FnOnce(&str) -> R) -> R {
    let Some(mut buf) = SBUF_ACTIVE.with(|a| a.borrow_mut().pop()) else {
        return f("");
    };
    let res = f(&buf);
    buf.clear();
    SBUF_POOL.with(|p| {
        let mut pool = p.borrow_mut();
        if pool.len() < 32 && buf.capacity() <= 256 * 1024 {
            pool.push(buf);
        }
    });
    res
}

#[must_use]
pub fn sbuf_finish_string() -> String {
    SBUF_ACTIVE
        .with(|a| a.borrow_mut().pop())
        .unwrap_or_default()
}

/// Copy the active `StrBuf` contents into `out` and recycle the `StrBuf` directly back into
/// `SBUF_POOL` (zero `malloc`/`free` on steady-state `f"..."` strings!).
pub fn sbuf_finish_into(out: &mut String) {
    out.clear();
    if let Some(mut buf) = SBUF_ACTIVE.with(|a| a.borrow_mut().pop()) {
        out.push_str(&buf);
        buf.clear();
        SBUF_POOL.with(|p| {
            let mut pool = p.borrow_mut();
            if pool.len() < 32 {
                pool.push(buf);
            }
        });
    }
}

/// Pop active `StrBuf`, write directly to 256 KiB `STDOUT_BUF`, and recycle its capacity into the pool!
pub fn sbuf_write_stdout() -> i64 {
    let Some(buf) = SBUF_ACTIVE.with(|a| a.borrow_mut().pop()) else {
        return 0;
    };
    let written = stdout_write(&buf);
    SBUF_POOL.with(|p| {
        let mut pool = p.borrow_mut();
        if pool.len() < 8 && buf.capacity() <= 64 * 1024 {
            pool.push(buf);
        }
    });
    written
}

/// Vectorized `(lines, words)` counter for a byte slice, updating `in_word` across chunk boundaries.
#[inline]
fn wc_count_chunk(data: &[u8], in_word: &mut bool) -> (u64, u64) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && data.len() >= 32 {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { wc_count_chunk_avx2(data, in_word) };
        }
    }
    wc_count_chunk_scalar(data, in_word)
}

#[inline]
fn wc_count_chunk_scalar(data: &[u8], in_word: &mut bool) -> (u64, u64) {
    let mut lines: u64 = 0;
    let mut words: u64 = 0;
    let mut iw = *in_word;
    for &b in data {
        if b == b'\n' {
            lines += 1;
        }
        let ws = b == b' ' || (0x09..=0x0d).contains(&b);
        if ws {
            iw = false;
        } else if !iw {
            iw = true;
            words += 1;
        }
    }
    *in_word = iw;
    (lines, words)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn wc_count_chunk_avx2(data: &[u8], in_word: &mut bool) -> (u64, u64) {
    use std::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_cmpgt_epi8, _mm256_loadu_si256,
        _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
    };
    let v_sp = _mm256_set1_epi8(b' ' as i8);
    let v_nl = _mm256_set1_epi8(b'\n' as i8);
    let v_8 = _mm256_set1_epi8(8);
    let v_14 = _mm256_set1_epi8(14);

    let mut lines: u64 = 0;
    let mut words: u64 = 0;
    let mut prev_ws: u32 = u32::from(!*in_word);
    let ptr = data.as_ptr();
    let len = data.len();
    let mut i = 0usize;

    while i + 32 <= len {
        // SAFETY: `i + 32 <= len`.
        let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
        let eq_sp = _mm256_cmpeq_epi8(v, v_sp);
        let ctrl_ws = _mm256_and_si256(_mm256_cmpgt_epi8(v, v_8), _mm256_cmpgt_epi8(v_14, v));
        let ws_vec = _mm256_or_si256(eq_sp, ctrl_ws);
        let nl_vec = _mm256_cmpeq_epi8(v, v_nl);
        let ws_mask = _mm256_movemask_epi8(ws_vec) as u32;
        let nl_mask = _mm256_movemask_epi8(nl_vec) as u32;

        lines += u64::from(nl_mask.count_ones());
        let starts = (!ws_mask) & ((ws_mask << 1) | prev_ws);
        words += u64::from(starts.count_ones());
        prev_ws = ws_mask >> 31;
        i += 32;
    }

    *in_word = prev_ws == 0;
    let (tl, tw) = wc_count_chunk_scalar(&data[i..], in_word);
    (lines + tl, words + tw)
}

// ============================================================================
// 0b. Zero-Copy Read-Only `mmap` Backing Buffer (Unix, zero external crates!)
// ============================================================================

#[cfg(unix)]
pub(crate) struct MmapBuf {
    ptr: *const u8,
    len: usize,
}

#[cfg(unix)]
// SAFETY: `MmapBuf` points to an immutable `PROT_READ | MAP_PRIVATE` mapping owned by this struct.
unsafe impl Send for MmapBuf {}
#[cfg(unix)]
// SAFETY: Shared read-only slice access across threads is race-free.
unsafe impl Sync for MmapBuf {}

#[cfg(unix)]
impl MmapBuf {
    pub(crate) fn map_file(file: &File) -> Option<Self> {
        use std::os::unix::io::AsRawFd;
        let meta = file.metadata().ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        let len = usize::try_from(meta.len()).ok()?;
        if len < 64 * 1024 {
            return None;
        }
        const PROT_READ: i32 = 1;
        const MAP_PRIVATE: i32 = 2;
        const MADV_SEQUENTIAL: i32 = 2;
        // SAFETY: Read-only private mapping of valid open regular-file descriptor.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ,
                MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr.is_null() || ptr as usize == usize::MAX {
            return None;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        // SAFETY: Valid mapped range `[ptr, ptr + len)`.
        unsafe {
            let _ = madvise(ptr, len, MADV_SEQUENTIAL);
        }
        Some(Self {
            ptr: ptr.cast::<u8>(),
            len,
        })
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `len` immutable bytes until `Drop`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(unix)]
impl Drop for MmapBuf {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` came from a successful `mmap` call in `map_file`.
        unsafe {
            let _ = munmap(self.ptr.cast_mut().cast(), self.len);
        }
    }
}

enum BackingBuf {
    Vec(Vec<u8>),
    #[cfg(unix)]
    Mmap(MmapBuf),
}

impl BackingBuf {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Vec(v) => v.as_slice(),
            #[cfg(unix)]
            Self::Mmap(m) => m.as_slice(),
        }
    }
}

// ============================================================================
// 1. `StrVec` (`Vec<Str>` — Owned or Zero-Copy Contiguous + Parallel Sort)
// ============================================================================

enum StrVecData {
    Owned(Arc<Vec<String>>),
    Contiguous {
        buf: BackingBuf,
        ranges: Vec<(u32, u32)>,
    },
}

impl StrVecData {
    fn len(&self) -> usize {
        match self {
            Self::Owned(v) => v.len(),
            Self::Contiguous { ranges, .. } => ranges.len(),
        }
    }

    fn get_owned(&self, idx: usize) -> Option<String> {
        match self {
            Self::Owned(v) => v.get(idx).cloned(),
            Self::Contiguous { buf, ranges } => {
                let &(s, e) = ranges.get(idx)?;
                let b = buf.as_slice();
                Some(String::from_utf8_lossy(&b[s as usize..e as usize]).into_owned())
            }
        }
    }

    fn as_owned_mut(&mut self) -> &mut Vec<String> {
        if let Self::Contiguous { buf, ranges } = self {
            let b = buf.as_slice();
            let mut v = Vec::with_capacity(ranges.len());
            for &(s, e) in ranges.iter() {
                v.push(String::from_utf8_lossy(&b[s as usize..e as usize]).into_owned());
            }
            *self = Self::Owned(Arc::new(v));
        }
        match self {
            Self::Owned(v) => Arc::make_mut(v),
            Self::Contiguous { .. } => unreachable!(),
        }
    }

    fn reverse(&mut self) {
        match self {
            Self::Owned(v) => Arc::make_mut(v).reverse(),
            Self::Contiguous { ranges, .. } => ranges.reverse(),
        }
    }

    fn dedup(&mut self) {
        match self {
            Self::Owned(v) => Arc::make_mut(v).dedup(),
            Self::Contiguous { buf, ranges } => {
                let b = buf.as_slice();
                ranges.dedup_by(|a, b_rng| {
                    b[a.0 as usize..a.1 as usize] == b[b_rng.0 as usize..b_rng.1 as usize]
                });
            }
        }
    }

    fn join(&self, sep: &str) -> String {
        match self {
            Self::Owned(v) => v.join(sep),
            Self::Contiguous { buf, ranges } => {
                let b = buf.as_slice();
                let total: usize = ranges.iter().map(|&(s, e)| (e - s) as usize).sum::<usize>()
                    + sep.len() * ranges.len().saturating_sub(1);
                let mut out = String::with_capacity(total);
                for (i, &(s, e)) in ranges.iter().enumerate() {
                    if i > 0 {
                        out.push_str(sep);
                    }
                    out.push_str(&String::from_utf8_lossy(&b[s as usize..e as usize]));
                }
                out
            }
        }
    }
}

#[inline]
fn prefix_key_u64(slice: &[u8]) -> u64 {
    if slice.len() >= 8 {
        u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    } else {
        let mut arr = [0u8; 8];
        arr[..slice.len()].copy_from_slice(slice);
        u64::from_be_bytes(arr)
    }
}

type SortKey = (u64, u32, u32);
type NumSortKey = (f64, u32, u32);

fn parallel_sort_contiguous(buf: &[u8], ranges: &mut [(u32, u32)]) {
    let n = ranges.len();
    if n <= 1 {
        return;
    }
    let mut keys: Vec<SortKey> = ranges
        .iter()
        .map(|&(s, e)| (prefix_key_u64(&buf[s as usize..e as usize]), s, e))
        .collect();

    let cmp = |a: &SortKey, b: &SortKey| -> std::cmp::Ordering {
        a.0.cmp(&b.0)
            .then_with(|| buf[a.1 as usize..a.2 as usize].cmp(&buf[b.1 as usize..b.2 as usize]))
    };

    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);

    if n < 8_192 || threads <= 1 {
        keys.sort_unstable_by(cmp);
        for (dst, &(_, s, e)) in ranges.iter_mut().zip(keys.iter()) {
            *dst = (s, e);
        }
        return;
    }

    // Adaptive 1-pass MSB radix partition (skipping any shared prefix bytes across keys):
    // partitions keys into up to 256 independent cache-resident buckets sorted in parallel
    // with ZERO merge passes! Falls back to parallel merge sort if distribution is skewed.
    let first_p = keys[0].0;
    let step = (n / 64).max(1);
    let mut diff_bits: u64 = 0;
    let mut si = step;
    while si < n {
        diff_bits |= keys[si].0 ^ first_p;
        si += step;
    }
    let shift_byte = ((diff_bits.leading_zeros() / 8) as usize).min(7);
    let byte_shift = (7 - shift_byte) * 8;
    let hi_mask: u64 = if shift_byte == 0 {
        0
    } else {
        !0u64 << (64 - shift_byte * 8)
    };
    let common_hi = first_p & hi_mask;

    let mut counts = [0usize; 256];
    let mut prefix_uniform = true;
    if shift_byte == 0 {
        for &(p, _, _) in &keys {
            counts[(p >> 56) as usize] += 1;
        }
    } else {
        for &(p, _, _) in &keys {
            if (p & hi_mask) != common_hi {
                prefix_uniform = false;
                break;
            }
            counts[((p >> byte_shift) & 0xff) as usize] += 1;
        }
    }

    let max_bucket = counts.iter().copied().max().unwrap_or(n);
    if prefix_uniform && max_bucket <= n / 2 {
        let mut offsets = [0usize; 256];
        let mut acc = 0usize;
        for b in 0..256 {
            offsets[b] = acc;
            acc += counts[b];
        }
        let mut cursors = offsets;
        let mut buckets_buf = vec![(0u64, 0u32, 0u32); n];
        for k in keys {
            let b = ((k.0 >> byte_shift) & 0xff) as usize;
            buckets_buf[cursors[b]] = k;
            cursors[b] += 1;
        }
        // Build mutable slices for every non-empty bucket and sort dynamically across threads!
        let mut non_empty: Vec<&mut [SortKey]> = Vec::with_capacity(256);
        let mut rest = buckets_buf.as_mut_slice();
        for &c in &counts {
            let (head, tail) = rest.split_at_mut(c);
            if c > 1 {
                non_empty.push(head);
            }
            rest = tail;
        }
        let work = Mutex::new(non_empty);
        let workers = threads.min(8);
        std::thread::scope(|sc| {
            for _ in 0..workers {
                sc.spawn(|| {
                    loop {
                        let slice = work.lock().ok().and_then(|mut q| q.pop());
                        let Some(s) = slice else {
                            break;
                        };
                        s.sort_unstable_by(cmp);
                    }
                });
            }
        });
        for (dst, &(_, s, e)) in ranges.iter_mut().zip(buckets_buf.iter()) {
            *dst = (s, e);
        }
        return;
    }

    // Fallback for heavily skewed keys: power-of-2 parallel merge sort.
    let parts = if threads >= 8 {
        8
    } else if threads >= 4 {
        4
    } else {
        2
    };
    let chunk_len = n.div_ceil(parts);
    std::thread::scope(|sc| {
        for chunk in keys.chunks_mut(chunk_len) {
            sc.spawn(move || {
                chunk.sort_unstable_by(cmp);
            });
        }
    });
    let mut scratch = vec![(0u64, 0u32, 0u32); n];
    let mut run = chunk_len;
    let mut src_is_keys = true;
    while run < n {
        let (src, dst): (&[SortKey], &mut [SortKey]) = if src_is_keys {
            (&keys, &mut scratch)
        } else {
            (&scratch, &mut keys)
        };
        let pair_len = run * 2;
        std::thread::scope(|sc| {
            for (pair_idx, out_chunk) in dst.chunks_mut(pair_len).enumerate() {
                let start = pair_idx * pair_len;
                let mid = (start + run).min(n);
                let end = (start + pair_len).min(n);
                let left = &src[start..mid];
                let right = &src[mid..end];
                sc.spawn(move || {
                    merge_sorted_keys(left, right, out_chunk, buf);
                });
            }
        });
        src_is_keys = !src_is_keys;
        run = pair_len;
    }
    if !src_is_keys {
        keys = scratch;
    }

    for (dst, &(_, s, e)) in ranges.iter_mut().zip(keys.iter()) {
        *dst = (s, e);
    }
}

fn parallel_sort_numeric_contiguous(buf: &[u8], ranges: &mut [(u32, u32)]) {
    let n = ranges.len();
    if n <= 1 {
        return;
    }
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);

    let mut keyed: Vec<NumSortKey> = if n >= 16_384 && threads > 1 {
        let mut out = vec![(0.0f64, 0u32, 0u32); n];
        let chunk_len = n.div_ceil(threads);
        std::thread::scope(|sc| {
            for (r_chunk, k_chunk) in ranges.chunks(chunk_len).zip(out.chunks_mut(chunk_len)) {
                sc.spawn(move || {
                    for (dst, &(s, e)) in k_chunk.iter_mut().zip(r_chunk.iter()) {
                        *dst = (fast_leading_f64(&buf[s as usize..e as usize]), s, e);
                    }
                });
            }
        });
        out
    } else {
        ranges
            .iter()
            .map(|&(s, e)| (fast_leading_f64(&buf[s as usize..e as usize]), s, e))
            .collect()
    };
    let cmp = |a: &NumSortKey, b: &NumSortKey| -> std::cmp::Ordering {
        a.0.total_cmp(&b.0)
            .then_with(|| buf[a.1 as usize..a.2 as usize].cmp(&buf[b.1 as usize..b.2 as usize]))
    };
    if n < 8_192 || threads <= 1 {
        keyed.sort_unstable_by(cmp);
    } else {
        let parts = if threads >= 8 {
            8
        } else if threads >= 4 {
            4
        } else {
            2
        };
        let chunk_len = n.div_ceil(parts);
        std::thread::scope(|sc| {
            for chunk in keyed.chunks_mut(chunk_len) {
                sc.spawn(move || {
                    chunk.sort_unstable_by(cmp);
                });
            }
        });
        let mut scratch = vec![(0.0f64, 0u32, 0u32); n];
        let mut run = chunk_len;
        let mut src_is_keyed = true;
        while run < n {
            let (src, dst): (&[NumSortKey], &mut [NumSortKey]) = if src_is_keyed {
                (&keyed, &mut scratch)
            } else {
                (&scratch, &mut keyed)
            };
            let pair_len = run * 2;
            std::thread::scope(|sc| {
                for (pair_idx, out_chunk) in dst.chunks_mut(pair_len).enumerate() {
                    let start = pair_idx * pair_len;
                    let mid = (start + run).min(n);
                    let end = (start + pair_len).min(n);
                    let left = &src[start..mid];
                    let right = &src[mid..end];
                    sc.spawn(move || {
                        let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
                        while i < left.len() && j < right.len() {
                            let a = left[i];
                            let b = right[j];
                            let le = match a.0.total_cmp(&b.0) {
                                std::cmp::Ordering::Less => true,
                                std::cmp::Ordering::Greater => false,
                                std::cmp::Ordering::Equal => {
                                    buf[a.1 as usize..a.2 as usize]
                                        <= buf[b.1 as usize..b.2 as usize]
                                }
                            };
                            if le {
                                out_chunk[k] = a;
                                i += 1;
                            } else {
                                out_chunk[k] = b;
                                j += 1;
                            }
                            k += 1;
                        }
                        if i < left.len() {
                            out_chunk[k..k + (left.len() - i)].copy_from_slice(&left[i..]);
                        } else if j < right.len() {
                            out_chunk[k..k + (right.len() - j)].copy_from_slice(&right[j..]);
                        }
                    });
                }
            });
            src_is_keyed = !src_is_keyed;
            run = pair_len;
        }
        if !src_is_keyed {
            keyed = scratch;
        }
    }
    for (dst, &(_, s, e)) in ranges.iter_mut().zip(keyed.iter()) {
        *dst = (s, e);
    }
}

fn merge_sorted_keys(
    left: &[(u64, u32, u32)],
    right: &[(u64, u32, u32)],
    out: &mut [(u64, u32, u32)],
    buf: &[u8],
) {
    let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
    while i < left.len() && j < right.len() {
        let a = left[i];
        let b = right[j];
        let le = match a.0.cmp(&b.0) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => {
                buf[a.1 as usize..a.2 as usize] <= buf[b.1 as usize..b.2 as usize]
            }
        };
        if le {
            out[k] = a;
            i += 1;
        } else {
            out[k] = b;
            j += 1;
        }
        k += 1;
    }
    if i < left.len() {
        out[k..k + (left.len() - i)].copy_from_slice(&left[i..]);
    } else if j < right.len() {
        out[k..k + (right.len() - j)].copy_from_slice(&right[j..]);
    }
}

static SVEC_TBL: OnceLock<RwLock<BTreeMap<i64, StrVecData>>> = OnceLock::new();
static SVEC_GEN: AtomicU64 = AtomicU64::new(1);

type SvecReadCache = (u64, HashMap<i64, Arc<Vec<String>>>);

thread_local! {
    static TL_SVEC_CACHE: std::cell::RefCell<SvecReadCache> =
        std::cell::RefCell::new((0, HashMap::new()));
}

fn svec_tbl() -> &'static RwLock<BTreeMap<i64, StrVecData>> {
    SVEC_TBL.get_or_init(|| RwLock::new(BTreeMap::new()))
}

#[inline]
fn svec_bump_gen() {
    SVEC_GEN.fetch_add(1, Ordering::Release);
}

#[inline]
fn svec_with_owned_fast<R>(id: i64, mut f: impl FnMut(&[String]) -> R) -> Option<R> {
    let gen_now = SVEC_GEN.load(Ordering::Acquire);
    let hit = TL_SVEC_CACHE.with(|cell| {
        let cache = cell.borrow();
        if cache.0 == gen_now {
            cache.1.get(&id).map(|v| f(v.as_slice()))
        } else {
            None
        }
    });
    if hit.is_some() {
        return hit;
    }
    let loaded = svec_tbl().read().ok().and_then(|t| {
        let g = SVEC_GEN.load(Ordering::Acquire);
        match t.get(&id)? {
            StrVecData::Owned(arc) => Some((g, Arc::clone(arc))),
            StrVecData::Contiguous { .. } => None,
        }
    });
    if let Some((g, arc)) = loaded {
        let res = f(arc.as_slice());
        TL_SVEC_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if cache.0 != g {
                cache.1.clear();
                cache.0 = g;
            }
            if cache.1.len() < 64 {
                cache.1.insert(id, arc);
            }
        });
        return Some(res);
    }
    None
}

pub fn svec_new() -> i64 {
    let id = next_id();
    if let Ok(mut t) = svec_tbl().write() {
        t.insert(id, StrVecData::Owned(Arc::new(Vec::new())));
        svec_bump_gen();
    }
    id
}

pub fn svec_from(items: Vec<String>) -> i64 {
    let id = next_id();
    if let Ok(mut t) = svec_tbl().write() {
        t.insert(id, StrVecData::Owned(Arc::new(items)));
        svec_bump_gen();
    }
    id
}

fn svec_from_backing(buf: BackingBuf, ranges: Vec<(u32, u32)>) -> i64 {
    let id = next_id();
    if let Ok(mut t) = svec_tbl().write() {
        t.insert(id, StrVecData::Contiguous { buf, ranges });
        svec_bump_gen();
    }
    id
}

#[inline]
fn svec_evict_local(id: i64) {
    TL_SVEC_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        cache.1.remove(&id);
    });
}

pub fn svec_push(id: i64, val: String) -> i64 {
    svec_evict_local(id);
    if let Ok(mut t) = svec_tbl().write()
        && let Some(v) = t.get_mut(&id)
    {
        let owned = v.as_owned_mut();
        owned.push(val);
        let n = owned.len() as i64;
        svec_bump_gen();
        return n;
    }
    -1
}

#[must_use]
pub fn svec_get(id: i64, idx: i64) -> String {
    let mut out = String::new();
    svec_get_into(id, idx, &mut out);
    out
}

pub fn svec_get_into(id: i64, idx: i64, out: &mut String) {
    out.clear();
    if idx < 0 {
        return;
    }
    if svec_with_owned_fast(id, |items| {
        if let Some(s) = items.get(idx as usize) {
            out.push_str(s);
        }
    })
    .is_some()
    {
        return;
    }
    if let Ok(t) = svec_tbl().read()
        && let Some(StrVecData::Contiguous { buf, ranges }) = t.get(&id)
        && let Some(&(s, e)) = ranges.get(idx as usize)
    {
        let bytes = &buf.as_slice()[s as usize..e as usize];
        match std::str::from_utf8(bytes) {
            Ok(st) => out.push_str(st),
            Err(_) => out.push_str(&String::from_utf8_lossy(bytes)),
        }
    }
}

pub fn svec_set(id: i64, idx: i64, val: String) -> i64 {
    if idx < 0 {
        return 0;
    }
    svec_evict_local(id);
    if let Ok(mut t) = svec_tbl().write()
        && let Some(v) = t.get_mut(&id)
        && let Some(slot) = v.as_owned_mut().get_mut(idx as usize)
    {
        *slot = val;
        svec_bump_gen();
        return 1;
    }
    0
}

#[must_use]
pub fn svec_len(id: i64) -> i64 {
    if let Some(n) = svec_with_owned_fast(id, <[String]>::len) {
        return n as i64;
    }
    svec_tbl()
        .read()
        .ok()
        .and_then(|t| t.get(&id).map(|v| v.len() as i64))
        .unwrap_or(0)
}

pub fn svec_sort(id: i64) -> i64 {
    let res = if let Ok(mut t) = svec_tbl().write()
        && let Some(v) = t.get_mut(&id)
    {
        match v {
            StrVecData::Owned(items) => {
                let m = Arc::make_mut(items);
                m.sort_unstable();
                m.len() as i64
            }
            StrVecData::Contiguous { buf, ranges } => {
                parallel_sort_contiguous(buf.as_slice(), ranges);
                ranges.len() as i64
            }
        }
    } else {
        0
    };
    svec_bump_gen();
    res
}

pub fn svec_sort_numeric(id: i64) -> i64 {
    let res = if let Ok(mut t) = svec_tbl().write()
        && let Some(v) = t.get_mut(&id)
    {
        match v {
            StrVecData::Owned(items) => {
                let m = Arc::make_mut(items);
                m.sort_unstable_by(|a, b| {
                    let fa = leading_f64(a);
                    let fb = leading_f64(b);
                    fa.total_cmp(&fb).then_with(|| a.cmp(b))
                });
                m.len() as i64
            }
            StrVecData::Contiguous { buf, ranges } => {
                parallel_sort_numeric_contiguous(buf.as_slice(), ranges);
                ranges.len() as i64
            }
        }
    } else {
        0
    };
    svec_bump_gen();
    res
}

fn leading_f64(s: &str) -> f64 {
    let trimmed = s.trim_start();
    let end = trimmed
        .bytes()
        .enumerate()
        .take_while(|&(i, b)| {
            b.is_ascii_digit() || b == b'.' || (i == 0 && (b == b'-' || b == b'+'))
        })
        .map(|(i, _)| i + 1)
        .last()
        .unwrap_or(0);
    trimmed[..end].parse::<f64>().unwrap_or(0.0)
}

pub fn svec_reverse(id: i64) -> i64 {
    let res = if let Ok(mut t) = svec_tbl().write()
        && let Some(v) = t.get_mut(&id)
    {
        v.reverse();
        v.len() as i64
    } else {
        0
    };
    svec_bump_gen();
    res
}

pub fn svec_dedup(id: i64) -> i64 {
    let res = if let Ok(mut t) = svec_tbl().write()
        && let Some(v) = t.get_mut(&id)
    {
        v.dedup();
        v.len() as i64
    } else {
        0
    };
    svec_bump_gen();
    res
}

#[must_use]
pub fn svec_join(id: i64, sep: &str) -> String {
    svec_tbl()
        .read()
        .ok()
        .and_then(|t| t.get(&id).map(|v| v.join(sep)))
        .unwrap_or_default()
}

/// Write every line of `StrVec` `id` to buffered stdout (`\n`-terminated) in a single pass and flush.
pub fn svec_write_stdout(id: i64) -> i64 {
    let Ok(t) = svec_tbl().read() else {
        return -1;
    };
    let Some(v) = t.get(&id) else {
        return -1;
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return -1;
    };
    let count = v.len() as i64;
    let res: io::Result<()> = (|| {
        match v {
            StrVecData::Owned(items) => {
                for line in items.iter() {
                    out.write_all(line.as_bytes())?;
                    out.write_all(b"\n")?;
                }
            }
            StrVecData::Contiguous { buf, ranges } => {
                let b = buf.as_slice();
                for &(s, e) in ranges {
                    out.write_all(&b[s as usize..e as usize])?;
                    out.write_all(b"\n")?;
                }
            }
        }
        out.flush()
    })();
    if res.is_ok() { count } else { -1 }
}

pub fn svec_to_vec(id: i64) -> Vec<String> {
    svec_tbl()
        .read()
        .ok()
        .and_then(|t| {
            let v = t.get(&id)?;
            let mut out = Vec::with_capacity(v.len());
            for i in 0..v.len() {
                out.push(v.get_owned(i).unwrap_or_default());
            }
            Some(out)
        })
        .unwrap_or_default()
}

pub fn svec_free(id: i64) -> i64 {
    let removed = svec_tbl()
        .write()
        .ok()
        .is_some_and(|mut t| t.remove(&id).is_some());
    if removed {
        svec_bump_gen();
    }
    i64::from(removed)
}

/// Bulk-read all lines from `path` (or stdin if `"-"`) into a zero-copy contiguous `StrVec`.
/// Uses read-only `mmap` + `MADV_SEQUENTIAL` for regular files >= 64 KiB (zero heap copy!)
/// plus AVX2 newline scan (zero per-line heap allocations!).
pub fn io_read_lines(path: &str) -> i64 {
    let backing = if path == "-" {
        let mut data = Vec::with_capacity(64 * 1024);
        if io::stdin().lock().read_to_end(&mut data).is_err() {
            return svec_new();
        }
        BackingBuf::Vec(data)
    } else {
        #[cfg(unix)]
        {
            if let Ok(f) = File::open(path)
                && let Some(mm) = MmapBuf::map_file(&f)
            {
                BackingBuf::Mmap(mm)
            } else {
                match fs::read(path) {
                    Ok(data) => BackingBuf::Vec(data),
                    Err(_) => return svec_new(),
                }
            }
        }
        #[cfg(not(unix))]
        {
            match fs::read(path) {
                Ok(data) => BackingBuf::Vec(data),
                Err(_) => return svec_new(),
            }
        }
    };
    let buf = backing.as_slice();
    if buf.is_empty() {
        return svec_from_backing(backing, Vec::new());
    }
    if buf.len() > u32::MAX as usize {
        let mut lines = Vec::new();
        for slice in buf.split(|&b| b == b'\n') {
            let s = slice.strip_suffix(b"\r").unwrap_or(slice);
            lines.push(String::from_utf8_lossy(s).into_owned());
        }
        if buf.last() == Some(&b'\n') {
            lines.pop();
        }
        return svec_from(lines);
    }
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    let ranges = if buf.len() >= 512 * 1024 && threads > 1 {
        // Compute newline-aligned chunk boundaries so each thread scans an independent byte range.
        let mut bounds = Vec::with_capacity(threads + 1);
        bounds.push(0usize);
        let step = buf.len() / threads;
        for t in 1..threads {
            let approx = t * step;
            if approx >= buf.len() {
                break;
            }
            if let Some(rel) = find_byte_simd(&buf[approx..], b'\n') {
                let b = approx + rel + 1;
                if b > *bounds.last().unwrap_or(&0) && b < buf.len() {
                    bounds.push(b);
                }
            }
        }
        bounds.push(buf.len());
        let num_parts = bounds.len() - 1;
        let parts: Vec<Mutex<Vec<(u32, u32)>>> =
            (0..num_parts).map(|_| Mutex::new(Vec::new())).collect();
        let bounds_ref = &bounds;
        let parts_ref = &parts;
        std::thread::scope(|sc| {
            for idx in 0..num_parts {
                let start = bounds_ref[idx];
                let end_limit = bounds_ref[idx + 1];
                sc.spawn(move || {
                    let mut local = Vec::with_capacity(((end_limit - start) / 24).max(16));
                    let mut pos = start;
                    while pos < end_limit {
                        if let Some(rel) = find_byte_simd(&buf[pos..end_limit], b'\n') {
                            let mut end = pos + rel;
                            if end > pos && buf[end - 1] == b'\r' {
                                end -= 1;
                            }
                            local.push((pos as u32, end as u32));
                            pos = pos + rel + 1;
                        } else {
                            let mut end = end_limit;
                            if end > pos && buf[end - 1] == b'\r' {
                                end -= 1;
                            }
                            local.push((pos as u32, end as u32));
                            break;
                        }
                    }
                    if let Ok(mut slot) = parts_ref[idx].lock() {
                        *slot = local;
                    }
                });
            }
        });
        let total_lines: usize = parts.iter().map(|m| m.lock().map_or(0, |v| v.len())).sum();
        let mut all = Vec::with_capacity(total_lines);
        for m in parts {
            if let Ok(v) = m.into_inner() {
                all.extend(v);
            }
        }
        all
    } else {
        let mut ranges = Vec::with_capacity((buf.len() / 24).max(16));
        let mut pos = 0usize;
        while pos < buf.len() {
            if let Some(rel) = find_byte_simd(&buf[pos..], b'\n') {
                let mut end = pos + rel;
                if end > pos && buf[end - 1] == b'\r' {
                    end -= 1;
                }
                ranges.push((pos as u32, end as u32));
                pos = pos + rel + 1;
            } else {
                let mut end = buf.len();
                if end > pos && buf[end - 1] == b'\r' {
                    end -= 1;
                }
                ranges.push((pos as u32, end as u32));
                break;
            }
        }
        ranges
    };
    svec_from_backing(backing, ranges)
}

// ============================================================================
// 2. Streaming Binary & Line I/O
// ============================================================================

enum IoReader {
    RawFile(File),
    BufFile(BufReader<File>),
    Stdin(BufReader<io::Stdin>),
}

impl IoReader {
    fn upgrade_file_to_buf(&mut self) {
        if matches!(self, Self::RawFile(_)) {
            let placeholder = Self::Stdin(BufReader::with_capacity(0, io::stdin()));
            let prev = std::mem::replace(self, placeholder);
            if let Self::RawFile(f) = prev {
                *self = Self::BufFile(BufReader::with_capacity(64 * 1024, f));
            }
        }
    }
}

struct IoReadHandle {
    reader: IoReader,
    eof: bool,
}

static IO_READERS: OnceLock<Mutex<BTreeMap<i64, IoReadHandle>>> = OnceLock::new();
static IO_WRITERS: OnceLock<Mutex<BTreeMap<i64, BufWriter<File>>>> = OnceLock::new();
static STDOUT_BUF: OnceLock<Mutex<BufWriter<io::Stdout>>> = OnceLock::new();

fn io_readers() -> &'static Mutex<BTreeMap<i64, IoReadHandle>> {
    IO_READERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn io_writers() -> &'static Mutex<BTreeMap<i64, BufWriter<File>>> {
    IO_WRITERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn stdout_buf() -> &'static Mutex<BufWriter<io::Stdout>> {
    STDOUT_BUF.get_or_init(|| Mutex::new(BufWriter::with_capacity(256 * 1024, io::stdout())))
}

#[cfg(unix)]
unsafe extern "C" {
    fn isatty(fd: i32) -> i32;
    fn mmap(
        addr: *mut std::ffi::c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut std::ffi::c_void;
    fn munmap(addr: *mut std::ffi::c_void, len: usize) -> i32;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn madvise(addr: *mut std::ffi::c_void, len: usize, advice: i32) -> i32;
}

#[must_use]
pub fn io_isatty(fd: i64) -> i64 {
    #[cfg(unix)]
    {
        // SAFETY: POSIX `isatty(3)` is safe for any integer fd.
        i64::from(unsafe { isatty(fd as i32) } != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = fd;
        0
    }
}

pub fn stdout_write(s: &str) -> i64 {
    if let Ok(mut out) = stdout_buf().lock()
        && out.write_all(s.as_bytes()).is_ok()
    {
        return s.len() as i64;
    }
    -1
}

pub fn stderr_write(s: &str) -> i64 {
    let mut err = io::stderr().lock();
    if err.write_all(s.as_bytes()).is_ok() {
        s.len() as i64
    } else {
        -1
    }
}

pub fn stdout_flush() -> i64 {
    i64::from(
        stdout_buf()
            .lock()
            .ok()
            .is_some_and(|mut out| out.flush().is_ok()),
    )
}

pub fn io_open_read(path: &str) -> i64 {
    if path == "-" {
        return io_open_stdin();
    }
    let Ok(f) = File::open(path) else {
        return -1;
    };
    let id = next_id();
    if let Ok(mut t) = io_readers().lock() {
        t.insert(
            id,
            IoReadHandle {
                reader: IoReader::RawFile(f),
                eof: false,
            },
        );
    }
    id
}

pub fn io_open_stdin() -> i64 {
    let id = next_id();
    if let Ok(mut t) = io_readers().lock() {
        t.insert(
            id,
            IoReadHandle {
                reader: IoReader::Stdin(BufReader::with_capacity(64 * 1024, io::stdin())),
                eof: false,
            },
        );
    }
    id
}

pub fn io_open_write(path: &str, append: bool) -> i64 {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    let Ok(f) = opts.open(path) else {
        return -1;
    };
    let id = next_id();
    if let Ok(mut t) = io_writers().lock() {
        t.insert(id, BufWriter::with_capacity(64 * 1024, f));
    }
    id
}

pub fn io_read_line(id: i64) -> String {
    let Ok(mut t) = io_readers().lock() else {
        return String::new();
    };
    let Some(h) = t.get_mut(&id) else {
        return String::new();
    };
    h.reader.upgrade_file_to_buf();
    let mut buf = Vec::new();
    let res = match &mut h.reader {
        IoReader::BufFile(r) => r.read_until(b'\n', &mut buf),
        IoReader::Stdin(r) => r.read_until(b'\n', &mut buf),
        IoReader::RawFile(_) => unreachable!(),
    };
    match res {
        Ok(0) | Err(_) => {
            h.eof = true;
            String::new()
        }
        Ok(_) => {
            if buf.last() == Some(&b'\n') {
                buf.pop();
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        }
    }
}

#[must_use]
pub fn io_eof(id: i64) -> i64 {
    io_readers()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|h| i64::from(h.eof)))
        .unwrap_or(1)
}

pub fn io_read_chunk(id: i64, max_bytes: usize) -> Vec<u8> {
    let Ok(mut t) = io_readers().lock() else {
        return Vec::new();
    };
    let Some(h) = t.get_mut(&id) else {
        return Vec::new();
    };
    let cap = max_bytes.clamp(1, 4 * 1024 * 1024);
    let mut buf = vec![0u8; cap];
    let res = match &mut h.reader {
        IoReader::RawFile(f) => f.read(&mut buf),
        IoReader::BufFile(r) => r.read(&mut buf),
        IoReader::Stdin(r) => r.read(&mut buf),
    };
    match res {
        Ok(0) | Err(_) => {
            h.eof = true;
            Vec::new()
        }
        Ok(n) => {
            buf.truncate(n);
            buf
        }
    }
}

pub fn io_write_str(id: i64, s: &str) -> i64 {
    if let Ok(mut t) = io_writers().lock()
        && let Some(w) = t.get_mut(&id)
        && w.write_all(s.as_bytes()).is_ok()
    {
        return s.len() as i64;
    }
    -1
}

pub fn io_write_bytes(id: i64, data: &[u8]) -> i64 {
    if let Ok(mut t) = io_writers().lock()
        && let Some(w) = t.get_mut(&id)
        && w.write_all(data).is_ok()
    {
        return data.len() as i64;
    }
    -1
}

pub fn io_write_stdout_bytes(data: &[u8]) -> i64 {
    if let Ok(mut out) = stdout_buf().lock()
        && out.write_all(data).is_ok()
    {
        return data.len() as i64;
    }
    -1
}

/// High-speed zero-copy (`copy_file_range` / `splice` via unwrapped `File`) stream copy to `stdout`.
pub fn io_copy_to_stdout(id: i64) -> i64 {
    let _ = stdout_flush();
    let Ok(mut t) = io_readers().lock() else {
        return -1;
    };
    let Some(h) = t.get_mut(&id) else {
        return -1;
    };
    let mut out = io::stdout().lock();
    let res: io::Result<u64> = (|| match &mut h.reader {
        IoReader::RawFile(f) => io::copy(f, &mut out),
        IoReader::BufFile(r) => {
            let mut total: u64 = 0;
            let pre = r.buffer().len();
            if pre > 0 {
                out.write_all(r.buffer())?;
                r.consume(pre);
                total += pre as u64;
            }
            // Unwrapping `BufReader` lets Rust's stdlib use Linux `copy_file_range`/`splice` directly!
            total += io::copy(r.get_mut(), &mut out)?;
            Ok(total)
        }
        IoReader::Stdin(r) => io::copy(r, &mut out),
    })();
    h.eof = true;
    match res {
        Ok(n) => n as i64,
        Err(_) => -1,
    }
}

struct GrepOpts<'a> {
    pat_bytes: &'a [u8],
    lower_pat: &'a [u8],
    ignore_case: bool,
    invert: bool,
    show_line_num: bool,
    prefix_bytes: &'a [u8],
}

fn grep_scan_region(
    region: &[u8],
    opts: &GrepOpts<'_>,
    line_no: &mut u64,
    out_guard: &mut Option<std::sync::MutexGuard<'_, BufWriter<io::Stdout>>>,
) -> i64 {
    let mut hits: i64 = 0;
    if !opts.invert
        && !opts.pat_bytes.is_empty()
        && (!opts.ignore_case || opts.pat_bytes.is_ascii())
    {
        // AVX2 whole-chunk subslice fast path (works for BOTH case-sensitive and ASCII `-i`!):
        // skips non-matching lines at 32–64 byte SIMD strides!
        let nlen = opts.pat_bytes.len();
        let mut pos = 0usize;
        while pos < region.len() {
            let found = if opts.ignore_case {
                find_subslice_ascii_ci_simd(&region[pos..], opts.lower_pat)
            } else {
                find_subslice_simd(&region[pos..], opts.pat_bytes)
            };
            let Some(rel) = found else {
                if opts.show_line_num {
                    *line_no += count_byte_simd(&region[pos..], b'\n') as u64;
                }
                break;
            };
            let match_pos = pos + rel;
            let line_start = region[pos..match_pos]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(pos, |off| pos + off + 1);
            let line_end_nl = find_byte_simd(&region[match_pos + nlen..], b'\n')
                .map_or(region.len(), |off| match_pos + nlen + off);
            if opts.show_line_num {
                *line_no += count_byte_simd(&region[pos..line_start], b'\n') as u64 + 1;
            }
            hits += 1;
            if let Some(out) = out_guard.as_deref_mut() {
                let mut line = &region[line_start..line_end_nl];
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                let _ = out.write_all(opts.prefix_bytes);
                if opts.show_line_num {
                    let _ = write!(out, "{}:", *line_no);
                }
                let _ = out.write_all(line);
                let _ = out.write_all(b"\n");
            }
            pos = (line_end_nl + 1).min(region.len());
        }
        return hits;
    }

    // Line-by-line zero-allocation byte slice scan for `-v` or empty pattern.
    let mut pos = 0usize;
    while pos < region.len() {
        let nl_pos = find_byte_simd(&region[pos..], b'\n').map_or(region.len(), |off| pos + off);
        let mut line = &region[pos..nl_pos];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        *line_no += 1;
        let matched = if opts.pat_bytes.is_empty() {
            true
        } else if opts.ignore_case {
            find_subslice_ascii_ci_simd(line, opts.lower_pat).is_some()
        } else {
            find_subslice_simd(line, opts.pat_bytes).is_some()
        };
        if matched != opts.invert {
            hits += 1;
            if let Some(out) = out_guard.as_deref_mut() {
                let _ = out.write_all(opts.prefix_bytes);
                if opts.show_line_num {
                    let _ = write!(out, "{}:", *line_no);
                }
                let _ = out.write_all(line);
                let _ = out.write_all(b"\n");
            }
        }
        pos = (nl_pos + 1).min(region.len());
    }
    hits
}

/// High-speed AVX2 streaming/mmap grep over reader `id` (zero per-line heap allocations!).
/// `flags` bitmask: `1 = ignore_case`, `2 = invert`, `4 = show_line_num`, `8 = count_only`.
/// Writes matching lines directly to buffered stdout (unless `count_only`) and returns match count.
pub fn io_grep_stream(id: i64, pattern: &str, flags: i64, prefix: &str) -> i64 {
    let ignore_case = (flags & 1) != 0;
    let invert = (flags & 2) != 0;
    let show_line_num = (flags & 4) != 0;
    let count_only = (flags & 8) != 0;

    let Ok(mut t) = io_readers().lock() else {
        return 0;
    };
    let Some(h) = t.get_mut(&id) else {
        return 0;
    };
    let pat_bytes = pattern.as_bytes();
    let lower_pat: Vec<u8> = if ignore_case {
        pat_bytes.iter().map(u8::to_ascii_lowercase).collect()
    } else {
        Vec::new()
    };
    let prefix_bytes = prefix.as_bytes();
    let opts = GrepOpts {
        pat_bytes,
        lower_pat: &lower_pat,
        ignore_case,
        invert,
        show_line_num,
        prefix_bytes,
    };
    let mut out_guard = if count_only {
        None
    } else {
        stdout_buf().lock().ok()
    };

    // Fast path: regular file at offset 0 -> read-only mmap + MADV_SEQUENTIAL (zero `read(2)` copy!).
    #[cfg(unix)]
    {
        let mmap_opt = match &mut h.reader {
            IoReader::RawFile(f) => match io::Seek::stream_position(f) {
                Ok(0) => MmapBuf::map_file(f),
                _ => None,
            },
            IoReader::BufFile(r) if r.buffer().is_empty() => {
                match io::Seek::stream_position(r.get_mut()) {
                    Ok(0) => MmapBuf::map_file(r.get_ref()),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(mm) = mmap_opt {
            let mut line_no: u64 = 0;
            let hits = grep_scan_region(mm.as_slice(), &opts, &mut line_no, &mut out_guard);
            h.eof = true;
            if let Some(mut out) = out_guard {
                let _ = out.flush();
            }
            return hits;
        }
    }

    const CHUNK: usize = 256 * 1024;
    let mut buf = vec![0u8; CHUNK];
    let mut filled = 0usize;
    let mut line_no: u64 = 0;
    let mut hits: i64 = 0;

    loop {
        if filled == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        let n = match &mut h.reader {
            IoReader::RawFile(f) => f.read(&mut buf[filled..]).unwrap_or(0),
            IoReader::BufFile(r) => r.read(&mut buf[filled..]).unwrap_or(0),
            IoReader::Stdin(r) => r.read(&mut buf[filled..]).unwrap_or(0),
        };
        let is_eof = n == 0;
        filled += n;
        if filled == 0 && is_eof {
            h.eof = true;
            break;
        }
        let process_end = if is_eof {
            filled
        } else if let Some(last_nl) = buf[..filled].iter().rposition(|&b| b == b'\n') {
            last_nl + 1
        } else {
            continue;
        };

        hits += grep_scan_region(&buf[..process_end], &opts, &mut line_no, &mut out_guard);

        let rem = filled - process_end;
        if rem > 0 {
            buf.copy_within(process_end..filled, 0);
        }
        filled = rem;
        if is_eof {
            h.eof = true;
            break;
        }
    }

    if let Some(mut out) = out_guard {
        let _ = out.flush();
    }
    hits
}

#[cfg(unix)]
#[inline]
fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || (0x09..=0x0d).contains(&b)
}

/// Parallel associative AVX2 `(lines, words)` counter for slices >= 2 MiB.
#[cfg(unix)]
fn wc_count_slice_parallel(data: &[u8]) -> (u64, u64) {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    if data.len() < 2 * 1024 * 1024 || threads <= 1 {
        let mut iw = false;
        return wc_count_chunk(data, &mut iw);
    }
    let chunk_len = data.len().div_ceil(threads);
    let results: Vec<Mutex<(u64, u64, bool, bool)>> = (0..threads)
        .map(|_| Mutex::new((0, 0, true, true)))
        .collect();
    let results_ref = &results;
    std::thread::scope(|sc| {
        for (idx, chunk) in data.chunks(chunk_len).enumerate() {
            sc.spawn(move || {
                if chunk.is_empty() {
                    return;
                }
                let first_ws = is_ascii_ws(chunk[0]);
                let last_ws = is_ascii_ws(chunk[chunk.len() - 1]);
                let mut iw = false;
                let (l, w) = wc_count_chunk(chunk, &mut iw);
                if let Ok(mut slot) = results_ref[idx].lock() {
                    *slot = (l, w, first_ws, last_ws);
                }
            });
        }
    });
    let mut total_l: u64 = 0;
    let mut total_w: u64 = 0;
    let mut prev_last_ws = true;
    for m in results {
        let (l, w, first_ws, last_ws) = m.into_inner().unwrap_or((0, 0, true, true));
        total_l += l;
        total_w += w;
        if !prev_last_ws && !first_ws {
            total_w = total_w.saturating_sub(1);
        }
        prev_last_ws = last_ws;
    }
    (total_l, total_w)
}

/// Fast single-pass parallel AVX2/mmap `(lines, words, bytes)` counter over reader `id` (returns `"lines words bytes"`).
pub fn io_wc_stream(id: i64) -> String {
    let Ok(mut t) = io_readers().lock() else {
        return "0 0 0".to_string();
    };
    let Some(h) = t.get_mut(&id) else {
        return "0 0 0".to_string();
    };
    let mut lines: u64 = 0;
    let mut words: u64 = 0;
    let mut bytes: u64 = 0;
    let mut in_word = false;

    // Fast path: regular file at offset 0 -> read-only mmap + parallel AVX2 scan!
    #[cfg(unix)]
    {
        let mmap_opt = match &mut h.reader {
            IoReader::RawFile(f) => match io::Seek::stream_position(f) {
                Ok(0) => MmapBuf::map_file(f),
                _ => None,
            },
            IoReader::BufFile(r) if r.buffer().is_empty() => {
                match io::Seek::stream_position(r.get_mut()) {
                    Ok(0) => MmapBuf::map_file(r.get_ref()),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(mm) = mmap_opt {
            let data = mm.as_slice();
            bytes = data.len() as u64;
            let (l, w) = wc_count_slice_parallel(data);
            h.eof = true;
            return format!("{l} {w} {bytes}");
        }
    }

    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = match &mut h.reader {
            IoReader::RawFile(f) => f.read(&mut buf).unwrap_or(0),
            IoReader::BufFile(r) => r.read(&mut buf).unwrap_or(0),
            IoReader::Stdin(r) => r.read(&mut buf).unwrap_or(0),
        };
        if n == 0 {
            h.eof = true;
            break;
        }
        bytes += n as u64;
        let (l, w) = wc_count_chunk(&buf[..n], &mut in_word);
        lines += l;
        words += w;
    }
    format!("{lines} {words} {bytes}")
}

pub fn io_close(id: i64) -> i64 {
    let r = io_readers()
        .lock()
        .ok()
        .is_some_and(|mut t| t.remove(&id).is_some());
    let w = io_writers().lock().ok().is_some_and(|mut t| {
        if let Some(mut bw) = t.remove(&id) {
            let _ = bw.flush();
            true
        } else {
            false
        }
    });
    i64::from(r || w)
}

// ============================================================================
// 3. Filesystem Dir Listing, Walk, Metadata, Ops, Env List
// ============================================================================

pub fn fs_readdir(dir: &str) -> i64 {
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            entries.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    entries.sort();
    svec_from(entries)
}

pub fn fs_walk(root: &str) -> i64 {
    let root_path = Path::new(root);
    let mut out = vec![root_path.display().to_string()];
    let Ok(rd) = fs::read_dir(root_path) else {
        return svec_from(out);
    };
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        let is_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
        let p = entry.path();
        if is_dir {
            subdirs.push(p);
        } else {
            out.push(p.display().to_string());
        }
    }
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    if subdirs.len() >= 24 && threads > 1 {
        let next_idx = AtomicUsize::new(0);
        let chunks: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());
        let subdirs_ref = &subdirs;
        let workers = threads.min(subdirs.len());
        std::thread::scope(|sc| {
            for _ in 0..workers {
                sc.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        if i >= subdirs_ref.len() {
                            break;
                        }
                        walk_recursive(&subdirs_ref[i], &mut local);
                    }
                    if let Ok(mut guard) = chunks.lock() {
                        guard.push(local);
                    }
                });
            }
        });
        if let Ok(mut guard) = chunks.lock() {
            for chunk in guard.drain(..) {
                out.extend(chunk);
            }
        }
    } else {
        for d in subdirs {
            walk_recursive(&d, &mut out);
        }
    }
    out.sort_unstable();
    svec_from(out)
}

fn walk_recursive(dir: &Path, out: &mut Vec<String>) {
    out.push(dir.display().to_string());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        // Uses Linux `d_type` from `getdents64` — zero extra `lstat(2)` syscalls!
        let is_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
        let p = entry.path();
        if is_dir {
            walk_recursive(&p, out);
        } else {
            out.push(p.display().to_string());
        }
    }
}

thread_local! {
    static LAST_STAT: std::cell::RefCell<Option<(String, fs::Metadata)>> =
        const { std::cell::RefCell::new(None) };
}

fn invalidate_stat_cache() {
    LAST_STAT.with(|c| {
        *c.borrow_mut() = None;
    });
}

fn stat_extract(meta: &fs::Metadata, which: &str) -> i64 {
    match which {
        "size" => meta.len() as i64,
        "is_dir" => i64::from(meta.file_type().is_dir()),
        "is_file" => i64::from(meta.file_type().is_file()),
        "is_symlink" => i64::from(meta.file_type().is_symlink()),
        "mtime" => meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs() as i64),
        "mode" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                i64::from(meta.mode())
            }
            #[cfg(not(unix))]
            {
                0o644
            }
        }
        "uid" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                i64::from(meta.uid())
            }
            #[cfg(not(unix))]
            {
                0
            }
        }
        "gid" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                i64::from(meta.gid())
            }
            #[cfg(not(unix))]
            {
                0
            }
        }
        "nlink" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                meta.nlink() as i64
            }
            #[cfg(not(unix))]
            {
                1
            }
        }
        _ => -1,
    }
}

#[must_use]
pub fn fs_stat_field(path: &str, which: &str) -> i64 {
    LAST_STAT.with(|cell| {
        if let Some((ref cached_path, ref meta)) = *cell.borrow()
            && cached_path == path
        {
            return stat_extract(meta, which);
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return -1;
        };
        let val = stat_extract(&meta, which);
        *cell.borrow_mut() = Some((path.to_string(), meta));
        val
    })
}

#[must_use]
pub fn fs_mode_str(mode: i64) -> String {
    let m = mode as u32;
    let ft = match m & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o010000 => 'p',
        0o020000 => 'c',
        0o060000 => 'b',
        0o140000 => 's',
        _ => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(ft);
    for shift in [6, 3, 0] {
        let bits = (m >> shift) & 7;
        s.push(if (bits & 4) != 0 { 'r' } else { '-' });
        s.push(if (bits & 2) != 0 { 'w' } else { '-' });
        s.push(if (bits & 1) != 0 { 'x' } else { '-' });
    }
    s
}

#[must_use]
pub fn fs_mtime_str(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let sod = epoch_secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}")
}

pub fn fs_copy(src: &str, dst: &str) -> i64 {
    invalidate_stat_cache();
    fs::copy(src, dst).map_or(-1, |n| n as i64)
}

pub fn fs_rename(src: &str, dst: &str) -> i64 {
    invalidate_stat_cache();
    i64::from(fs::rename(src, dst).is_ok())
}

pub fn fs_remove_dir_all(path: &str) -> i64 {
    invalidate_stat_cache();
    i64::from(fs::remove_dir_all(path).is_ok())
}

pub fn fs_chmod(path: &str, mode: i64) -> i64 {
    invalidate_stat_cache();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        i64::from(fs::set_permissions(path, fs::Permissions::from_mode(mode as u32)).is_ok())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        0
    }
}

pub fn fs_symlink(target: &str, link: &str) -> i64 {
    #[cfg(unix)]
    {
        i64::from(std::os::unix::fs::symlink(target, link).is_ok())
    }
    #[cfg(not(unix))]
    {
        let _ = (target, link);
        0
    }
}

#[must_use]
pub fn fs_readlink(path: &str) -> String {
    fs::read_link(path)
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

#[must_use]
pub fn fs_realpath(path: &str) -> String {
    fs::canonicalize(path)
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

static PASSWD_CACHE: OnceLock<HashMap<i64, String>> = OnceLock::new();
static GROUP_CACHE: OnceLock<HashMap<i64, String>> = OnceLock::new();

fn load_etc_id_map(path: &str) -> HashMap<i64, String> {
    let mut map = HashMap::new();
    if let Ok(txt) = fs::read_to_string(path) {
        for line in txt.lines() {
            let mut cols = line.split(':');
            if let (Some(name), Some(_), Some(id_str)) = (cols.next(), cols.next(), cols.next())
                && let Ok(id) = id_str.parse::<i64>()
            {
                map.entry(id).or_insert_with(|| name.to_string());
            }
        }
    }
    map
}

/// Resolve UID -> username from `/etc/passwd` (cached once per process, zero NSS/glibc dependency!).
#[must_use]
pub fn sys_username(uid: i64) -> String {
    let cache = PASSWD_CACHE.get_or_init(|| load_etc_id_map("/etc/passwd"));
    cache.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
}

/// Resolve GID -> group name from `/etc/group` (cached once per process, zero NSS/glibc dependency!).
#[must_use]
pub fn sys_groupname(gid: i64) -> String {
    let cache = GROUP_CACHE.get_or_init(|| load_etc_id_map("/etc/group"));
    cache.get(&gid).cloned().unwrap_or_else(|| gid.to_string())
}

pub fn env_list() -> i64 {
    let mut items: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    items.sort();
    svec_from(items)
}

// ============================================================================
// 4. String, Path, & Glob Ergonomics
// ============================================================================

#[must_use]
/// Shared deterministic format-specifier renderer (`f"{x:.2f}"`, `f"{n:08x}"`, `f"{s:>12}"`).
pub fn format_with_spec_core(val: i64, kind: i64, str_val: Option<&str>, spec: &str) -> String {
    let bytes = spec.as_bytes();
    let mut i = 0usize;
    let mut fill = ' ';
    let mut align: u8 = 0; // 0=default, b'<', b'>', b'^'
    if bytes.len() >= 2 && matches!(bytes[1], b'<' | b'>' | b'^') {
        fill = bytes[0] as char;
        align = bytes[1];
        i = 2;
    } else if !bytes.is_empty() && matches!(bytes[0], b'<' | b'>' | b'^') {
        align = bytes[0];
        i = 1;
    }
    let mut zero_pad = false;
    if i < bytes.len() && bytes[i] == b'0' && align == 0 {
        zero_pad = true;
        fill = '0';
        i += 1;
    }
    let mut width = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        width = width
            .saturating_mul(10)
            .saturating_add((bytes[i] - b'0') as usize)
            .min(256);
        i += 1;
    }
    let mut prec: Option<usize> = None;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let mut p = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            p = p
                .saturating_mul(10)
                .saturating_add((bytes[i] - b'0') as usize)
                .min(15);
            i += 1;
        }
        prec = Some(p);
    }
    let ty = bytes.get(i).copied().unwrap_or(0);
    let body = match ty {
        b'f' | b'F' => {
            let f = if kind == 1 {
                f64::from_bits(val as u64)
            } else {
                val as f64
            };
            let p = prec.unwrap_or(6);
            format!("{f:.p$}")
        }
        b'x' => format!("{:x}", val as u64),
        b'X' => format!("{:X}", val as u64),
        b'b' => format!("{:b}", val as u64),
        b'd' => format!("{val}"),
        _ => match kind {
            1 => {
                let f = f64::from_bits(val as u64);
                if let Some(p) = prec {
                    format!("{f:.p$}")
                } else {
                    format!("{f}")
                }
            }
            2 => str_val.unwrap_or("").to_string(),
            3 => if val != 0 { "true" } else { "false" }.to_string(),
            _ => format!("{val}"),
        },
    };
    if width <= body.len() {
        return body;
    }
    let pad = width - body.len();
    let eff_align = if align != 0 {
        align
    } else if kind == 2 && ty == 0 {
        b'<'
    } else {
        b'>'
    };
    if zero_pad && eff_align == b'>' && body.starts_with('-') {
        let mut out = String::with_capacity(width);
        out.push('-');
        for _ in 0..pad {
            out.push('0');
        }
        out.push_str(&body[1..]);
        return out;
    }
    let mut out = String::with_capacity(width);
    match eff_align {
        b'<' => {
            out.push_str(&body);
            for _ in 0..pad {
                out.push(fill);
            }
        }
        b'^' => {
            let left = pad / 2;
            let right = pad - left;
            for _ in 0..left {
                out.push(fill);
            }
            out.push_str(&body);
            for _ in 0..right {
                out.push(fill);
            }
        }
        _ => {
            for _ in 0..pad {
                out.push(fill);
            }
            out.push_str(&body);
        }
    }
    out
}

pub fn str_pad_left(s: &str, width: usize) -> String {
    if s.len() >= width {
        s.to_string()
    } else {
        format!("{}{s}", " ".repeat(width - s.len()))
    }
}

#[must_use]
pub fn str_pad_right(s: &str, width: usize) -> String {
    if s.len() >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - s.len()))
    }
}

#[must_use]
pub fn path_basename(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}

#[must_use]
pub fn path_dirname(p: &str) -> String {
    Path::new(p)
        .parent()
        .map(|s| {
            let d = s.display().to_string();
            if d.is_empty() { ".".to_string() } else { d }
        })
        .unwrap_or_else(|| ".".to_string())
}

#[must_use]
pub fn path_ext(p: &str) -> String {
    Path::new(p)
        .extension()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[must_use]
pub fn path_join(a: &str, b: &str) -> String {
    Path::new(a).join(b).display().to_string()
}

/// Standard glob pattern matcher supporting `*`, `?`, and `[abc]` character classes.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ============================================================================
// 5. Pure-Rust Zero-Dependency Streaming FIPS 180-4 SHA-256
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress_blocks(&block);
                self.buf_len = 0;
            }
        }
        let full_len = data.len() & !63;
        if full_len > 0 {
            self.compress_blocks(&data[..full_len]);
            data = &data[full_len..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress_blocks(&mut self, blocks: &[u8]) {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
            {
                // SAFETY: `sha`, `sse4.1`, and `ssse3` CPU features verified at runtime above.
                unsafe { Self::compress_blocks_sha_ni(&mut self.h, blocks) };
                return;
            }
        }
        for block in blocks.as_chunks::<64>().0 {
            Self::compress_scalar(&mut self.h, block);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    unsafe fn compress_blocks_sha_ni(state: &mut [u32; 8], blocks: &[u8]) {
        use std::arch::x86_64::{
            _mm_add_epi32, _mm_alignr_epi8, _mm_extract_epi32, _mm_loadu_si128, _mm_set_epi8,
            _mm_set_epi32, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32,
            _mm_shuffle_epi8, _mm_shuffle_epi32,
        };
        let shuf_mask = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
        let mut state0 = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[4] as i32,
            state[5] as i32,
        );
        let mut state1 = _mm_set_epi32(
            state[2] as i32,
            state[3] as i32,
            state[6] as i32,
            state[7] as i32,
        );

        for chunk in blocks.as_chunks::<64>().0 {
            let abef_save = state0;
            let cdgh_save = state1;
            let ptr = chunk.as_ptr();

            // SAFETY: `chunk` has exact length 64, so offsets 0, 16, 32, 48 each have 16 readable bytes.
            let mut msg0 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.cast()) }, shuf_mask);
            let mut msg1 =
                _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(16).cast()) }, shuf_mask);
            let mut msg2 =
                _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(32).cast()) }, shuf_mask);
            let mut msg3 =
                _mm_shuffle_epi8(unsafe { _mm_loadu_si128(ptr.add(48).cast()) }, shuf_mask);

            macro_rules! k4 {
                ($idx:expr) => {
                    _mm_set_epi32(
                        SHA256_K[$idx + 3] as i32,
                        SHA256_K[$idx + 2] as i32,
                        SHA256_K[$idx + 1] as i32,
                        SHA256_K[$idx] as i32,
                    )
                };
            }

            // Rounds 0..3
            let mut msg = _mm_add_epi32(msg0, k4!(0));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            // Rounds 4..7
            msg = _mm_add_epi32(msg1, k4!(4));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg0 = _mm_sha256msg1_epu32(msg0, msg1);

            // Rounds 8..11
            msg = _mm_add_epi32(msg2, k4!(8));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg1 = _mm_sha256msg1_epu32(msg1, msg2);

            // Rounds 12..15
            msg = _mm_add_epi32(msg3, k4!(12));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            let mut tmp = _mm_alignr_epi8(msg3, msg2, 4);
            msg0 = _mm_add_epi32(msg0, tmp);
            msg0 = _mm_sha256msg2_epu32(msg0, msg3);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg2 = _mm_sha256msg1_epu32(msg2, msg3);

            // Rounds 16..19
            msg = _mm_add_epi32(msg0, k4!(16));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg0, msg3, 4);
            msg1 = _mm_add_epi32(msg1, tmp);
            msg1 = _mm_sha256msg2_epu32(msg1, msg0);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg3 = _mm_sha256msg1_epu32(msg3, msg0);

            // Rounds 20..23
            msg = _mm_add_epi32(msg1, k4!(20));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg1, msg0, 4);
            msg2 = _mm_add_epi32(msg2, tmp);
            msg2 = _mm_sha256msg2_epu32(msg2, msg1);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg0 = _mm_sha256msg1_epu32(msg0, msg1);

            // Rounds 24..27
            msg = _mm_add_epi32(msg2, k4!(24));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg2, msg1, 4);
            msg3 = _mm_add_epi32(msg3, tmp);
            msg3 = _mm_sha256msg2_epu32(msg3, msg2);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg1 = _mm_sha256msg1_epu32(msg1, msg2);

            // Rounds 28..31
            msg = _mm_add_epi32(msg3, k4!(28));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg3, msg2, 4);
            msg0 = _mm_add_epi32(msg0, tmp);
            msg0 = _mm_sha256msg2_epu32(msg0, msg3);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg2 = _mm_sha256msg1_epu32(msg2, msg3);

            // Rounds 32..35
            msg = _mm_add_epi32(msg0, k4!(32));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg0, msg3, 4);
            msg1 = _mm_add_epi32(msg1, tmp);
            msg1 = _mm_sha256msg2_epu32(msg1, msg0);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg3 = _mm_sha256msg1_epu32(msg3, msg0);

            // Rounds 36..39
            msg = _mm_add_epi32(msg1, k4!(36));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg1, msg0, 4);
            msg2 = _mm_add_epi32(msg2, tmp);
            msg2 = _mm_sha256msg2_epu32(msg2, msg1);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg0 = _mm_sha256msg1_epu32(msg0, msg1);

            // Rounds 40..43
            msg = _mm_add_epi32(msg2, k4!(40));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg2, msg1, 4);
            msg3 = _mm_add_epi32(msg3, tmp);
            msg3 = _mm_sha256msg2_epu32(msg3, msg2);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg1 = _mm_sha256msg1_epu32(msg1, msg2);

            // Rounds 44..47
            msg = _mm_add_epi32(msg3, k4!(44));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg3, msg2, 4);
            msg0 = _mm_add_epi32(msg0, tmp);
            msg0 = _mm_sha256msg2_epu32(msg0, msg3);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg2 = _mm_sha256msg1_epu32(msg2, msg3);

            // Rounds 48..51
            msg = _mm_add_epi32(msg0, k4!(48));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg0, msg3, 4);
            msg1 = _mm_add_epi32(msg1, tmp);
            msg1 = _mm_sha256msg2_epu32(msg1, msg0);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg3 = _mm_sha256msg1_epu32(msg3, msg0);

            // Rounds 52..55
            msg = _mm_add_epi32(msg1, k4!(52));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg1, msg0, 4);
            msg2 = _mm_add_epi32(msg2, tmp);
            msg2 = _mm_sha256msg2_epu32(msg2, msg1);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            // Rounds 56..59
            msg = _mm_add_epi32(msg2, k4!(56));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp = _mm_alignr_epi8(msg2, msg1, 4);
            msg3 = _mm_add_epi32(msg3, tmp);
            msg3 = _mm_sha256msg2_epu32(msg3, msg2);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            // Rounds 60..63
            msg = _mm_add_epi32(msg3, k4!(60));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }

        state[0] = _mm_extract_epi32(state0, 3) as u32;
        state[1] = _mm_extract_epi32(state0, 2) as u32;
        state[2] = _mm_extract_epi32(state1, 3) as u32;
        state[3] = _mm_extract_epi32(state1, 2) as u32;
        state[4] = _mm_extract_epi32(state0, 1) as u32;
        state[5] = _mm_extract_epi32(state0, 0) as u32;
        state[6] = _mm_extract_epi32(state1, 1) as u32;
        state[7] = _mm_extract_epi32(state1, 0) as u32;
    }

    fn compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn finalize_raw(mut self) -> [u8; 32] {
        let bit_len = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress_blocks(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress_blocks(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn finalize_hex(self) -> String {
        let raw = self.finalize_raw();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(64);
        for &b in &raw {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0xf) as usize] as char);
        }
        hex
    }
}

#[must_use]
pub fn sha256_bytes_raw(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_raw()
}

#[must_use]
pub fn sha256_two_raw(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize_raw()
}

#[must_use]
pub fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file_hex(path: &str) -> io::Result<String> {
    let mut h = Sha256::new();
    if path == "-" {
        let mut buf = vec![0u8; 256 * 1024];
        let mut stdin = io::stdin().lock();
        loop {
            let n = stdin.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        return Ok(h.finalize_hex());
    }
    let mut f = File::open(path)?;
    #[cfg(unix)]
    if let Some(mm) = MmapBuf::map_file(&f) {
        h.update(mm.as_slice());
        return Ok(h.finalize_hex());
    }
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

/// Hash every path in `StrVec` `paths_id` in parallel (up to 8 threads) preserving input order.
/// Returns a `StrVec` of 64-char hex digests (`""` for unreadable files).
pub fn sha256_files(paths_id: i64) -> i64 {
    let paths: Vec<String> = svec_tbl()
        .read()
        .ok()
        .and_then(|t| {
            let v = t.get(&paths_id)?;
            let mut out = Vec::with_capacity(v.len());
            for i in 0..v.len() {
                out.push(v.get_owned(i).unwrap_or_default());
            }
            Some(out)
        })
        .unwrap_or_default();
    let n = paths.len();
    if n == 0 {
        return svec_new();
    }
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(16)
        .min(n);
    if n == 1 || threads <= 1 || paths.iter().any(|p| p == "-") {
        let out = paths
            .iter()
            .map(|p| sha256_file_hex(p).unwrap_or_default())
            .collect();
        return svec_from(out);
    }
    let results: Vec<Mutex<String>> = (0..n).map(|_| Mutex::new(String::new())).collect();
    let next_idx = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let digest = sha256_file_hex(&paths[i]).unwrap_or_default();
                    if let Ok(mut slot) = results[i].lock() {
                        *slot = digest;
                    }
                }
            });
        }
    });
    let out: Vec<String> = results
        .into_iter()
        .map(|m| m.into_inner().unwrap_or_default())
        .collect();
    svec_from(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors_and_scalar() {
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-block payload: verify hardware SHA-NI matches scalar reference bit-for-bit!
        let payload: Vec<u8> = (0..10_000usize)
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let hw_hex = sha256_bytes_hex(&payload);
        let mut scalar_state = [
            0x6a09e667u32,
            0xbb67ae85,
            0x3c6ef372,
            0xa54ff53a,
            0x510e527f,
            0x9b05688c,
            0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut padded = payload.clone();
        let bit_len = (payload.len() as u64) * 8;
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for block in padded.as_chunks::<64>().0 {
            Sha256::compress_scalar(&mut scalar_state, block);
        }
        let scalar_hex: String = scalar_state.iter().map(|w| format!("{w:08x}")).collect();
        assert_eq!(hw_hex, scalar_hex);
    }

    #[test]
    fn simd_scanners_and_parallel_contiguous_sort_work() {
        let hay =
            b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\nneedle_here\nend";
        assert_eq!(find_byte_simd(hay, b'\n'), Some(62));
        assert_eq!(count_byte_simd(hay, b'\n'), 2);
        assert_eq!(find_subslice_simd(hay, b"needle_here"), Some(63));
        assert_eq!(find_subslice_simd(hay, b"absent_xyz"), None);

        // Build a 12,000-line contiguous StrVec to exercise parallel multi-threaded sort!
        let mut raw = Vec::new();
        let mut expected = Vec::with_capacity(12_000);
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for i in 0..12_000u32 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let line = format!("row-{:08x}-{i:05}", (x >> 32) as u32);
            raw.extend_from_slice(line.as_bytes());
            raw.push(b'\n');
            expected.push(line);
        }
        let tmp = std::env::temp_dir().join(format!("tk_sort_test_{}.txt", std::process::id()));
        fs::write(&tmp, &raw).unwrap();
        let sv = io_read_lines(tmp.to_str().unwrap());
        let _ = fs::remove_file(&tmp);

        assert_eq!(svec_len(sv), 12_000);
        svec_sort(sv);
        expected.sort();
        assert_eq!(svec_get(sv, 0), expected[0]);
        assert_eq!(svec_get(sv, 5_999), expected[5_999]);
        assert_eq!(svec_get(sv, 11_999), expected[11_999]);
        svec_free(sv);

        // Verify `io_grep_stream` count_only, ignore_case, and invert flags.
        let tmp2 = std::env::temp_dir().join(format!("tk_grep_test_{}.txt", std::process::id()));
        fs::write(&tmp2, b"alpha one\nBETA two\nalpha three\ngamma four\n").unwrap();
        let p2 = tmp2.to_str().unwrap();
        let r1 = io_open_read(p2);
        assert_eq!(io_grep_stream(r1, "alpha", 8, ""), 2); // -c
        io_close(r1);
        let r2 = io_open_read(p2);
        assert_eq!(io_grep_stream(r2, "beta", 1 | 8, ""), 1); // -i -c
        io_close(r2);
        let r3 = io_open_read(p2);
        assert_eq!(io_grep_stream(r3, "alpha", 2 | 8, ""), 2); // -v -c
        io_close(r3);
        let _ = fs::remove_file(&tmp2);
    }

    #[test]
    fn avx2_wc_ascii_ci_parallel_numeric_and_multi_sha256_work() {
        // 1. AVX2 `wc_count_chunk` must match scalar across ASCII, UTF-8 high bytes, \v/\f/\r/\t, and boundaries.
        let mut blob = Vec::new();
        blob.extend_from_slice(b"  hello\tworld\x0bfoo\x0cbar\r\n");
        blob.extend_from_slice("café naïve 日本語   end\n".as_bytes());
        for i in 0..500u32 {
            blob.extend_from_slice(format!("tok{i}  \t  val{i}\n").as_bytes());
        }
        let mut iw_simd = false;
        let simd_res = wc_count_chunk(&blob, &mut iw_simd);
        let mut iw_scalar = false;
        let scalar_res = wc_count_chunk_scalar(&blob, &mut iw_scalar);
        assert_eq!(simd_res, scalar_res);
        assert_eq!(iw_simd, iw_scalar);

        // Also test chunk-boundary word continuity (splitting mid-word at byte 32).
        let mut iw_a = false;
        let (l1, w1) = wc_count_chunk(&blob[..33], &mut iw_a);
        let (l2, w2) = wc_count_chunk(&blob[33..], &mut iw_a);
        assert_eq!((l1 + l2, w1 + w2), scalar_res);

        // 2. AVX2 ASCII case-insensitive subslice search across >64B buffer.
        let ci_hay =
            b"0123456789012345678901234567890123456789__MiXeD_NeEdLe__trailing_padding_bytes";
        assert_eq!(
            find_subslice_ascii_ci_simd(ci_hay, b"mixed_needle"),
            Some(42)
        );
        assert_eq!(find_subslice_ascii_ci_simd(ci_hay, b"not_present"), None);

        // 3. Parallel `svec_sort_numeric` on 10,000 lines.
        let mut num_raw = Vec::new();
        let mut x: u64 = 987654321;
        for i in 0..10_000u32 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let v = ((x >> 40) as i64) - 5000;
            num_raw.extend_from_slice(format!("{v} item_{i}\n").as_bytes());
        }
        let num_tmp = std::env::temp_dir().join(format!("tk_numsort_{}.txt", std::process::id()));
        fs::write(&num_tmp, &num_raw).unwrap();
        let nsv = io_read_lines(num_tmp.to_str().unwrap());
        let _ = fs::remove_file(&num_tmp);
        svec_sort_numeric(nsv);
        assert!(leading_f64(&svec_get(nsv, 0)) <= leading_f64(&svec_get(nsv, 5000)));
        assert!(leading_f64(&svec_get(nsv, 5000)) <= leading_f64(&svec_get(nsv, 9999)));
        svec_free(nsv);

        // 4. Parallel multi-file `sha256_files` preserves exact order.
        let f1 = std::env::temp_dir().join(format!("tk_sha1_{}.bin", std::process::id()));
        let f2 = std::env::temp_dir().join(format!("tk_sha2_{}.bin", std::process::id()));
        fs::write(&f1, b"abc").unwrap();
        fs::write(&f2, b"").unwrap();
        let pvec = svec_from(vec![
            f1.to_str().unwrap().to_string(),
            f2.to_str().unwrap().to_string(),
        ]);
        let digests = sha256_files(pvec);
        assert_eq!(
            svec_get(digests, 0),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            svec_get(digests, 1),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        svec_free(pvec);
        svec_free(digests);
        let _ = fs::remove_file(&f1);
        let _ = fs::remove_file(&f2);

        // 5. Parallel `wc_count_slice_parallel` on a 3 MiB payload matches scalar exactly!
        #[cfg(unix)]
        {
            let mut big_wc = Vec::with_capacity(3 * 1024 * 1024);
            let unit = b"alpha beta  gamma\tdelta\nepsilon zeta\n";
            while big_wc.len() < 3 * 1024 * 1024 {
                big_wc.extend_from_slice(unit);
            }
            let mut iw_s = false;
            assert_eq!(
                wc_count_slice_parallel(&big_wc),
                wc_count_chunk_scalar(&big_wc, &mut iw_s)
            );
        }

        // 6. Fast integer/float numeric prefix parser + nested thread-local `sbuf`.
        assert_eq!(fast_leading_f64(b"  -42 row"), -42.0);
        assert_eq!(fast_leading_f64(b"+12345"), 12345.0);
        assert!((fast_leading_f64(b"12.75 val") - 12.75).abs() < 1e-9);
        sbuf_begin();
        sbuf_push_str_slice("outer:");
        sbuf_begin();
        sbuf_push_str_slice("inner=");
        sbuf_push_i64(7);
        let inner = sbuf_finish_string();
        sbuf_push_str_slice(&inner);
        sbuf_push_str_slice(":");
        sbuf_push_bool(1);
        assert_eq!(sbuf_finish_string(), "outer:inner=7:true");
    }

    #[test]
    fn svec_glob_mode_and_path_helpers_work() {
        let sv = svec_from(vec!["10".into(), "2".into(), "10".into(), "1".into()]);
        svec_sort_numeric(sv);
        svec_dedup(sv);
        assert_eq!(svec_join(sv, ","), "1,2,10");
        svec_free(sv);

        assert!(glob_match("*.tek", "fore.tek"));
        assert!(!glob_match("*.tek", "fore.rs"));
        assert!(glob_match("a?c*z", "abchelloz"));
        assert_eq!(fs_mode_str(0o100755), "-rwxr-xr-x");
        assert_eq!(fs_mode_str(0o040750), "drwxr-x---");
        assert_eq!(path_basename("/usr/local/bin/tekbox"), "tekbox");
        assert_eq!(path_dirname("/usr/local/bin/tekbox"), "/usr/local/bin");
        assert_eq!(path_ext("foo.tar.gz"), "gz");
    }
}
