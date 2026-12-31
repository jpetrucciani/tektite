//! Zero-dependency Web Authentication (AuthN), Authorization (AuthZ), and HTML/Form/Cookie helpers
//! for standalone static Tektite web apps and REST APIs:
//! - Constant-time compare (`auth_const_eq`)
//! - RFC 2104 HMAC-SHA256 & RFC 2898 PBKDF2-HMAC-SHA256 salted password hashing
//! - HS256 JWT signing & verification with `iat`/`exp` validation
//! - HMAC-SHA256 signed session cookies
//! - Bearer / HTTP Basic extractors & RBAC role / OAuth2 scope checks
//! - `application/x-www-form-urlencoded` parser, `Cookie` / `Set-Cookie`, XSS HTML escaper,
//!   ETag generator, and zero-dep JSON field extractor (`web_json_get`)

use crate::coreutils_core::{sha256_bytes_raw, sha256_two_raw};
use crate::crypto_kdf_ed25519::{argon2id_raw, ed25519_public_key, ed25519_sign, ed25519_verify};
use crate::swiss_core::base64_encode;
use crate::toolbox_jq::{JVal, parse_json_str};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// 1. Constant-Time Compare, HMAC-SHA256 (RFC 2104), & PBKDF2-HMAC-SHA256
// ============================================================================

#[inline]
fn sha256_raw(data: &[u8]) -> [u8; 32] {
    sha256_bytes_raw(data)
}

#[must_use]
pub fn const_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

pub fn auth_const_eq(a: &str, b: &str) -> i64 {
    i64::from(const_eq_bytes(a.as_bytes(), b.as_bytes()))
}

#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_raw(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }
    let inner_hash = sha256_two_raw(&ipad, msg);
    sha256_two_raw(&opad, &inner_hash)
}

#[must_use]
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &first);
    let mut acc = u;
    for _ in 1..iters {
        u = hmac_sha256(password, &u);
        for (a, &b) in acc.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    acc
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn getrandom(buf: *mut u8, buflen: usize, flags: u32) -> isize;
}

#[cfg(target_os = "windows")]
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut core::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Fill `dst` exclusively from the OS CSPRNG across all 3 platforms:
/// - Linux: `getrandom(2)` (0 FDs, works in bare `scratch` containers)
/// - Windows: `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`)
/// - macOS / BSD / Unix fallback: `/dev/urandom`
///
/// Fails closed (panics) rather than ever falling back to a predictable non-crypto PRNG.
pub(crate) fn fill_csprng(dst: &mut [u8]) {
    #[cfg(target_os = "linux")]
    {
        let mut off = 0usize;
        while off < dst.len() {
            // SAFETY: Valid mutable slice pointer and remaining length passed to `getrandom(2)`.
            let n = unsafe { getrandom(dst.as_mut_ptr().add(off), dst.len() - off, 0) };
            if n > 0 {
                off += n as usize;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        if off == dst.len() {
            return;
        }
    }
    #[cfg(target_os = "windows")]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        if let Ok(len_u32) = u32::try_from(dst.len()) {
            // SAFETY: Valid mutable buffer passed to Windows `BCryptGenRandom`.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    dst.as_mut_ptr(),
                    len_u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status == 0 {
                return;
            }
        }
    }
    #[cfg(unix)]
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(dst).is_ok()
    {
        return;
    }
    panic!("tektite-auth: OS CSPRNG unavailable; refusing weak fallback");
}

fn random_bytes_16() -> [u8; 16] {
    let mut dst = [0u8; 16];
    fill_csprng(&mut dst);
    dst
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
    }
    s
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let b = hex.as_bytes();
    if !b.len().is_multiple_of(2) || !b.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[c0, c1] in b.as_chunks::<2>().0 {
        let hi = (c0 as char).to_digit(16)?;
        let lo = (c1 as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn b64url_encode_nopad(data: &[u8]) -> String {
    let enc = base64_encode(data, true);
    let s = String::from_utf8_lossy(&enc);
    s.trim_end_matches('=').to_string()
}

// ============================================================================
// 2. Password Hashing, HS256 JWTs, Signed Cookies, Basic/Bearer, & RBAC
// ============================================================================

fn random_bytes_32() -> [u8; 32] {
    let mut dst = [0u8; 32];
    fill_csprng(&mut dst);
    dst
}

fn b64std_encode_nopad(data: &[u8]) -> String {
    let enc = base64_encode(data, false);
    let s = String::from_utf8_lossy(&enc);
    s.trim_end_matches('=').to_string()
}

/// Hash a password with random 16-byte salt using PBKDF2-HMAC-SHA256 (`pbkdf2_sha256$iters$salt$dk`).
#[must_use]
pub fn auth_hash_password(password: &str) -> String {
    const DEFAULT_ITERS: u32 = 10_000;
    let salt = random_bytes_16();
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, DEFAULT_ITERS);
    format!(
        "pbkdf2_sha256${DEFAULT_ITERS}${}${}",
        hex_encode(&salt),
        hex_encode(&dk)
    )
}

/// Hash a password using memory-hard Argon2id v1.3 (RFC 9106) with OWASP 2024 default parameters:
/// `$argon2id$v=19$m=19456,t=2,p=1$<salt_b64>$<tag_b64>` (19 MiB, 2 passes, 1 lane).
#[must_use]
pub fn auth_hash_password_argon2(password: &str) -> String {
    auth_hash_password_argon2_params(password, 19_456, 2)
}

/// Hash a password using Argon2id v1.3 with caller-chosen cost parameters (clamped to safe bounds).
#[must_use]
pub fn auth_hash_password_argon2_params(password: &str, m_kib: i64, t_cost: i64) -> String {
    let m = m_kib.clamp(8, 65_536) as u32;
    let t = t_cost.clamp(1, 16) as u32;
    let salt = random_bytes_16();
    let tag = argon2id_raw(password.as_bytes(), &salt, m, t);
    format!(
        "$argon2id$v=19$m={m},t={t},p=1${}${}",
        b64std_encode_nopad(&salt),
        b64std_encode_nopad(&tag)
    )
}

fn verify_argon2id_phc(password: &str, encoded: &str) -> i64 {
    // Format: $argon2id$v=19$m=...,t=...,p=...$<salt_b64>$<tag_b64>
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" || parts[2] != "v=19" {
        return 0;
    }
    let mut m_kib: u32 = 0;
    let mut t_cost: u32 = 0;
    let mut p_lanes: u32 = 0;
    for kv in parts[3].split(',') {
        let Some((k, v)) = kv.split_once('=') else {
            return 0;
        };
        let Ok(n) = v.parse::<u32>() else {
            return 0;
        };
        match k {
            "m" => m_kib = n,
            "t" => t_cost = n,
            "p" => p_lanes = n,
            _ => return 0,
        }
    }
    // Strict DoS bounds: 8 KiB..=64 MiB, 1..=16 passes, p=1
    if !(8..=65_536).contains(&m_kib) || !(1..=16).contains(&t_cost) || p_lanes != 1 {
        return 0;
    }
    let mut salt_buf = [0u8; 64];
    let Some(salt_n) = b64url_decode_stack(parts[4], &mut salt_buf) else {
        return 0;
    };
    if salt_n < 8 {
        return 0;
    }
    let mut tag_buf = [0u8; 64];
    let Some(tag_n) = b64url_decode_stack(parts[5], &mut tag_buf) else {
        return 0;
    };
    if tag_n != 32 {
        return 0;
    }
    let actual = argon2id_raw(password.as_bytes(), &salt_buf[..salt_n], m_kib, t_cost);
    i64::from(const_eq_bytes(&actual, &tag_buf[..32]))
}

/// Verify a password against an encoded Argon2id PHC (`$argon2id$v=19$...`) OR
/// PBKDF2-HMAC-SHA256 (`pbkdf2_sha256$iters$salt$dk`) hash in constant time.
pub fn auth_verify_password(password: &str, encoded: &str) -> i64 {
    if encoded.starts_with("$argon2id$") {
        return verify_argon2id_phc(password, encoded);
    }
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return 0;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return 0;
    };
    if iters == 0 || iters > 1_000_000 {
        return 0;
    }
    let Some(salt) = hex_decode(parts[2]) else {
        return 0;
    };
    let Some(expected) = hex_decode(parts[3]) else {
        return 0;
    };
    let actual = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iters);
    i64::from(const_eq_bytes(&actual, &expected))
}

fn build_jwt_payload(claims_json: &str, now: i64, ttl_secs: i64) -> String {
    let trimmed = claims_json.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') && ttl_secs > 0 {
        let inner = trimmed[1..trimmed.len() - 1].trim();
        let has_iat = extract_json_top_level_i64_strict(trimmed, "iat")
            .ok()
            .flatten()
            .is_some();
        let has_exp = extract_json_top_level_i64_strict(trimmed, "exp")
            .ok()
            .flatten()
            .is_some();
        let mut out = String::with_capacity(trimmed.len() + 40);
        out.push('{');
        if !inner.is_empty() {
            out.push_str(inner);
        }
        if !has_iat {
            if out.len() > 1 {
                out.push(',');
            }
            out.push_str(&format!("\"iat\":{now}"));
        }
        if !has_exp {
            if out.len() > 1 {
                out.push(',');
            }
            let exp = now.saturating_add(ttl_secs);
            out.push_str(&format!("\"exp\":{exp}"));
        }
        out.push('}');
        out
    } else if trimmed.is_empty() {
        format!("{{\"iat\":{now}}}")
    } else {
        trimmed.to_string()
    }
}

/// Sign a JSON claims object as an HS256 JWT, automatically injecting `iat` and `exp` (if `ttl_secs > 0`).
#[must_use]
pub fn auth_jwt_sign(claims_json: &str, secret: &str, ttl_secs: i64) -> String {
    let hdr_b64 = b64url_encode_nopad(br#"{"alg":"HS256","typ":"JWT"}"#);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0i64, |d| d.as_secs() as i64);
    let payload_str = build_jwt_payload(claims_json, now, ttl_secs);
    let pay_b64 = b64url_encode_nopad(payload_str.as_bytes());
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    let sig_b64 = b64url_encode_nopad(&sig);
    format!("{signing_input}.{sig_b64}")
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' | b'+' => Some(62),
        b'_' | b'/' => Some(63),
        _ => None,
    }
}

/// Zero-allocation stack-buffered base64url decoder (supports padded or unpadded inputs).
fn b64url_decode_stack(src: &str, dst: &mut [u8]) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut len = bytes.len();
    while len > 0 && bytes[len - 1] == b'=' {
        len -= 1;
    }
    let mut out = 0usize;
    let mut i = 0usize;
    while i + 4 <= len {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        let c = b64url_val(bytes[i + 2])?;
        let d = b64url_val(bytes[i + 3])?;
        if out + 3 > dst.len() {
            return None;
        }
        dst[out] = (a << 2) | (b >> 4);
        dst[out + 1] = (b << 4) | (c >> 2);
        dst[out + 2] = (c << 6) | d;
        out += 3;
        i += 4;
    }
    let rem = len - i;
    if rem == 2 {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        if out + 1 > dst.len() {
            return None;
        }
        dst[out] = (a << 2) | (b >> 4);
        out += 1;
    } else if rem == 3 {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        let c = b64url_val(bytes[i + 2])?;
        if out + 2 > dst.len() {
            return None;
        }
        dst[out] = (a << 2) | (b >> 4);
        dst[out + 1] = (b << 4) | (c >> 2);
        out += 2;
    } else if rem == 1 {
        return None;
    }
    Some(out)
}

fn b64url_strict_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict canonical unpadded RFC 4648 §5 base64url decoder for JWTs:
/// rejects `+`, `/`, `=`, and non-zero trailing unused bits (eliminates base64 malleability).
fn b64url_decode_strict(src: &str, dst: &mut [u8]) -> Option<usize> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = 0usize;
    let mut i = 0usize;
    while i + 4 <= len {
        let a = b64url_strict_val(bytes[i])?;
        let b = b64url_strict_val(bytes[i + 1])?;
        let c = b64url_strict_val(bytes[i + 2])?;
        let d = b64url_strict_val(bytes[i + 3])?;
        if out + 3 > dst.len() {
            return None;
        }
        dst[out] = (a << 2) | (b >> 4);
        dst[out + 1] = (b << 4) | (c >> 2);
        dst[out + 2] = (c << 6) | d;
        out += 3;
        i += 4;
    }
    let rem = len - i;
    if rem == 2 {
        let a = b64url_strict_val(bytes[i])?;
        let b = b64url_strict_val(bytes[i + 1])?;
        if (b & 0x0f) != 0 || out + 1 > dst.len() {
            return None;
        }
        dst[out] = (a << 2) | (b >> 4);
        out += 1;
    } else if rem == 3 {
        let a = b64url_strict_val(bytes[i])?;
        let b = b64url_strict_val(bytes[i + 1])?;
        let c = b64url_strict_val(bytes[i + 2])?;
        if (c & 0x03) != 0 || out + 2 > dst.len() {
            return None;
        }
        dst[out] = (a << 2) | (b >> 4);
        dst[out + 1] = (b << 4) | (c >> 2);
        out += 2;
    } else if rem == 1 {
        return None;
    }
    Some(out)
}

/// Fast zero-alloc JSON-aware scanner for a top-level numeric field (e.g. `"exp"` or `"nbf"`).
/// Scans the entire top-level object and returns `Err(())` if the key appears MORE than once
/// (prevents duplicate-`"exp"` claim override attacks) or has a non-integer value!
fn extract_json_top_level_i64_strict(pay: &str, want_key: &str) -> Result<Option<i64>, ()> {
    let b = pay.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let skip_str = |i: &mut usize| -> Option<(usize, usize)> {
        if *i >= b.len() || b[*i] != b'"' {
            return None;
        }
        *i += 1;
        let start = *i;
        while *i < b.len() {
            if b[*i] == b'\\' {
                *i += 2;
            } else if b[*i] == b'"' {
                let end = *i;
                *i += 1;
                return Some((start, end));
            } else {
                *i += 1;
            }
        }
        None
    };

    skip_ws(&mut i);
    if i >= b.len() || b[i] != b'{' {
        return Err(());
    }
    i += 1;

    let mut found: Option<i64> = None;
    loop {
        skip_ws(&mut i);
        if i >= b.len() {
            return Err(());
        }
        if b[i] == b'}' {
            return Ok(found);
        }
        let (ks, ke) = skip_str(&mut i).ok_or(())?;
        let key = &pay[ks..ke];
        // Reject any escaped top-level key (e.g. "\u0065xp") to eliminate parser differentials
        if key.as_bytes().contains(&b'\\') {
            return Err(());
        }
        skip_ws(&mut i);
        if i >= b.len() || b[i] != b':' {
            return Err(());
        }
        i += 1;
        skip_ws(&mut i);
        if i >= b.len() {
            return Err(());
        }

        if key == want_key {
            if found.is_some() {
                // Duplicate top-level security claim (e.g., two "exp" fields) -> reject!
                return Err(());
            }
            let start = i;
            if b[i] == b'-' {
                i += 1;
            }
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i == start {
                return Err(());
            }
            let v = pay[start..i].parse::<i64>().map_err(|_| ())?;
            found = Some(v);
        } else {
            // Skip value cleanly (string, nested object/array, or primitive)
            match b[i] {
                b'"' => {
                    skip_str(&mut i).ok_or(())?;
                }
                b'{' | b'[' => {
                    let mut depth = 0i32;
                    while i < b.len() {
                        match b[i] {
                            b'"' => {
                                skip_str(&mut i).ok_or(())?;
                                continue;
                            }
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    if depth != 0 {
                        return Err(());
                    }
                }
                _ => {
                    while i < b.len() && !matches!(b[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
                    {
                        i += 1;
                    }
                }
            }
        }
        skip_ws(&mut i);
        if i < b.len() && b[i] == b',' {
            i += 1;
        } else if i < b.len() && b[i] == b'}' {
            return Ok(found);
        } else {
            return Err(());
        }
    }
}

/// Zero-alloc JSON-aware top-level string field extractor.
/// Returns `Some(Ok(slice))` if found with no escapes, `Some(Err(()))` if found with escapes
/// (caller can fall back to `parse_json_str`), or `None` if absent.
fn extract_json_top_level_str_raw<'a>(
    json: &'a str,
    want_key: &str,
) -> Option<Result<&'a str, ()>> {
    let b = json.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let skip_str = |i: &mut usize| -> Option<(usize, usize, bool)> {
        if *i >= b.len() || b[*i] != b'"' {
            return None;
        }
        *i += 1;
        let start = *i;
        let mut has_esc = false;
        while *i < b.len() {
            if b[*i] == b'\\' {
                has_esc = true;
                *i += 2;
            } else if b[*i] == b'"' {
                let end = *i;
                *i += 1;
                return Some((start, end, has_esc));
            } else {
                *i += 1;
            }
        }
        None
    };

    skip_ws(&mut i);
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    i += 1;

    let mut found: Option<Result<&'a str, ()>> = None;
    loop {
        skip_ws(&mut i);
        if i >= b.len() || b[i] == b'}' {
            return found;
        }
        let (ks, ke, kesc) = skip_str(&mut i)?;
        let key = &json[ks..ke];
        if kesc {
            return Some(Err(()));
        }
        skip_ws(&mut i);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i += 1;
        skip_ws(&mut i);
        if i >= b.len() {
            return None;
        }

        let is_target = key == want_key;
        if is_target && found.is_some() {
            return Some(Err(()));
        }
        match b[i] {
            b'"' => {
                let (vs, ve, vesc) = skip_str(&mut i)?;
                if is_target {
                    found = Some(if vesc { Err(()) } else { Ok(&json[vs..ve]) });
                }
            }
            b'{' | b'[' => {
                let mut depth = 0i32;
                while i < b.len() {
                    match b[i] {
                        b'"' => {
                            skip_str(&mut i)?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                if is_target {
                    found = Some(Err(()));
                }
            }
            _ => {
                let start = i;
                while i < b.len() && !matches!(b[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                    i += 1;
                }
                if is_target {
                    let raw = &json[start..i];
                    if raw == "null" {
                        found = Some(Ok(""));
                    } else {
                        found = Some(Ok(raw));
                    }
                }
            }
        }
        skip_ws(&mut i);
        if i < b.len() && b[i] == b',' {
            i += 1;
        } else if i < b.len() && b[i] == b'}' {
            return found;
        } else {
            return None;
        }
    }
}

/// Strictly verify top-level `"alg":<want_alg>` in decoded JWT header JSON with ZERO heap allocations.
/// Rejects escaped keys (e.g. `"\u0061lg"`), duplicate `"alg"` keys, `alg:none`, and cross-alg confusion.
fn jwt_header_is_strict_alg(hdr_str: &str, want_alg: &str) -> bool {
    matches!(extract_json_top_level_str_raw(hdr_str, "alg"), Some(Ok(v)) if v == want_alg)
}

fn jwt_header_is_strict_hs256(hdr_str: &str) -> bool {
    jwt_header_is_strict_alg(hdr_str, "HS256")
}

/// Zero-allocation HS256 JWT verifier writing the verified JSON payload into `out`.
pub fn auth_jwt_verify_into(token: &str, secret: &str, out: &mut String) {
    out.clear();
    if secret.is_empty() {
        return;
    }
    let trimmed = token.trim();
    let Some(dot1) = trimmed.find('.') else {
        return;
    };
    let rest = &trimmed[dot1 + 1..];
    let Some(rel_dot2) = rest.find('.') else {
        return;
    };
    let dot2 = dot1 + 1 + rel_dot2;
    if trimmed[dot2 + 1..].contains('.') {
        return;
    }
    let hdr_b64 = &trimmed[..dot1];
    let pay_b64 = &trimmed[dot1 + 1..dot2];
    let sig_b64 = &trimmed[dot2 + 1..];

    let mut hdr_buf = [0u8; 256];
    let Some(hdr_n) = b64url_decode_strict(hdr_b64, &mut hdr_buf) else {
        return;
    };
    let Ok(hdr_str) = std::str::from_utf8(&hdr_buf[..hdr_n]) else {
        return;
    };
    if !jwt_header_is_strict_hs256(hdr_str) {
        return;
    }

    let mut sig_buf = [0u8; 64];
    let Some(sig_n) = b64url_decode_strict(sig_b64, &mut sig_buf) else {
        return;
    };
    let expected = hmac_sha256(secret.as_bytes(), &trimmed.as_bytes()[..dot2]);
    if !const_eq_bytes(&sig_buf[..sig_n], &expected) {
        return;
    }

    let mut pay_buf = [0u8; 4096];
    let Some(pay_n) = b64url_decode_strict(pay_b64, &mut pay_buf) else {
        return;
    };
    let Ok(pay_str) = std::str::from_utf8(&pay_buf[..pay_n]) else {
        return;
    };
    let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let now = dur.as_secs() as i64;
    match extract_json_top_level_i64_strict(pay_str, "exp") {
        Ok(Some(exp_ts)) if now >= exp_ts => return,
        Err(()) => return,
        _ => {}
    }
    match extract_json_top_level_i64_strict(pay_str, "nbf") {
        Ok(Some(nbf_ts)) if now < nbf_ts => return,
        Err(()) => return,
        _ => {}
    }
    out.push_str(pay_str);
}

/// Verify an HS256 JWT signature (constant-time) and `exp` claim. Returns verified JSON payload or `""`.
#[must_use]
pub fn auth_jwt_verify(token: &str, secret: &str) -> String {
    let mut out = String::new();
    auth_jwt_verify_into(token, secret, &mut out);
    out
}

/// Generate a fresh Ed25519 keypair encoded as `"<b64url_seed>:<b64url_pubkey>"` (RFC 8032).
#[must_use]
pub fn auth_ed25519_keypair() -> String {
    let seed = random_bytes_32();
    let pk = ed25519_public_key(&seed);
    format!(
        "{}:{}",
        b64url_encode_nopad(&seed),
        b64url_encode_nopad(&pk)
    )
}

/// Sign a JSON claims object as an asymmetric Ed25519 (`EdDSA`, RFC 8037) JWT.
/// `seed_b64` accepts either `"<b64url_seed>"` or `"<b64url_seed>:<b64url_pubkey>"`.
#[must_use]
pub fn auth_jwt_sign_ed25519(claims_json: &str, seed_b64: &str, ttl_secs: i64) -> String {
    let raw_seed = seed_b64
        .trim()
        .split_once(':')
        .map_or(seed_b64.trim(), |(s, _)| s.trim());
    let mut seed_buf = [0u8; 32];
    let Some(n) = b64url_decode_stack(raw_seed, &mut seed_buf) else {
        return String::new();
    };
    if n != 32 {
        return String::new();
    }
    let hdr_b64 = b64url_encode_nopad(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0i64, |d| d.as_secs() as i64);
    let payload_str = build_jwt_payload(claims_json, now, ttl_secs);
    let pay_b64 = b64url_encode_nopad(payload_str.as_bytes());
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    let sig = ed25519_sign(&seed_buf, signing_input.as_bytes());
    let sig_b64 = b64url_encode_nopad(&sig);
    format!("{signing_input}.{sig_b64}")
}

/// Zero-allocation Ed25519 (`EdDSA`) JWT verifier writing verified JSON payload into `out`.
/// `pubkey_b64` accepts either `"<b64url_pubkey>"` or `"<b64url_seed>:<b64url_pubkey>"`.
pub fn auth_jwt_verify_ed25519_into(token: &str, pubkey_b64: &str, out: &mut String) {
    out.clear();
    let raw_pk = pubkey_b64
        .trim()
        .split_once(':')
        .map_or(pubkey_b64.trim(), |(_, p)| p.trim());
    let mut pk = [0u8; 32];
    let Some(pk_n) = b64url_decode_stack(raw_pk, &mut pk) else {
        return;
    };
    if pk_n != 32 {
        return;
    }
    let trimmed = token.trim();
    let Some(dot1) = trimmed.find('.') else {
        return;
    };
    let rest = &trimmed[dot1 + 1..];
    let Some(rel_dot2) = rest.find('.') else {
        return;
    };
    let dot2 = dot1 + 1 + rel_dot2;
    if trimmed[dot2 + 1..].contains('.') {
        return;
    }
    let hdr_b64 = &trimmed[..dot1];
    let pay_b64 = &trimmed[dot1 + 1..dot2];
    let sig_b64 = &trimmed[dot2 + 1..];

    let mut hdr_buf = [0u8; 256];
    let Some(hdr_n) = b64url_decode_strict(hdr_b64, &mut hdr_buf) else {
        return;
    };
    let Ok(hdr_str) = std::str::from_utf8(&hdr_buf[..hdr_n]) else {
        return;
    };
    if !jwt_header_is_strict_alg(hdr_str, "EdDSA") {
        return;
    }

    let mut sig = [0u8; 64];
    let Some(sig_n) = b64url_decode_strict(sig_b64, &mut sig) else {
        return;
    };
    if sig_n != 64 {
        return;
    }
    if !ed25519_verify(&pk, &trimmed.as_bytes()[..dot2], &sig) {
        return;
    }

    let mut pay_buf = [0u8; 4096];
    let Some(pay_n) = b64url_decode_strict(pay_b64, &mut pay_buf) else {
        return;
    };
    let Ok(pay_str) = std::str::from_utf8(&pay_buf[..pay_n]) else {
        return;
    };
    let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let now = dur.as_secs() as i64;
    match extract_json_top_level_i64_strict(pay_str, "exp") {
        Ok(Some(exp_ts)) if now >= exp_ts => return,
        Err(()) => return,
        _ => {}
    }
    match extract_json_top_level_i64_strict(pay_str, "nbf") {
        Ok(Some(nbf_ts)) if now < nbf_ts => return,
        Err(()) => return,
        _ => {}
    }
    out.push_str(pay_str);
}

#[must_use]
pub fn auth_jwt_verify_ed25519(token: &str, pubkey_b64: &str) -> String {
    let mut out = String::new();
    auth_jwt_verify_ed25519_into(token, pubkey_b64, &mut out);
    out
}

// --- Pure-Rust RFC 8017 §8.2.2 RS256 (RSASSA-PKCS1-v1_5 + SHA-256) JWK Verifier ---

fn b64url_decode_vec_strict(src: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let max_in = (max_bytes * 4).div_ceil(3) + 4;
    if src.len() > max_in {
        return None;
    }
    let mut buf = vec![0u8; max_bytes];
    let n = b64url_decode_strict(src, &mut buf)?;
    buf.truncate(n);
    Some(buf)
}

fn be_bytes_to_limbs(be: &[u8], m: usize) -> Vec<u64> {
    let mut limbs = vec![0u64; m];
    let n = be.len();
    for (i, &b) in be.iter().enumerate() {
        let pos = n - 1 - i;
        let li = pos / 8;
        let shift = (pos % 8) * 8;
        if li < m {
            limbs[li] |= u64::from(b) << shift;
        }
    }
    limbs
}

fn limbs_to_be_bytes(limbs: &[u64], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    for (i, slot) in out.iter_mut().enumerate() {
        let pos = out_len - 1 - i;
        let li = pos / 8;
        let shift = (pos % 8) * 8;
        if li < limbs.len() {
            *slot = ((limbs[li] >> shift) & 0xFF) as u8;
        }
    }
    out
}

fn cmp_limbs(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in (0..a.len().max(b.len())).rev() {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn sub_limbs_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow: u128 = 0;
    for j in 0..a.len() {
        let lhs = u128::from(a[j]);
        let rhs = u128::from(b[j]) + borrow;
        if lhs >= rhs {
            a[j] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            a[j] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
}

/// CIOS Montgomery multiplication: computes `(a * b * R^-1) mod n` where `R = 2^(64*m)`.
fn mont_mul(a: &[u64], b: &[u64], n: &[u64], n0_prime: u64) -> Vec<u64> {
    let m = n.len();
    let mut t = vec![0u64; m + 2];
    for &bi in b.iter().take(m) {
        let mut c: u128 = 0;
        for j in 0..m {
            let sum = u128::from(t[j]) + u128::from(a[j]) * u128::from(bi) + c;
            t[j] = sum as u64;
            c = sum >> 64;
        }
        let sum = u128::from(t[m]) + c;
        t[m] = sum as u64;
        t[m + 1] = (sum >> 64) as u64;

        let u = t[0].wrapping_mul(n0_prime);
        let mut c2: u128 = (u128::from(t[0]) + u128::from(u) * u128::from(n[0])) >> 64;
        for j in 1..m {
            let sum = u128::from(t[j]) + u128::from(u) * u128::from(n[j]) + c2;
            t[j - 1] = sum as u64;
            c2 = sum >> 64;
        }
        let sum = u128::from(t[m]) + c2;
        t[m - 1] = sum as u64;
        t[m] = t[m + 1].wrapping_add((sum >> 64) as u64);
        t[m + 1] = 0;
    }
    if t[m] != 0 || cmp_limbs(&t[..m], n) != std::cmp::Ordering::Less {
        sub_limbs_in_place(&mut t[..m], n);
    }
    t.truncate(m);
    t
}

/// Verify an RFC 8017 §8.2.2 RSASSA-PKCS1-v1_5 SHA-256 signature using big-endian JWK `(n, e)`.
/// Enforces 2048..=8192-bit odd modulus, odd exponent `e >= 3`, exact signature length `k`,
/// `sig < n`, and constant-time comparison against the full EMSA-PKCS1-v1_5 DigestInfo block.
pub fn rsa_pkcs1_sha256_verify(n_be: &[u8], e_be: &[u8], msg: &[u8], sig_be: &[u8]) -> bool {
    const SHA256_DIGEST_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    // Strip leading zero bytes from JWK unsigned big-endian integers
    let n_trim = match n_be.iter().position(|&b| b != 0) {
        Some(pos) => &n_be[pos..],
        None => return false,
    };
    let e_trim = match e_be.iter().position(|&b| b != 0) {
        Some(pos) => &e_be[pos..],
        None => return false,
    };
    let k = n_trim.len();
    let bit_len = (k - 1) * 8 + (8 - n_trim[0].leading_zeros() as usize);
    if !(2048..=8192).contains(&bit_len) || (n_trim[k - 1] & 1) == 0 {
        return false;
    }
    if e_trim.is_empty() || e_trim.len() > 8 {
        return false;
    }
    let mut e_val: u64 = 0;
    for &b in e_trim {
        e_val = (e_val << 8) | u64::from(b);
    }
    if e_val < 3 || (e_val & 1) == 0 {
        return false;
    }
    if sig_be.len() != k {
        return false;
    }

    let m = k.div_ceil(8);
    let n_limbs = be_bytes_to_limbs(n_trim, m);
    let s_limbs = be_bytes_to_limbs(sig_be, m);
    if cmp_limbs(&s_limbs, &n_limbs) != std::cmp::Ordering::Less {
        return false;
    }

    // Compute n0_prime = -n[0]^(-1) mod 2^64 via 6 Newton-Raphson iterations
    let n0 = n_limbs[0];
    let mut inv: u64 = 1;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
    }
    let n0_prime = inv.wrapping_neg();

    // Compute R^2 mod n by repeated doubling of 1 (`2 * 64 * m` doublings)
    let mut r2 = vec![0u64; m];
    r2[0] = 1;
    let total_bits = m * 64 * 2;
    for _ in 0..total_bits {
        let mut carry = 0u64;
        for limb in &mut r2 {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || cmp_limbs(&r2, &n_limbs) != std::cmp::Ordering::Less {
            sub_limbs_in_place(&mut r2, &n_limbs);
        }
    }

    let mut one = vec![0u64; m];
    one[0] = 1;
    let s_mont = mont_mul(&s_limbs, &r2, &n_limbs, n0_prime);
    let mut acc = mont_mul(&one, &r2, &n_limbs, n0_prime);
    let top_bit = 63 - e_val.leading_zeros();
    for bit_idx in (0..=top_bit).rev() {
        acc = mont_mul(&acc, &acc, &n_limbs, n0_prime);
        if ((e_val >> bit_idx) & 1) != 0 {
            acc = mont_mul(&acc, &s_mont, &n_limbs, n0_prime);
        }
    }
    let em_limbs = mont_mul(&acc, &one, &n_limbs, n0_prime);
    let em = limbs_to_be_bytes(&em_limbs, k);

    // Construct exact expected EMSA-PKCS1-v1_5 block: 0x00 || 0x01 || 0xFF..0xFF || 0x00 || DigestInfo || H
    let digest = sha256_raw(msg);
    let t_len = SHA256_DIGEST_INFO.len() + digest.len(); // 51 bytes
    if k < t_len + 11 {
        return false;
    }
    let ps_len = k - t_len - 3;
    let mut expected = vec![0xFFu8; k];
    expected[0] = 0x00;
    expected[1] = 0x01;
    expected[2 + ps_len] = 0x00;
    expected[3 + ps_len..3 + ps_len + SHA256_DIGEST_INFO.len()]
        .copy_from_slice(&SHA256_DIGEST_INFO);
    expected[3 + ps_len + SHA256_DIGEST_INFO.len()..].copy_from_slice(&digest);

    const_eq_bytes(&em, &expected)
}

/// Verify an asymmetric RS256 (RSASSA-PKCS1-v1_5 SHA-256) JWT against a JWK public key `(n_b64url, e_b64url)`.
/// Strictly enforces header `alg == "RS256"` (immune to `alg:none`/HS256 confusion) and validates `exp`/`nbf`.
/// Writes verified claims JSON into `out` (or leaves `out` empty on any failure).
pub fn auth_jwt_verify_rs256_jwk_into(
    token: &str,
    n_b64url: &str,
    e_b64url: &str,
    out: &mut String,
) {
    out.clear();
    let trimmed = token.trim();
    let Some(dot1) = trimmed.find('.') else {
        return;
    };
    let rest = &trimmed[dot1 + 1..];
    let Some(rel_dot2) = rest.find('.') else {
        return;
    };
    let dot2 = dot1 + 1 + rel_dot2;
    if trimmed[dot2 + 1..].contains('.') {
        return;
    }
    let hdr_b64 = &trimmed[..dot1];
    let pay_b64 = &trimmed[dot1 + 1..dot2];
    let sig_b64 = &trimmed[dot2 + 1..];

    let mut hdr_buf = [0u8; 2048];
    let Some(hdr_n) = b64url_decode_strict(hdr_b64, &mut hdr_buf) else {
        return;
    };
    let Ok(hdr_str) = std::str::from_utf8(&hdr_buf[..hdr_n]) else {
        return;
    };
    if !jwt_header_is_strict_alg(hdr_str, "RS256") {
        return;
    }

    let Some(n_bytes) = b64url_decode_vec_strict(n_b64url.trim().trim_end_matches('='), 1025)
    else {
        return;
    };
    let Some(e_bytes) = b64url_decode_vec_strict(e_b64url.trim().trim_end_matches('='), 16) else {
        return;
    };
    let Some(sig_bytes) = b64url_decode_vec_strict(sig_b64, 1024) else {
        return;
    };
    if !rsa_pkcs1_sha256_verify(&n_bytes, &e_bytes, &trimmed.as_bytes()[..dot2], &sig_bytes) {
        return;
    }

    let Some(pay_bytes) = b64url_decode_vec_strict(pay_b64, 16 * 1024) else {
        return;
    };
    let Ok(pay_str) = std::str::from_utf8(&pay_bytes) else {
        return;
    };
    let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let now = dur.as_secs() as i64;
    match extract_json_top_level_i64_strict(pay_str, "exp") {
        Ok(Some(exp_ts)) if now >= exp_ts => return,
        Err(()) => return,
        _ => {}
    }
    match extract_json_top_level_i64_strict(pay_str, "nbf") {
        Ok(Some(nbf_ts)) if now < nbf_ts => return,
        Err(()) => return,
        _ => {}
    }
    out.push_str(pay_str);
}

#[must_use]
pub fn auth_jwt_verify_rs256_jwk(token: &str, n_b64url: &str, e_b64url: &str) -> String {
    let mut out = String::new();
    auth_jwt_verify_rs256_jwk_into(token, n_b64url, e_b64url, &mut out);
    out
}

/// Zero-allocation domain-separated HMAC-SHA256 CSRF token generator bound to `session_id`.
pub fn auth_csrf_token_into(session_id: &str, secret: &str, out: &mut String) {
    out.clear();
    if session_id.is_empty() || secret.is_empty() {
        return;
    }
    const PREFIX: &[u8] = b"tk-csrf-v1:";
    let sb = session_id.as_bytes();
    let mac = if PREFIX.len() + sb.len() <= 512 {
        let mut msg = [0u8; 512];
        msg[..PREFIX.len()].copy_from_slice(PREFIX);
        msg[PREFIX.len()..PREFIX.len() + sb.len()].copy_from_slice(sb);
        hmac_sha256(secret.as_bytes(), &msg[..PREFIX.len() + sb.len()])
    } else {
        let mut msg = Vec::with_capacity(PREFIX.len() + sb.len());
        msg.extend_from_slice(PREFIX);
        msg.extend_from_slice(sb);
        hmac_sha256(secret.as_bytes(), &msg)
    };
    b64url_encode_nopad_into(&mac, out);
}

#[must_use]
pub fn auth_csrf_token(session_id: &str, secret: &str) -> String {
    let mut out = String::with_capacity(44);
    auth_csrf_token_into(session_id, secret, &mut out);
    out
}

/// Constant-time verification of a session-bound CSRF token. Returns 1 if valid, 0 otherwise.
pub fn auth_csrf_verify(token: &str, session_id: &str, secret: &str) -> i64 {
    if token.is_empty() || session_id.is_empty() || secret.is_empty() {
        return 0;
    }
    let mut expected = String::with_capacity(44);
    auth_csrf_token_into(session_id, secret, &mut expected);
    if expected.is_empty() {
        return 0;
    }
    i64::from(const_eq_bytes(token.trim().as_bytes(), expected.as_bytes()))
}

fn b64url_encode_nopad_into(data: &[u8], out: &mut String) {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8) | u32::from(data[i + 2]);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = u32::from(data[i]) << 16;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
    }
}

/// Zero-allocation HMAC-SHA256 signed session cookie creator writing `<b64url(val)>.<b64url(sig)>` into `out`.
pub fn auth_sign_cookie_into(value: &str, secret: &str, out: &mut String) {
    out.clear();
    b64url_encode_nopad_into(value.as_bytes(), out);
    let sig = hmac_sha256(secret.as_bytes(), out.as_bytes());
    out.push('.');
    b64url_encode_nopad_into(&sig, out);
}

/// Create an HMAC-SHA256 signed session cookie value `<b64url(val)>.<b64url(sig)>`.
#[must_use]
pub fn auth_sign_cookie(value: &str, secret: &str) -> String {
    let mut out = String::with_capacity(value.len() * 2 + 48);
    auth_sign_cookie_into(value, secret, &mut out);
    out
}

/// Zero-allocation HMAC-SHA256 signed cookie verifier writing the verified value into `out`.
pub fn auth_verify_cookie_into(signed: &str, secret: &str, out: &mut String) {
    out.clear();
    if secret.is_empty() {
        return;
    }
    let Some((val_b64, sig_b64)) = signed.trim().split_once('.') else {
        return;
    };
    if sig_b64.contains('.') {
        return;
    }
    let mut sig_buf = [0u8; 64];
    let Some(sig_n) = b64url_decode_stack(sig_b64, &mut sig_buf) else {
        return;
    };
    let expected = hmac_sha256(secret.as_bytes(), val_b64.as_bytes());
    if !const_eq_bytes(&sig_buf[..sig_n], &expected) {
        return;
    }
    let mut val_buf = [0u8; 1024];
    let Some(val_n) = b64url_decode_stack(val_b64, &mut val_buf) else {
        return;
    };
    if let Ok(s) = std::str::from_utf8(&val_buf[..val_n]) {
        out.push_str(s);
    }
}

/// Verify an HMAC-SHA256 signed session cookie value in constant time; returns original value or `""`.
#[must_use]
pub fn auth_verify_cookie(signed: &str, secret: &str) -> String {
    let mut out = String::new();
    auth_verify_cookie_into(signed, secret, &mut out);
    out
}

fn extract_auth_header_slice(raw_headers: &str) -> &str {
    for line in raw_headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("authorization")
        {
            return v.trim();
        }
    }
    ""
}

#[must_use]
pub fn auth_bearer_slice(raw_headers: &str) -> &str {
    let hdr = extract_auth_header_slice(raw_headers);
    if hdr.len() > 7 && hdr[..7].eq_ignore_ascii_case("bearer ") {
        hdr[7..].trim()
    } else {
        ""
    }
}

#[must_use]
pub fn auth_bearer(raw_headers: &str) -> String {
    auth_bearer_slice(raw_headers).to_string()
}

fn decode_basic_pair(raw_headers: &str) -> Option<(String, String)> {
    let hdr = extract_auth_header_slice(raw_headers);
    if hdr.len() <= 6 || !hdr[..6].eq_ignore_ascii_case("basic ") {
        return None;
    }
    let mut raw = [0u8; 512];
    let n = b64url_decode_stack(hdr[6..].trim(), &mut raw)?;
    let decoded = std::str::from_utf8(&raw[..n]).ok()?;
    let (u, p) = decoded.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

#[must_use]
pub fn auth_basic_user(raw_headers: &str) -> String {
    decode_basic_pair(raw_headers).map_or_else(String::new, |(u, _)| u)
}

#[must_use]
pub fn auth_basic_pass(raw_headers: &str) -> String {
    decode_basic_pair(raw_headers).map_or_else(String::new, |(_, p)| p)
}

/// Check RBAC role in verified JWT claims JSON (supports `"role":"admin"` or `"roles":["user","admin"]`).
pub fn auth_has_role(claims_json: &str, want_role: &str) -> i64 {
    let Ok(JVal::Obj(pairs)) = parse_json_str(claims_json) else {
        return 0;
    };
    for (k, v) in &pairs {
        if k == "role"
            && let JVal::Str(r) = v
            && r == want_role
        {
            return 1;
        }
        if k == "roles"
            && let JVal::Arr(arr) = v
            && arr
                .iter()
                .any(|item| matches!(item, JVal::Str(r) if r == want_role))
        {
            return 1;
        }
    }
    0
}

/// Check OAuth2 scope in verified JWT claims JSON (supports `"scope":"a b"` or `"scopes":["a","b"]`).
pub fn auth_has_scope(claims_json: &str, want_scope: &str) -> i64 {
    let Ok(JVal::Obj(pairs)) = parse_json_str(claims_json) else {
        return 0;
    };
    for (k, v) in &pairs {
        if k == "scope"
            && let JVal::Str(s) = v
            && s.split_whitespace().any(|tok| tok == want_scope)
        {
            return 1;
        }
        if k == "scopes"
            && let JVal::Arr(arr) = v
            && arr
                .iter()
                .any(|item| matches!(item, JVal::Str(s) if s == want_scope))
        {
            return 1;
        }
    }
    0
}

// ============================================================================
// 3. Web App Ergonomics: Form Parser, Cookies, XSS HTML Escape, ETag, JSON Get
// ============================================================================

fn url_decode_form(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[must_use]
pub fn web_form_get(body: &str, key: &str) -> String {
    for pair in body.trim().split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && url_decode_form(k) == key
        {
            return url_decode_form(v);
        }
    }
    String::new()
}

#[must_use]
pub fn web_cookie_get_slice<'a>(raw_headers: &'a str, name: &str) -> &'a str {
    for line in raw_headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("cookie")
        {
            for part in v.split(';') {
                if let Some((ck, cv)) = part.trim().split_once('=')
                    && ck.trim() == name
                {
                    return cv.trim();
                }
            }
        }
    }
    ""
}

#[must_use]
pub fn web_cookie_get(raw_headers: &str, name: &str) -> String {
    web_cookie_get_slice(raw_headers, name).to_string()
}

#[must_use]
pub fn web_cookie_set(name: &str, val: &str, max_age: i64, extra_flags: &str) -> String {
    // Strip CR, LF, NUL, and delimiter chars to prevent HTTP response splitting / cookie injection
    let safe_name: String = name
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0' | ';' | '=' | ' '))
        .collect();
    let safe_val: String = val
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0' | ';'))
        .collect();
    let safe_flags: String = extra_flags
        .trim()
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    let has_attr = |attr: &str, is_kv: bool| -> bool {
        safe_flags.split(';').any(|tok| {
            let t = tok.trim();
            if is_kv {
                t.as_bytes()
                    .get(..attr.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(attr.as_bytes()))
            } else {
                t.eq_ignore_ascii_case(attr)
            }
        })
    };
    let mut hdr = format!("Set-Cookie: {safe_name}={safe_val}");
    if !has_attr("path=", true) {
        hdr.push_str("; Path=/");
    }
    if !has_attr("httponly", false) {
        hdr.push_str("; HttpOnly");
    }
    if !has_attr("samesite=", true) {
        hdr.push_str("; SameSite=Lax");
    }
    if max_age >= 0 {
        hdr.push_str(&format!("; Max-Age={max_age}"));
    }
    if !safe_flags.is_empty() {
        hdr.push_str("; ");
        hdr.push_str(&safe_flags);
    }
    hdr.push_str("\r\n");
    hdr
}

pub fn web_html_escape_append(s: &str, out: &mut String) {
    if !s
        .bytes()
        .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    {
        out.push_str(s);
        return;
    }
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
}

pub fn web_html_escape_into(s: &str, out: &mut String) {
    out.clear();
    web_html_escape_append(s, out);
}

#[must_use]
pub fn web_html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    web_html_escape_into(s, &mut out);
    out
}

pub fn web_etag_into(body: &str, out: &mut String) {
    out.clear();
    let digest = sha256_raw(body.as_bytes());
    out.push('"');
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..8] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out.push('"');
}

#[must_use]
pub fn web_etag(body: &str) -> String {
    let mut out = String::with_capacity(18);
    web_etag_into(body, &mut out);
    out
}

/// Zero-allocation top-level JSON field extractor writing into `out` (falls back to full parser on escapes).
pub fn web_json_get_into(raw_json: &str, key: &str, out: &mut String) {
    out.clear();
    match extract_json_top_level_str_raw(raw_json, key) {
        Some(Ok(v)) => {
            out.push_str(v);
            return;
        }
        None => return,
        Some(Err(())) => {}
    }
    let Ok(JVal::Obj(pairs)) = parse_json_str(raw_json) else {
        return;
    };
    for (k, v) in pairs {
        if k == key {
            match v {
                JVal::Str(s) => out.push_str(&s),
                JVal::Int(n) => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{n}");
                }
                JVal::Float(f) => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{f}");
                }
                JVal::Bool(b) => out.push_str(if b { "true" } else { "false" }),
                _ => {}
            }
            return;
        }
    }
}

/// Extract a top-level string/number/bool field from a JSON object (zero-dep core runtime!).
#[must_use]
pub fn web_json_get(raw_json: &str, key: &str) -> String {
    let mut out = String::new();
    web_json_get_into(raw_json, key, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_pbkdf2_jwt_signed_cookie_rbac_and_html_escape_work() {
        // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let hashed = auth_hash_password("hunter2");
        assert!(hashed.starts_with("pbkdf2_sha256$"));
        assert_eq!(auth_verify_password("hunter2", &hashed), 1);
        assert_eq!(auth_verify_password("wrong", &hashed), 0);

        let tok = auth_jwt_sign(
            r#"{"sub":"alice","role":"admin","scope":"todos:read todos:write"}"#,
            "super-secret",
            3600,
        );
        let claims = auth_jwt_verify(&tok, "super-secret");
        assert!(!claims.is_empty());
        assert_eq!(web_json_get(&claims, "sub"), "alice");
        assert_eq!(auth_has_role(&claims, "admin"), 1);
        assert_eq!(auth_has_role(&claims, "viewer"), 0);
        assert_eq!(auth_has_scope(&claims, "todos:write"), 1);
        // Tampered token or wrong secret rejected
        assert_eq!(auth_jwt_verify(&tok, "wrong-secret"), "");
        assert_eq!(auth_jwt_verify(&format!("{tok}x"), "super-secret"), "");

        let sc = auth_sign_cookie("user=alice", "cookie-key");
        assert_eq!(auth_verify_cookie(&sc, "cookie-key"), "user=alice");
        assert_eq!(auth_verify_cookie(&sc, "bad-key"), "");

        assert_eq!(
            web_form_get("title=Buy+milk&prio=high", "title"),
            "Buy milk"
        );
        assert_eq!(
            web_cookie_get(
                "Host: x\r\nCookie: a=1; tk_session=abc.def\r\n",
                "tk_session"
            ),
            "abc.def"
        );
        assert_eq!(
            web_html_escape("<script>alert(\"x\")</script>"),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
        );
    }

    #[test]
    fn security_jwt_alg_exp_spoofing_cookie_crlf_and_http_smuggling_rejected() {
        // 1. JWT alg:none with "kid":"HS256" MUST be rejected even with matching HMAC!
        let hdr = b64url_encode_nopad(br#"{"alg":"none","kid":"HS256"}"#);
        let pay = b64url_encode_nopad(br#"{"sub":"admin","role":"admin","exp":9999999999}"#);
        let input = format!("{hdr}.{pay}");
        let sig = b64url_encode_nopad(&hmac_sha256(b"sec", input.as_bytes()));
        assert_eq!(auth_jwt_verify(&format!("{input}.{sig}"), "sec"), "");

        // 2. JWT embedded `"exp":9999999999` inside a string field MUST NOT bypass real expired `"exp":1`!
        let hdr_ok = b64url_encode_nopad(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay_spoof =
            b64url_encode_nopad(br#"{"bio":"\"exp\":9999999999","sub":"alice","exp":1}"#);
        let in2 = format!("{hdr_ok}.{pay_spoof}");
        let sig2 = b64url_encode_nopad(&hmac_sha256(b"sec", in2.as_bytes()));
        assert_eq!(auth_jwt_verify(&format!("{in2}.{sig2}"), "sec"), "");

        // 3. Empty secret fails closed for both JWT and signed cookies
        let valid_tok = auth_jwt_sign(r#"{"sub":"alice"}"#, "", 3600);
        assert_eq!(auth_jwt_verify(&valid_tok, ""), "");
        let sc = auth_sign_cookie("alice", "");
        assert_eq!(auth_verify_cookie(&sc, ""), "");

        // 4. CRLF response splitting stripped in Set-Cookie
        let evil_ck = web_cookie_set(
            "sid\r\nX-Evil: 1",
            "val\r\nSet-Cookie: admin=1",
            60,
            "Secure\r\nX-Injected: yes",
        );
        assert_eq!(evil_ck.matches("\r\n").count(), 1);
        assert!(!evil_ck.contains("X-Evil:") || !evil_ck.contains("\r\nX-Evil"));

        // 5. HTTP/1.1 anti-smuggling & integer overflow tests
        use crate::app_platform_core::validate_http_head;
        assert!(validate_http_head(b"GET / HTTP/1.1\r\nHost: x").is_ok());
        // usize::MAX Content-Length overflow -> 413
        assert_eq!(
            validate_http_head(b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551615"),
            Err((413, "Payload Too Large"))
        );
        // Conflicting duplicate Content-Length (CL.CL) -> 400
        assert_eq!(
            validate_http_head(b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10"),
            Err((400, "Bad Request"))
        );
        // Transfer-Encoding + Content-Length (TE.CL) -> 400
        assert_eq!(
            validate_http_head(
                b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked"
            ),
            Err((400, "Bad Request"))
        );
        // Negative / non-numeric Content-Length -> 400
        assert_eq!(
            validate_http_head(b"POST / HTTP/1.1\r\nContent-Length: -1"),
            Err((400, "Bad Request"))
        );
        // NUL byte & bare LF injection -> 400
        assert_eq!(
            validate_http_head(b"GET /\0 HTTP/1.1\r\nHost: x"),
            Err((400, "Bad Request"))
        );
        assert_eq!(
            validate_http_head(b"GET / HTTP/1.1\nHost: x"),
            Err((400, "Bad Request"))
        );
        // Header flood (> 128 headers) -> 431
        let mut flood = b"GET / HTTP/1.1".to_vec();
        for i in 0..140 {
            flood.extend_from_slice(format!("\r\nX-H{i}: v").as_bytes());
        }
        assert_eq!(
            validate_http_head(&flood),
            Err((431, "Request Header Fields Too Large"))
        );

        // 6. Per-key rate limiter isolation (IP A throttled does NOT affect IP B!)
        use crate::app_platform_core::{
            rate_limiter_allow_key, rate_limiter_new, web_cors_headers, web_proxy_forward,
        };
        let rl = rate_limiter_new(1, 2);
        assert_eq!(rate_limiter_allow_key(rl, "10.0.0.1"), 1);
        assert_eq!(rate_limiter_allow_key(rl, "10.0.0.1"), 1);
        assert_eq!(rate_limiter_allow_key(rl, "10.0.0.1"), 0);
        // Different IP still has full burst!
        assert_eq!(rate_limiter_allow_key(rl, "10.0.0.2"), 1);

        // 7. Reverse proxy CRLF injection blocked & CORS CRLF stripped
        assert!(
            web_proxy_forward("http://127.0.0.1:9", "GET", "/ok\r\nX-Evil: 1", "")
                .starts_with("400\n")
        );
        assert!(web_proxy_forward("http://127.0.0.1:9", "GET\r\n", "/ok", "").starts_with("400\n"));
        let cors = web_cors_headers("https://ok.dev\r\nX-Injected: 1");
        assert!(!cors.contains("\r\nX-Injected:"));
    }

    #[test]
    fn deterministic_fuzz_http_auth_cookie_form_json_never_panics() {
        use crate::app_platform_core::{validate_http_head, web_query};
        use crate::http_data_core::json_escape;

        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || -> u64 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };

        let mut buf = Vec::with_capacity(512);
        for iter in 0..4000u32 {
            let len = (next_u64() as usize) % 256;
            buf.clear();
            for _ in 0..len {
                buf.push((next_u64() & 0xff) as u8);
            }
            // Fuzz raw HTTP head validator with pure binary & mutated valid prefixes
            let _ = validate_http_head(&buf);
            if iter % 4 == 0 {
                let mut hybrid = b"POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: ".to_vec();
                hybrid.extend_from_slice(&buf);
                let _ = validate_http_head(&hybrid);
            }

            let s = String::from_utf8_lossy(&buf);
            let _ = auth_jwt_verify(&s, "fuzz-secret");
            let _ = auth_verify_cookie(&s, "fuzz-secret");
            let _ = auth_verify_password(&s, &s);
            let _ = auth_bearer(&s);
            let _ = auth_basic_user(&s);
            let _ = auth_has_role(&s, "admin");
            let _ = web_form_get(&s, "key");
            let _ = web_cookie_get(&s, "tk_hn_sess");
            let _ = web_query(&s, "p");
            let _ = web_json_get(&s, "sub");
            let esc_html = web_html_escape(&s);
            assert!(!esc_html.contains('<') && !esc_html.contains('>'));
            let esc_json = json_escape(&s);
            assert!(!esc_json.contains('\n') && !esc_json.contains('\r'));
            let ck = web_cookie_set(&s, &s, 60, &s);
            assert_eq!(ck.matches("\r\n").count(), 1);
        }
    }

    #[test]
    fn roadmap_argon2id_ed25519_csrf_chunked_multipart_router_and_proxy_ip() {
        // 1. Argon2id PHC hashing (OWASP 2024 19 MiB default + custom params), verification, and DoS parameter-cap rejection
        let a2 = auth_hash_password_argon2("correct-horse-battery");
        assert!(a2.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_eq!(auth_verify_password("correct-horse-battery", &a2), 1);
        assert_eq!(auth_verify_password("wrong-password", &a2), 0);
        let a2_fast = auth_hash_password_argon2_params("fast-pw", 1024, 1);
        assert!(a2_fast.starts_with("$argon2id$v=19$m=1024,t=1,p=1$"));
        assert_eq!(auth_verify_password("fast-pw", &a2_fast), 1);
        // Malicious huge m/t/p values rejected immediately (no OOM/CPU DoS)
        assert_eq!(
            auth_verify_password(
                "x",
                "$argon2id$v=19$m=9999999,t=2,p=1$aaaaaaaaaaaaaaaaaaaaaa$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
            0
        );
        assert_eq!(
            auth_verify_password(
                "x",
                "$argon2id$v=19$m=8192,t=999,p=1$aaaaaaaaaaaaaaaaaaaaaa$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
            0
        );
        assert_eq!(
            auth_verify_password("x", "pbkdf2_sha256$99999999$00112233$00112233"),
            0
        );

        // 2. Ed25519 (EdDSA) asymmetric JWTs & cross-algorithm confusion defense
        let kp = auth_ed25519_keypair();
        let (seed_b64, pk_b64) = kp.split_once(':').expect("keypair has seed:pk");
        let ed_tok = auth_jwt_sign_ed25519(r#"{"sub":"alice","role":"admin"}"#, seed_b64, 3600);
        assert!(!ed_tok.is_empty());
        let ed_claims = auth_jwt_verify_ed25519(&ed_tok, pk_b64);
        assert_eq!(web_json_get(&ed_claims, "sub"), "alice");
        assert_eq!(auth_has_role(&ed_claims, "admin"), 1);
        // Also works when passing full keypair string directly
        assert_eq!(
            web_json_get(&auth_jwt_verify_ed25519(&ed_tok, &kp), "sub"),
            "alice"
        );
        // Wrong key or tampered signature rejected
        let kp2 = auth_ed25519_keypair();
        assert_eq!(auth_jwt_verify_ed25519(&ed_tok, &kp2), "");
        assert_eq!(auth_jwt_verify_ed25519(&format!("{ed_tok}A"), pk_b64), "");
        // Cross-algorithm confusion: EdDSA token rejected by HS256 verifier,
        // and HS256 token signed with Ed25519 public key rejected by Ed25519 verifier!
        assert_eq!(auth_jwt_verify(&ed_tok, pk_b64), "");
        let hs_as_pk = auth_jwt_sign(r#"{"sub":"evil"}"#, pk_b64, 3600);
        assert_eq!(auth_jwt_verify_ed25519(&hs_as_pk, pk_b64), "");

        // 3. Built-in 1-line CSRF token helpers
        let csrf = auth_csrf_token("sess-123", "app-secret");
        assert_eq!(csrf.len(), 43);
        assert_eq!(auth_csrf_verify(&csrf, "sess-123", "app-secret"), 1);
        assert_eq!(auth_csrf_verify(&csrf, "sess-other", "app-secret"), 0);
        assert_eq!(auth_csrf_verify(&csrf, "sess-123", "wrong-secret"), 0);
        assert_eq!(auth_csrf_verify("", "sess-123", "app-secret"), 0);
        assert_eq!(auth_csrf_token("", "app-secret"), "");

        // 4. RFC 9112 Chunked Transfer-Encoding decoder & anti-smuggling
        use crate::app_platform_core::{
            ChunkDecode, HttpBodyMode, decode_chunked_body, validate_http_head_mode, web_match,
            web_multipart_filename, web_multipart_get, web_param, web_route, web_router_new,
        };
        assert!(matches!(
            validate_http_head_mode(b"POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked"),
            Ok(("POST", "/up", HttpBodyMode::Chunked, _))
        ));
        assert_eq!(
            validate_http_head_mode(
                b"POST /up HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked"
            ),
            Err((400, "Bad Request"))
        );
        let chunked_wire = b"5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\nX-Trailer: ok\r\n\r\nNEXT";
        match decode_chunked_body(chunked_wire) {
            ChunkDecode::Complete { body, consumed } => {
                assert_eq!(body, b"Hello World");
                assert_eq!(&chunked_wire[consumed..], b"NEXT");
            }
            other => panic!("expected Complete, got {other:?}"),
        }
        // Incomplete chunked returns Incomplete so epoll waits for more bytes
        assert_eq!(decode_chunked_body(b"5\r\nHel"), ChunkDecode::Incomplete);

        // 5. RFC 7578 multipart/form-data upload + filename traversal sanitization
        let ct = "multipart/form-data; boundary=----TekBound123";
        let mp_body = concat!(
            "------TekBound123\r\n",
            "Content-Disposition: form-data; name=\"title\"\r\n\r\n",
            "Ship Tektite\r\n",
            "------TekBound123\r\n",
            "Content-Disposition: form-data; name=\"avatar\"; filename=\"../../etc/evil\\photo.png\"\r\n",
            "Content-Type: image/png\r\n\r\n",
            "PNGDATA123\r\n",
            "------TekBound123--\r\n"
        );
        assert_eq!(web_multipart_get(ct, mp_body, "title"), "Ship Tektite");
        assert_eq!(web_multipart_get(ct, mp_body, "avatar"), "PNGDATA123");
        assert_eq!(web_multipart_filename(ct, mp_body, "avatar"), "photo.png");

        // 6. O(1) indexed router scaling to 1,000+ routes
        let r = web_router_new();
        for i in 0..1000 {
            web_route(
                r,
                "GET",
                &format!("/api/v1/resource/{i}"),
                &format!("h_{i}"),
            );
        }
        web_route(r, "GET", "/users/:id/posts/:pid", "user_post");
        assert_eq!(web_match(r, "GET", "/api/v1/resource/999"), "h_999");
        assert_eq!(web_match(r, "GET", "/users/42/posts/7"), "user_post");
        assert_eq!(web_param("id"), "42");
        assert_eq!(web_param("pid"), "7");
        assert_eq!(web_match(r, "POST", "/api/v1/resource/999"), "");
    }

    #[test]
    fn deep_audit_pass2_regression_guards() {
        use crate::app_platform_core::{
            rate_limiter_allow_key, rate_limiter_new, validate_http_head_mode,
            web_proxy_forward_safe,
        };
        use crate::crypto_kdf_ed25519::ed25519_verify;

        // 1. JSON recursion DoS guard (1000 nested arrays/objects MUST fail cleanly, never stack overflow!)
        let deep_arr = format!("{}{}", "[".repeat(1000), "]".repeat(1000));
        assert!(parse_json_str(&deep_arr).is_err());
        let deep_obj = format!(
            "{}{}",
            "{\"a\":".repeat(500),
            "1".to_string() + &"}".repeat(500)
        );
        assert!(parse_json_str(&deep_obj).is_err());

        // 2. HTTP/1.1 Host header strictness (missing or duplicate Host -> 400 Bad Request)
        assert_eq!(
            validate_http_head_mode(b"GET / HTTP/1.1\r\nUser-Agent: x"),
            Err((400, "Bad Request"))
        );
        assert_eq!(
            validate_http_head_mode(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b"),
            Err((400, "Bad Request"))
        );
        // HTTP/1.0 without Host still accepted
        assert!(validate_http_head_mode(b"GET / HTTP/1.0\r\nUser-Agent: x").is_ok());

        // 3. JWT duplicate "exp" claim MUST be rejected!
        let hdr = b64url_encode_nopad(br#"{"alg":"HS256","typ":"JWT"}"#);
        let dup_pay = b64url_encode_nopad(br#"{"sub":"alice","exp":9999999999,"exp":1}"#);
        let inp = format!("{hdr}.{dup_pay}");
        let sig = b64url_encode_nopad(&hmac_sha256(b"secret", inp.as_bytes()));
        assert_eq!(auth_jwt_verify(&format!("{inp}.{sig}"), "secret"), "");

        // 4. JWT non-canonical Base64url ('+' / '/' / padding) rejected!
        assert_eq!(auth_jwt_verify(&format!("{inp}.{sig}="), "secret"), "");

        // 5. Ed25519 small-order public key (identity point) & non-canonical y >= 2^255-19 rejected!
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        let mut fake_sig = [0u8; 64];
        fake_sig[0] = 1; // R = identity, S = 0 -> satisfies 0*B = R + k*identity mathematically!
        assert!(
            !ed25519_verify(&identity_pk, b"forged", &fake_sig),
            "small-order identity public key MUST be rejected!"
        );
        let non_canon_y = [0xffu8; 32]; // y >= 2^255 - 19
        assert!(!ed25519_verify(&non_canon_y, b"msg", &fake_sig));

        // 6. Rate-limiter saturation MUST NOT wipe actively throttled buckets!
        let rl = rate_limiter_new(1, 1);
        assert_eq!(rate_limiter_allow_key(rl, "attacker-ip"), 1);
        assert_eq!(rate_limiter_allow_key(rl, "attacker-ip"), 0); // throttled!
        for i in 0..16_500u32 {
            let _ = rate_limiter_allow_key(rl, &format!("flood-{i}"));
        }
        // Attacker bucket MUST STILL be throttled after 16,500 flood keys!
        assert_eq!(rate_limiter_allow_key(rl, "attacker-ip"), 0);

        // 7. Cookie SameSite deduplication (no duplicate SameSite=Lax when SameSite=Strict passed)
        let ck = web_cookie_set("sid", "abc", 60, "SameSite=Strict; Secure");
        assert_eq!(ck.matches("SameSite=").count(), 1, "dup SameSite: {ck}");
        assert!(ck.contains("SameSite=Strict") && ck.contains("Secure"));

        // 8. SSRF-hardened proxy forwarder blocks cloud metadata, loopback, and https:// downgrade!
        assert!(
            web_proxy_forward_safe("http://169.254.169.254", "GET", "/latest/meta-data/", "")
                .starts_with("403\n")
        );
        assert!(
            web_proxy_forward_safe("http://127.0.0.1:8080", "GET", "/admin", "")
                .starts_with("403\n")
        );
        #[cfg(not(feature = "tls"))]
        assert!(web_proxy_forward_safe("https://example.com", "GET", "/", "").starts_with("501\n"));
        #[cfg(feature = "tls")]
        assert!(
            web_proxy_forward_safe("https://169.254.169.254", "GET", "/latest/meta-data/", "")
                .starts_with("403\n")
        );

        // 9. Pass-3: Unicode-escaped JWT keys ("\u0061lg" / "\u0065xp") rejected in JWTs,
        //    while normal app JSON `web_json_get` still decodes escaped keys cleanly!
        let esc_hdr = b64url_encode_nopad(br#"{"\u0061lg":"none","alg":"HS256"}"#);
        let ok_pay = b64url_encode_nopad(br#"{"sub":"alice","exp":9999999999}"#);
        let esc_in1 = format!("{esc_hdr}.{ok_pay}");
        let esc_sig1 = b64url_encode_nopad(&hmac_sha256(b"secret", esc_in1.as_bytes()));
        assert_eq!(
            auth_jwt_verify(&format!("{esc_in1}.{esc_sig1}"), "secret"),
            ""
        );

        let esc_pay = b64url_encode_nopad(br#"{"sub":"alice","\u0065xp":1}"#);
        let esc_in2 = format!("{hdr}.{esc_pay}");
        let esc_sig2 = b64url_encode_nopad(&hmac_sha256(b"secret", esc_in2.as_bytes()));
        assert_eq!(
            auth_jwt_verify(&format!("{esc_in2}.{esc_sig2}"), "secret"),
            ""
        );
        assert_eq!(web_json_get(r#"{"\u0061":"ok"}"#, "a"), "ok");

        // 10. Pass-3: CIDR trusted-proxy matching (IPv4 & IPv6)
        use crate::app_platform_core::ip_matches_trusted;
        assert!(ip_matches_trusted("10.42.1.7", "10.0.0.0/8"));
        assert!(ip_matches_trusted("172.20.5.1", "172.16.0.0/12"));
        assert!(!ip_matches_trusted("192.0.2.1", "10.0.0.0/8"));
        assert!(ip_matches_trusted("fc00::1234", "fc00::/7"));
        assert!(!ip_matches_trusted("2001:db8::1", "fc00::/7"));
    }
}
