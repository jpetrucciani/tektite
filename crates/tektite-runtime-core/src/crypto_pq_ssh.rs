#![allow(clippy::needless_range_loop)]

//! Zero-dependency, constant-time pure-Rust post-quantum and SSH/TLS cryptographic primitives:
//! - OS CSPRNG (`fill_os_random`: Linux `getrandom(2)`, Windows `BCryptGenRandom`, Unix `/dev/urandom`)
//! - FIPS 202 SHA3-256, SHA3-512, SHAKE128, SHAKE256
//! - RFC 7748 X25519 Diffie-Hellman (constant-time Montgomery ladder + low-order point rejection)
//! - NIST FIPS 203 ML-KEM-768 post-quantum KEM (constant-time NTT, modulus validation, FO implicit rejection)
//! - RFC 8439 ChaCha20, Poly1305, and ChaCha20-Poly1305 AEAD (plus raw primitives for OpenSSH `chacha20-poly1305@openssh.com`)
//! - NIST SP 800-38D AES-256-GCM AEAD (table-free constant-time $GF(2^8)$ S-box + branchless GHASH)
//! - HMAC-SHA256 + constant-time comparison and volatile secret zeroization

use crate::coreutils_core::sha256_bytes_raw as sha256_bytes;
use std::sync::atomic::{Ordering, compiler_fence};

// ============================================================================
// 0. Constant-Time Utilities, Secret Zeroization & OS CSPRNG
// ============================================================================

/// Constant-time equality over equal-length byte slices (returns `false` if lengths differ).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Constant-time conditional copy: if `cond == 1`, copies `src` into `dst`; if `cond == 0`, leaves `dst` unchanged.
#[inline]
fn ct_cmov(dst: &mut [u8], src: &[u8], cond: u8) {
    debug_assert_eq!(dst.len(), src.len());
    let mask = core::hint::black_box(0u8.wrapping_sub(cond & 1));
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= mask & (*d ^ s);
    }
}

/// Explicitly scrub sensitive key/secret material from memory using volatile writes.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference within `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u16s(buf: &mut [u16]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference within `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u32s(buf: &mut [u32]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference within `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn getrandom(buf: *mut u8, buflen: usize, flags: u32) -> isize;
}

#[cfg(windows)]
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut core::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Fill `dst` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_os_random(dst: &mut [u8]) -> bool {
    if dst.is_empty() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let mut off = 0usize;
        while off < dst.len() {
            // SAFETY: Valid mutable slice pointer and remaining length passed to `getrandom(2)`.
            let n = unsafe { getrandom(dst.as_mut_ptr().add(off), dst.len() - off, 0) };
            if n > 0 {
                off += n as usize;
                continue;
            }
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if off == dst.len() {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let mut off = 0usize;
        while off < dst.len() {
            let chunk = (dst.len() - off).min(u32::MAX as usize) as u32;
            // SAFETY: Valid mutable slice pointer passed to `BCryptGenRandom`.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    dst.as_mut_ptr().add(off),
                    chunk,
                    0x0000_0002, // BCRYPT_USE_SYSTEM_PREFERRED_RNG
                )
            };
            if status != 0 {
                return false;
            }
            off += chunk as usize;
        }
        true
    }
    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom")
                && f.read_exact(dst).is_ok()
            {
                return true;
            }
        }
        false
    }
}

/// Standard RFC 2104 HMAC-SHA256.
#[must_use]
pub fn hmac_sha256_raw(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner_in = Vec::with_capacity(64 + msg.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(msg);
    let mut inner_hash = sha256_bytes(&inner_in);

    let mut outer_in = [0u8; 96];
    outer_in[..64].copy_from_slice(&opad);
    outer_in[64..].copy_from_slice(&inner_hash);
    let out = sha256_bytes(&outer_in);
    zeroize_bytes(&mut k_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_in);
    zeroize_bytes(&mut inner_hash);
    zeroize_bytes(&mut outer_in);
    out
}

// ============================================================================
// 1. FIPS 202: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                st[x + 5 * y] ^= d;
            }
        }
        let mut cur = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = st[j];
            st[j] = cur.rotate_left(KECCAK_RHO[i]);
            cur = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                st[base],
                st[base + 1],
                st[base + 2],
                st[base + 3],
                st[base + 4],
            ];
            for x in 0..5 {
                st[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

#[derive(Clone)]
struct KeccakSponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

impl KeccakSponge {
    fn new(rate: usize) -> Self {
        Self {
            state: [0u64; 25],
            rate,
            pos: 0,
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            let lane = self.pos / 8;
            let shift = (self.pos % 8) * 8;
            self.state[lane] ^= (b as u64) << shift;
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self, domain_sep: u8) {
        let lane = self.pos / 8;
        let shift = (self.pos % 8) * 8;
        self.state[lane] ^= (domain_sep as u64) << shift;
        let last = self.rate - 1;
        self.state[last / 8] ^= 0x80u64 << ((last % 8) * 8);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let lane = self.pos / 8;
            let shift = (self.pos % 8) * 8;
            *b = ((self.state[lane] >> shift) & 0xff) as u8;
            self.pos += 1;
        }
    }
}

#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::new(136);
    sp.absorb(data);
    sp.finalize(0x06);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

#[must_use]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut sp = KeccakSponge::new(72);
    sp.absorb(data);
    sp.finalize(0x06);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

pub fn shake256_into(chunks: &[&[u8]], out: &mut [u8]) {
    let mut sp = KeccakSponge::new(136);
    for c in chunks {
        sp.absorb(c);
    }
    sp.finalize(0x1f);
    sp.squeeze(out);
}

// ============================================================================
// 2. RFC 7748: X25519 Constant-Time Montgomery Ladder over GF(2^255 - 19)
// ============================================================================

#[derive(Clone, Copy)]
struct Fe25519([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe25519 {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ])
        };
        let t0 = load64(0);
        let t1 = load64(6) >> 3;
        let t2 = load64(12) >> 6;
        let t3 = load64(19) >> 1;
        let t4 = (load64(24) >> 12) & MASK51; // RFC 7748 masks bit 255 automatically
        Self([
            t0 & MASK51,
            t1 & MASK51,
            t2 & MASK51,
            t3 & MASK51,
            t4 & MASK51,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        // Carry propagate twice
        for _ in 0..2 {
            let mut c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }
        // Conditional subtract p = 2^255 - 19
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let mut bits = [0u64; 4];
        bits[0] = h[0] | (h[1] << 51);
        bits[1] = (h[1] >> 13) | (h[2] << 38);
        bits[2] = (h[2] >> 26) | (h[3] << 25);
        bits[3] = (h[3] >> 39) | (h[4] << 12);
        for (i, w) in bits.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[inline]
    fn add(self, o: Self) -> Self {
        Self([
            self.0[0] + o.0[0],
            self.0[1] + o.0[1],
            self.0[2] + o.0[2],
            self.0[3] + o.0[3],
            self.0[4] + o.0[4],
        ])
    }

    #[inline]
    fn sub(self, o: Self) -> Self {
        // Add 2*p before subtracting so every limb stays non-negative
        const P0: u64 = 0x000f_ffff_ffff_ffda; // 2 * (2^51 - 19)
        const P1: u64 = 0x000f_ffff_ffff_fffe; // 2 * (2^51 - 1)
        Self([
            (self.0[0] + P0) - o.0[0],
            (self.0[1] + P1) - o.0[1],
            (self.0[2] + P1) - o.0[2],
            (self.0[3] + P1) - o.0[3],
            (self.0[4] + P1) - o.0[4],
        ])
    }

    #[inline]
    fn mul(self, o: Self) -> Self {
        let a = self.0;
        let b = o.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let mut t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let mut t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let mut t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let mut t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let mut t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        let c = (t4 >> 51) as u64;
        t0 = (r0 as u128) + (c as u128) * 19;
        let r0 = (t0 as u64) & MASK51;
        let r1 = r1 + ((t0 >> 51) as u64);
        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn mul_a24(self) -> Self {
        // a24 = (486662 - 2) / 4 = 121665
        const A24: u128 = 121_665;
        let mut t0 = (self.0[0] as u128) * A24;
        let mut t1 = (self.0[1] as u128) * A24;
        let mut t2 = (self.0[2] as u128) * A24;
        let mut t3 = (self.0[3] as u128) * A24;
        let mut t4 = (self.0[4] as u128) * A24;
        let r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        t0 = (r0 as u128) + (t4 >> 51) * 19;
        let r0 = (t0 as u64) & MASK51;
        let r1 = r1 + ((t0 >> 51) as u64);
        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Invert `self` mod `2^255 - 19` via Fermat's little theorem (`self^(p-2)`).
    fn invert(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.sq_n(2);
        let t1 = self.mul(t1);
        let t0 = t0.mul(t1);
        let t2 = t0.sq();
        let t1 = t1.mul(t2);
        let t2 = t1.sq_n(5);
        let t1 = t2.mul(t1);
        let t2 = t1.sq_n(10);
        let t2 = t2.mul(t1);
        let t3 = t2.sq_n(20);
        let t2 = t3.mul(t2);
        let t2 = t2.sq_n(10);
        let t1 = t2.mul(t1);
        let t2 = t1.sq_n(50);
        let t2 = t2.mul(t1);
        let t3 = t2.sq_n(100);
        let t2 = t3.mul(t2);
        let t2 = t2.sq_n(50);
        let t1 = t2.mul(t1);
        let t1 = t1.sq_n(5);
        t1.mul(t0)
    }

    #[inline]
    fn cswap(a: &mut Self, b: &mut Self, swap: u64) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }
}

/// Raw RFC 7748 X25519 scalar multiplication.
#[must_use]
pub fn x25519_scalarmult(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = Fe25519::from_bytes(u_bytes);
    let mut x2 = Fe25519::ONE;
    let mut z2 = Fe25519::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe25519::ONE;
    let mut swap: u64 = 0;

    for t in (0..255).rev() {
        let kt = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= kt;
        Fe25519::cswap(&mut x2, &mut x3, swap);
        Fe25519::cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = x2.add(z2);
        let aa = a.sq();
        let b = x2.sub(z2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).sq();
        z3 = x1.mul(da.sub(cb).sq());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_a24()));
    }
    Fe25519::cswap(&mut x2, &mut x3, swap);
    Fe25519::cswap(&mut z2, &mut z3, swap);
    zeroize_bytes(&mut k);
    x2.mul(z2.invert()).to_bytes()
}

/// Derive a 32-byte X25519 public key from a 32-byte secret key.
#[must_use]
pub fn x25519_public_key(sk: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(sk, &base)
}

/// Generate a fresh X25519 `(sk, pk)` keypair using the OS CSPRNG.
pub fn x25519_keygen() -> Option<([u8; 32], [u8; 32])> {
    let mut sk = [0u8; 32];
    if !fill_os_random(&mut sk) {
        return None;
    }
    let pk = x25519_public_key(&sk);
    Some((sk, pk))
}

/// Compute X25519 Diffie-Hellman shared secret, rejecting all-zero low-order outputs (RFC 7748 §6.1).
#[must_use]
pub fn x25519_dh(sk: &[u8; 32], peer_pk: &[u8; 32]) -> Option<[u8; 32]> {
    let ss = x25519_scalarmult(sk, peer_pk);
    let mut acc: u8 = 0;
    for &b in &ss {
        acc |= b;
    }
    if acc == 0 {
        return None;
    }
    Some(ss)
}

// ============================================================================
// 3. NIST FIPS 203: ML-KEM-768 Post-Quantum Key Encapsulation Mechanism
// ============================================================================

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_DK_LEN: usize = 2400;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLKEM768_SS_LEN: usize = 32;

const MLKEM_Q: u32 = 3329;
const MLKEM_K: usize = 3;

/// FIPS 203 ζ^(BitRev7(i)) mod 3329 for i = 0..128 (ζ = 17).
const MLKEM_ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// FIPS 203 ζ^(2*BitRev7(i) + 1) mod 3329 for i = 0..128 (BaseCaseMultiply twiddles).
const MLKEM_GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

#[inline]
fn fq_add(a: u16, b: u16) -> u16 {
    let s = (a as u32) + (b as u32);
    let r = s.wrapping_sub(MLKEM_Q);
    let mask = 0u32.wrapping_sub(r >> 31);
    (r.wrapping_add(mask & MLKEM_Q)) as u16
}

#[inline]
fn fq_sub(a: u16, b: u16) -> u16 {
    let d = (a as u32).wrapping_sub(b as u32);
    let mask = 0u32.wrapping_sub(d >> 31);
    (d.wrapping_add(mask & MLKEM_Q)) as u16
}

#[inline]
fn fq_mul(a: u16, b: u16) -> u16 {
    // Exact constant-time Barrett reduction for a*b < 3329^2 < 2^24:
    // floor(2^26 / 3329) = 20158 => q_hat <= floor(prod / 3329) always, so r in [0, 2*q).
    let prod = (a as u32) * (b as u32);
    let q_hat = ((prod as u64) * 20158u64) >> 26;
    let r = prod - (q_hat as u32) * MLKEM_Q;
    let r2 = r.wrapping_sub(MLKEM_Q);
    let mask = 0u32.wrapping_sub(r2 >> 31);
    (r2.wrapping_add(mask & MLKEM_Q)) as u16
}

type Poly = [u16; 256];

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; 256];
    for i in 0..256 {
        out[i] = fq_add(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; 256];
    for i in 0..256 {
        out[i] = fq_sub(a[i], b[i]);
    }
    out
}

/// FIPS 203 Algorithm 9: `NTT(f)`.
fn poly_ntt(f: &mut Poly) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = MLKEM_ZETAS[i];
            i += 1;
            for j in start..(start + len) {
                let t = fq_mul(zeta, f[j + len]);
                f[j + len] = fq_sub(f[j], t);
                f[j] = fq_add(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 203 Algorithm 10: `NTT^-1(f_hat)`.
fn poly_inv_ntt(f: &mut Poly) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = MLKEM_ZETAS[i];
            i = i.wrapping_sub(1);
            for j in start..(start + len) {
                let t = f[j];
                f[j] = fq_add(t, f[j + len]);
                f[j + len] = fq_mul(zeta, fq_sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    // Multiply by 3303 = 128^-1 mod 3329
    for c in f.iter_mut() {
        *c = fq_mul(*c, 3303);
    }
}

/// FIPS 203 Algorithm 11 & 12: `MultiplyNTTs(f_hat, g_hat)`.
fn poly_mul_ntt(a: &Poly, b: &Poly) -> Poly {
    let mut h = [0u16; 256];
    for i in 0..128 {
        let a0 = a[2 * i];
        let a1 = a[2 * i + 1];
        let b0 = b[2 * i];
        let b1 = b[2 * i + 1];
        let gamma = MLKEM_GAMMAS[i];
        h[2 * i] = fq_add(fq_mul(a0, b0), fq_mul(fq_mul(a1, b1), gamma));
        h[2 * i + 1] = fq_add(fq_mul(a0, b1), fq_mul(a1, b0));
    }
    h
}

/// FIPS 203 Algorithm 7: `SampleNTT(rho || j || i)`.
fn sample_ntt(rho: &[u8; 32], j_byte: u8, i_byte: u8) -> Poly {
    let mut sp = KeccakSponge::new(168); // SHAKE128 rate = 168 bytes
    sp.absorb(rho);
    sp.absorb(&[j_byte, i_byte]);
    sp.finalize(0x1f);
    let mut a = [0u16; 256];
    let mut idx = 0usize;
    let mut buf = [0u8; 3];
    while idx < 256 {
        sp.squeeze(&mut buf);
        let d1 = (buf[0] as u16) | (((buf[1] & 0x0f) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
        if (d1 as u32) < MLKEM_Q {
            a[idx] = d1;
            idx += 1;
        }
        if (d2 as u32) < MLKEM_Q && idx < 256 {
            a[idx] = d2;
            idx += 1;
        }
    }
    a
}

/// FIPS 203 Algorithm 8: `SamplePolyCBD_2(PRF_2(sigma, N))`.
fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut b = [0u8; 128];
    shake256_into(&[sigma, &[nonce]], &mut b);
    let mut f = [0u16; 256];
    for i in 0..256 {
        let byte = b[i >> 1];
        let nib = (byte >> ((i & 1) * 4)) & 0x0f;
        let x = ((nib & 1) + ((nib >> 1) & 1)) as u16;
        let y = (((nib >> 2) & 1) + ((nib >> 3) & 1)) as u16;
        f[i] = fq_sub(x, y);
    }
    zeroize_bytes(&mut b);
    f
}

/// FIPS 203 `Compress_d(x) = round((2^d / q) * x) mod 2^d` (constant-time integer arithmetic).
#[inline]
fn compress(x: u16, d: u32) -> u16 {
    // Exact round((x * 2^d) / 3329) = floor(((x << d) + 1664) / 3329) for d <= 12.
    // Multiply by ceil(2^36 / 3329) = 20642679: exact for all numerators < 2^24.
    let num = ((x as u64) << d) + 1664;
    let q_hat = (num * 20_642_679u64) >> 36;
    (q_hat as u16) & ((1u16 << d) - 1)
}

/// FIPS 203 `Decompress_d(y) = round((q / 2^d) * y)`.
#[inline]
fn decompress(y: u16, d: u32) -> u16 {
    (((y as u32) * MLKEM_Q + (1u32 << (d - 1))) >> d) as u16
}

/// FIPS 203 Algorithm 5: `ByteEncode_d` (packs 256 d-bit integers into `32 * d` bytes).
fn byte_encode(f: &Poly, d: usize, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos = 0usize;
    for &c in f {
        let mut v = c as u32;
        for _ in 0..d {
            out[bit_pos >> 3] |= ((v & 1) as u8) << (bit_pos & 7);
            v >>= 1;
            bit_pos += 1;
        }
    }
}

/// FIPS 203 Algorithm 6: `ByteDecode_d` (unpacks `32 * d` bytes into 256 d-bit integers).
fn byte_decode(inp: &[u8], d: usize) -> Poly {
    let mut f = [0u16; 256];
    let mut bit_pos = 0usize;
    for slot in f.iter_mut() {
        let mut v = 0u16;
        for b in 0..d {
            let bit = (inp[bit_pos >> 3] >> (bit_pos & 7)) & 1;
            v |= (bit as u16) << b;
            bit_pos += 1;
        }
        *slot = v;
    }
    f
}

/// FIPS 203 Algorithm 13: `K-PKE.KeyGen(d)`.
fn kpke_keygen(d: &[u8; 32]) -> ([u8; MLKEM768_EK_LEN], [u8; 384 * MLKEM_K]) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = MLKEM_K as u8;
    let mut g_out = sha3_512(&g_in);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..64]);

    let mut a_hat = [[[0u16; 256]; MLKEM_K]; MLKEM_K];
    for i in 0..MLKEM_K {
        for j in 0..MLKEM_K {
            a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut s_hat = [[0u16; 256]; MLKEM_K];
    let mut e_hat = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        s_hat[i] = sample_poly_cbd2(&sigma, i as u8);
        poly_ntt(&mut s_hat[i]);
    }
    for i in 0..MLKEM_K {
        e_hat[i] = sample_poly_cbd2(&sigma, (MLKEM_K + i) as u8);
        poly_ntt(&mut e_hat[i]);
    }

    let mut t_hat = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        let mut acc = e_hat[i];
        for j in 0..MLKEM_K {
            let prod = poly_mul_ntt(&a_hat[i][j], &s_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        t_hat[i] = acc;
    }

    let mut ek_pke = [0u8; MLKEM768_EK_LEN];
    let mut dk_pke = [0u8; 384 * MLKEM_K];
    for i in 0..MLKEM_K {
        byte_encode(&t_hat[i], 12, &mut ek_pke[i * 384..(i + 1) * 384]);
        byte_encode(&s_hat[i], 12, &mut dk_pke[i * 384..(i + 1) * 384]);
    }
    ek_pke[384 * MLKEM_K..].copy_from_slice(&rho);

    zeroize_bytes(&mut g_in);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut sigma);
    for i in 0..MLKEM_K {
        zeroize_u16s(&mut s_hat[i]);
        zeroize_u16s(&mut e_hat[i]);
    }
    (ek_pke, dk_pke)
}

/// FIPS 203 §7.2 encapsulation key modulus check (every 12-bit coefficient must be `< 3329`).
fn validate_ek_pke(ek: &[u8; MLKEM768_EK_LEN]) -> bool {
    let mut bad = 0u32;
    for i in 0..MLKEM_K {
        let poly = byte_decode(&ek[i * 384..(i + 1) * 384], 12);
        for &c in &poly {
            // If c >= 3329, (3328 - c) has MSB set.
            bad |= 3328u32.wrapping_sub(c as u32) >> 31;
        }
    }
    bad == 0
}

/// FIPS 203 Algorithm 14: `K-PKE.Encrypt(ek_pke, m, r)`.
fn kpke_encrypt(
    ek_pke: &[u8; MLKEM768_EK_LEN],
    m: &[u8; 32],
    r_seed: &[u8; 32],
) -> [u8; MLKEM768_CT_LEN] {
    let mut t_hat = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        t_hat[i] = byte_decode(&ek_pke[i * 384..(i + 1) * 384], 12);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek_pke[384 * MLKEM_K..]);

    let mut a_hat = [[[0u16; 256]; MLKEM_K]; MLKEM_K];
    for i in 0..MLKEM_K {
        for j in 0..MLKEM_K {
            a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut y_hat = [[0u16; 256]; MLKEM_K];
    let mut e1 = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        y_hat[i] = sample_poly_cbd2(r_seed, i as u8);
        poly_ntt(&mut y_hat[i]);
    }
    for i in 0..MLKEM_K {
        e1[i] = sample_poly_cbd2(r_seed, (MLKEM_K + i) as u8);
    }
    let mut e2 = sample_poly_cbd2(r_seed, (2 * MLKEM_K) as u8);

    // u = NTT^-1(A^T * y_hat) + e1
    let mut u = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        let mut acc = [0u16; 256];
        for j in 0..MLKEM_K {
            let prod = poly_mul_ntt(&a_hat[j][i], &y_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        poly_inv_ntt(&mut acc);
        u[i] = poly_add(&acc, &e1[i]);
    }

    // mu = Decompress_1(ByteDecode_1(m))
    let m_bits = byte_decode(m, 1);
    let mut mu = [0u16; 256];
    for i in 0..256 {
        mu[i] = decompress(m_bits[i], 1);
    }

    // v = NTT^-1(t_hat^T * y_hat) + e2 + mu
    let mut v = [0u16; 256];
    for i in 0..MLKEM_K {
        let prod = poly_mul_ntt(&t_hat[i], &y_hat[i]);
        v = poly_add(&v, &prod);
    }
    poly_inv_ntt(&mut v);
    v = poly_add(&v, &e2);
    v = poly_add(&v, &mu);

    let mut ct = [0u8; MLKEM768_CT_LEN];
    for i in 0..MLKEM_K {
        let mut u_comp = [0u16; 256];
        for j in 0..256 {
            u_comp[j] = compress(u[i][j], 10);
        }
        byte_encode(&u_comp, 10, &mut ct[i * 320..(i + 1) * 320]);
    }
    let mut v_comp = [0u16; 256];
    for j in 0..256 {
        v_comp[j] = compress(v[j], 4);
    }
    byte_encode(&v_comp, 4, &mut ct[960..1088]);
    for i in 0..MLKEM_K {
        zeroize_u16s(&mut y_hat[i]);
        zeroize_u16s(&mut e1[i]);
    }
    zeroize_u16s(&mut e2);
    ct
}

/// FIPS 203 Algorithm 15: `K-PKE.Decrypt(dk_pke, c)`.
fn kpke_decrypt(dk_pke: &[u8; 384 * MLKEM_K], ct: &[u8; MLKEM768_CT_LEN]) -> [u8; 32] {
    let mut u_hat = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        let dec = byte_decode(&ct[i * 320..(i + 1) * 320], 10);
        for j in 0..256 {
            u_hat[i][j] = decompress(dec[j], 10);
        }
        poly_ntt(&mut u_hat[i]);
    }

    let v_dec = byte_decode(&ct[960..1088], 4);
    let mut v = [0u16; 256];
    for j in 0..256 {
        v[j] = decompress(v_dec[j], 4);
    }

    let mut s_hat = [[0u16; 256]; MLKEM_K];
    for i in 0..MLKEM_K {
        s_hat[i] = byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12);
    }

    let mut inner = [0u16; 256];
    for i in 0..MLKEM_K {
        let prod = poly_mul_ntt(&s_hat[i], &u_hat[i]);
        inner = poly_add(&inner, &prod);
    }
    poly_inv_ntt(&mut inner);
    let mut w = poly_sub(&v, &inner);

    let mut w_comp = [0u16; 256];
    for j in 0..256 {
        w_comp[j] = compress(w[j], 1);
    }
    let mut m = [0u8; 32];
    byte_encode(&w_comp, 1, &mut m);
    for i in 0..MLKEM_K {
        zeroize_u16s(&mut s_hat[i]);
    }
    zeroize_u16s(&mut inner);
    zeroize_u16s(&mut w);
    zeroize_u16s(&mut w_comp);
    m
}

/// FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)`.
#[must_use]
pub fn mlkem768_keygen_internal(
    d: &[u8; 32],
    z: &[u8; 32],
) -> ([u8; MLKEM768_DK_LEN], [u8; MLKEM768_EK_LEN]) {
    let (ek, dk_pke) = kpke_keygen(d);
    let h_ek = sha3_256(&ek);
    let mut dk = [0u8; MLKEM768_DK_LEN];
    dk[..1152].copy_from_slice(&dk_pke);
    dk[1152..2336].copy_from_slice(&ek);
    dk[2336..2368].copy_from_slice(&h_ek);
    dk[2368..2400].copy_from_slice(z);
    (dk, ek)
}

/// FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)`.
#[must_use]
pub fn mlkem768_encaps_internal(
    ek: &[u8; MLKEM768_EK_LEN],
    m: &[u8; 32],
) -> Option<([u8; MLKEM768_CT_LEN], [u8; MLKEM768_SS_LEN])> {
    if !validate_ek_pke(ek) {
        return None;
    }
    let h_ek = sha3_256(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..64].copy_from_slice(&h_ek);
    let mut g_out = sha3_512(&g_in);
    let mut k = [0u8; 32];
    let mut r = [0u8; 32];
    k.copy_from_slice(&g_out[..32]);
    r.copy_from_slice(&g_out[32..64]);
    let ct = kpke_encrypt(ek, m, &r);
    zeroize_bytes(&mut g_in);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut r);
    Some((ct, k))
}

/// FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, c)` with constant-time implicit rejection.
#[must_use]
pub fn mlkem768_decaps_internal(
    dk: &[u8; MLKEM768_DK_LEN],
    ct: &[u8; MLKEM768_CT_LEN],
) -> Option<[u8; MLKEM768_SS_LEN]> {
    let mut dk_pke = [0u8; 1152];
    dk_pke.copy_from_slice(&dk[..1152]);
    let mut ek_pke = [0u8; MLKEM768_EK_LEN];
    ek_pke.copy_from_slice(&dk[1152..2336]);
    let h_stored = &dk[2336..2368];
    let z = &dk[2368..2400];

    // FIPS 203 §7.3 decapsulation key hash check
    let h_check = sha3_256(&ek_pke);
    if !ct_eq(h_stored, &h_check) {
        zeroize_bytes(&mut dk_pke);
        return None;
    }

    let mut m_prime = kpke_decrypt(&dk_pke, ct);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..64].copy_from_slice(h_stored);
    let mut g_out = sha3_512(&g_in);
    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&g_out[..32]);
    r_prime.copy_from_slice(&g_out[32..64]);

    // Implicit rejection key: K_bar = SHAKE256(z || c, 32)
    let mut k_bar = [0u8; 32];
    shake256_into(&[z, ct], &mut k_bar);

    let ct_prime = kpke_encrypt(&ek_pke, &m_prime, &r_prime);
    let eq_cond = u8::from(ct_eq(ct, &ct_prime));
    // Constant-time select: k_out = eq_cond ? k_prime : k_bar
    let mut k_out = k_bar;
    ct_cmov(&mut k_out, &k_prime, eq_cond);

    zeroize_bytes(&mut dk_pke);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut g_in);
    zeroize_bytes(&mut g_out);
    zeroize_bytes(&mut k_prime);
    zeroize_bytes(&mut r_prime);
    zeroize_bytes(&mut k_bar);
    Some(k_out)
}

/// FIPS 203 Algorithm 19: `ML-KEM.KeyGen()` using OS CSPRNG.
pub fn mlkem768_keygen() -> Option<([u8; MLKEM768_DK_LEN], [u8; MLKEM768_EK_LEN])> {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    if !fill_os_random(&mut d) || !fill_os_random(&mut z) {
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        return None;
    }
    let res = mlkem768_keygen_internal(&d, &z);
    zeroize_bytes(&mut d);
    zeroize_bytes(&mut z);
    Some(res)
}

/// FIPS 203 Algorithm 20: `ML-KEM.Encaps(ek)` using OS CSPRNG.
pub fn mlkem768_encaps(
    ek: &[u8; MLKEM768_EK_LEN],
) -> Option<([u8; MLKEM768_CT_LEN], [u8; MLKEM768_SS_LEN])> {
    let mut m = [0u8; 32];
    if !fill_os_random(&mut m) {
        zeroize_bytes(&mut m);
        return None;
    }
    let res = mlkem768_encaps_internal(ek, &m);
    zeroize_bytes(&mut m);
    res
}

// ============================================================================
// 4. RFC 8439: ChaCha20, Poly1305 & ChaCha20-Poly1305 AEAD
// ============================================================================

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let rd = |b: &[u8], off: usize| -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    };
    let init = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        rd(key, 0),
        rd(key, 4),
        rd(key, 8),
        rd(key, 12),
        rd(key, 16),
        rd(key, 20),
        rd(key, 24),
        rd(key, 28),
        counter,
        rd(nonce, 0),
        rd(nonce, 4),
        rd(nonce, 8),
    ];
    let mut s = init;
    for _ in 0..10 {
        chacha_qr(&mut s, 0, 4, 8, 12);
        chacha_qr(&mut s, 1, 5, 9, 13);
        chacha_qr(&mut s, 2, 6, 10, 14);
        chacha_qr(&mut s, 3, 7, 11, 15);
        chacha_qr(&mut s, 0, 5, 10, 15);
        chacha_qr(&mut s, 1, 6, 11, 12);
        chacha_qr(&mut s, 2, 7, 8, 13);
        chacha_qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    zeroize_u32s(&mut s);
    out
}

/// RFC 8439 ChaCha20 XOR stream cipher (works for standard AEAD and OpenSSH `chacha20-poly1305@openssh.com`).
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], mut counter: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(64) {
        let mut ks = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        zeroize_bytes(&mut ks);
    }
    out
}

/// Constant-time RFC 8439 Poly1305 one-time authenticator.
#[must_use]
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let rd = |b: &[u8], off: usize| -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    };
    let r0 = rd(key, 0) & 0x03ff_ffff;
    let r1 = (rd(key, 3) >> 2) & 0x03ff_ff03;
    let r2 = (rd(key, 6) >> 4) & 0x03ff_c0ff;
    let r3 = (rd(key, 9) >> 6) & 0x03f0_3fff;
    let r4 = (rd(key, 12) >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        h0 += rd(&block, 0) & 0x03ff_ffff;
        h1 += (rd(&block, 3) >> 2) & 0x03ff_ffff;
        h2 += (rd(&block, 6) >> 4) & 0x03ff_ffff;
        h3 += (rd(&block, 9) >> 6) & 0x03ff_ffff;
        h4 += (rd(&block, 12) >> 8) | ((block[16] as u32) << 24);

        let d0 = (h0 as u64) * (r0 as u64)
            + (h1 as u64) * (s4 as u64)
            + (h2 as u64) * (s3 as u64)
            + (h3 as u64) * (s2 as u64)
            + (h4 as u64) * (s1 as u64);
        let mut d1 = (h0 as u64) * (r1 as u64)
            + (h1 as u64) * (r0 as u64)
            + (h2 as u64) * (s4 as u64)
            + (h3 as u64) * (s3 as u64)
            + (h4 as u64) * (s2 as u64);
        let mut d2 = (h0 as u64) * (r2 as u64)
            + (h1 as u64) * (r1 as u64)
            + (h2 as u64) * (r0 as u64)
            + (h3 as u64) * (s4 as u64)
            + (h4 as u64) * (s3 as u64);
        let mut d3 = (h0 as u64) * (r3 as u64)
            + (h1 as u64) * (r2 as u64)
            + (h2 as u64) * (r1 as u64)
            + (h3 as u64) * (r0 as u64)
            + (h4 as u64) * (s4 as u64);
        let mut d4 = (h0 as u64) * (r4 as u64)
            + (h1 as u64) * (r3 as u64)
            + (h2 as u64) * (r2 as u64)
            + (h3 as u64) * (r1 as u64)
            + (h4 as u64) * (r0 as u64);

        let mut c = (d0 >> 26) as u32;
        h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = (d4 as u32) & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    // Full carry + constant-time conditional subtract 2^130 - 5
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;

    let f0 = ((h0) | (h1 << 26)) as u64 + rd(key, 16) as u64;
    let f1 = (((h1 >> 6) | (h2 << 20)) as u64) + rd(key, 20) as u64 + (f0 >> 32);
    let f2 = (((h2 >> 12) | (h3 << 14)) as u64) + rd(key, 24) as u64 + (f1 >> 32);
    let f3 = (((h3 >> 18) | (h4 << 8)) as u64) + rd(key, 28) as u64 + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let pad_aad = (16 - (aad.len() % 16)) % 16;
    let pad_ct = (16 - (ct.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + pad_aad + ct.len() + pad_ct + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + pad_aad, 0);
    mac_data.extend_from_slice(ct);
    mac_data.resize(mac_data.len() + pad_ct, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let tag = poly1305_mac(&otk, &mac_data);
    zeroize_bytes(&mut otk_block);
    zeroize_bytes(&mut otk);
    tag
}

/// RFC 8439 ChaCha20-Poly1305 AEAD seal (`ciphertext || tag(16)`).
#[must_use]
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut ct = chacha20_xor(key, nonce, 1, plaintext);
    let tag = poly1305_aead_tag(key, nonce, aad, &ct);
    ct.extend_from_slice(&tag);
    ct
}

/// RFC 8439 ChaCha20-Poly1305 AEAD open (constant-time tag check before plaintext release).
#[must_use]
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let expected = poly1305_aead_tag(key, nonce, aad, ct);
    if !ct_eq(&expected, tag) {
        return None;
    }
    Some(chacha20_xor(key, nonce, 1, ct))
}

// ============================================================================
// 5. NIST SP 800-38D: Constant-Time Table-Free AES-256-GCM AEAD
// ============================================================================

/// Constant-time multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b).
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
    }
    p
}

/// Constant-time, table-free AES S-box via Fermat inversion `x^254` in GF(2^8) + affine transform.
#[inline]
fn aes_sbox_ct(x: u8) -> u8 {
    let x2 = gf256_mul(x, x);
    let x3 = gf256_mul(x2, x);
    let x6 = gf256_mul(x3, x3);
    let x12 = gf256_mul(x6, x6);
    let x15 = gf256_mul(x12, x3);
    let x30 = gf256_mul(x15, x15);
    let x60 = gf256_mul(x30, x30);
    let x120 = gf256_mul(x60, x60);
    let x126 = gf256_mul(x120, x6);
    let x127 = gf256_mul(x126, x);
    let inv = gf256_mul(x127, x127); // x^254 (0 -> 0)
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

#[inline]
fn xtime(x: u8) -> u8 {
    let hi = 0u8.wrapping_sub(x >> 7);
    (x << 1) ^ (0x1b & hi)
}

struct Aes256 {
    rk: [[u8; 16]; 15],
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        for r in &mut self.rk {
            zeroize_bytes(r);
        }
    }
}

impl Aes256 {
    fn new(key: &[u8; 32]) -> Self {
        const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
        let mut w = [[0u8; 4]; 60];
        for i in 0..8 {
            w[i].copy_from_slice(&key[i * 4..(i + 1) * 4]);
        }
        for i in 8..60 {
            let mut tmp = w[i - 1];
            if i % 8 == 0 {
                tmp = [
                    aes_sbox_ct(tmp[1]) ^ RCON[(i / 8) - 1],
                    aes_sbox_ct(tmp[2]),
                    aes_sbox_ct(tmp[3]),
                    aes_sbox_ct(tmp[0]),
                ];
            } else if i % 8 == 4 {
                tmp = [
                    aes_sbox_ct(tmp[0]),
                    aes_sbox_ct(tmp[1]),
                    aes_sbox_ct(tmp[2]),
                    aes_sbox_ct(tmp[3]),
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - 8][j] ^ tmp[j];
            }
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..15 {
            for c in 0..4 {
                rk[r][c * 4..(c + 1) * 4].copy_from_slice(&w[r * 4 + c]);
            }
        }
        for slot in &mut w {
            zeroize_bytes(slot);
        }
        Self { rk }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.rk[0][i];
        }
        for r in 1..=14 {
            // SubBytes (constant-time)
            for b in &mut s {
                *b = aes_sbox_ct(*b);
            }
            // ShiftRows
            let t = s;
            s = [
                t[0], t[5], t[10], t[15], t[4], t[9], t[14], t[3], t[8], t[13], t[2], t[7], t[12],
                t[1], t[6], t[11],
            ];
            // MixColumns (all rounds except final round 14)
            if r < 14 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let xor = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ xor ^ xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ xor ^ xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ xor ^ xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ xor ^ xtime(a3 ^ a0);
                }
            }
            // AddRoundKey
            for i in 0..16 {
                s[i] ^= self.rk[r][i];
            }
        }
        s
    }
}

/// Constant-time GF(2^128) multiplication (NIST SP 800-38D §6.3, R = 0xe1 || 0^120).
fn ghash_mul(x: u128, h: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = h;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        let mask = 0u128.wrapping_sub(bit);
        z ^= v & mask;
        let lsb = v & 1;
        let rmask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ ((0xe1u128 << 120) & rmask);
    }
    z
}

fn ghash_compute(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;
    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }
    for chunk in ct.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }
    let mut len_blk = [0u8; 16];
    len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

fn aes256_gcm_ctr(aes: &Aes256, j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut ctr_blk = *j0;
    let mut ctr = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        ctr = ctr.wrapping_add(1);
        ctr_blk[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes.encrypt_block(&ctr_blk);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// NIST SP 800-38D AES-256-GCM AEAD seal (96-bit nonce, returns `ciphertext || tag(16)`).
#[must_use]
pub fn aes256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes256::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ct = aes256_gcm_ctr(&aes, &j0, plaintext);
    let s = ghash_compute(h, aad, &ct);
    let ej0 = aes.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    ct.extend_from_slice(&tag);
    ct
}

/// NIST SP 800-38D AES-256-GCM AEAD open (constant-time tag verification before plaintext release).
#[must_use]
pub fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let aes = Aes256::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash_compute(h, aad, ct);
    let ej0 = aes.encrypt_block(&j0);
    let mut expected = [0u8; 16];
    for i in 0..16 {
        expected[i] = s[i] ^ ej0[i];
    }
    if !ct_eq(&expected, tag) {
        return None;
    }
    Some(aes256_gcm_ctr(&aes, &j0, ct))
}

struct Aes128 {
    rk: [[u8; 16]; 11],
}

impl Drop for Aes128 {
    fn drop(&mut self) {
        for r in &mut self.rk {
            zeroize_bytes(r);
        }
    }
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Self {
        const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut w = [[0u8; 4]; 44];
        for i in 0..4 {
            w[i].copy_from_slice(&key[i * 4..(i + 1) * 4]);
        }
        for i in 4..44 {
            let mut tmp = w[i - 1];
            if i % 4 == 0 {
                tmp = [
                    aes_sbox_ct(tmp[1]) ^ RCON[(i / 4) - 1],
                    aes_sbox_ct(tmp[2]),
                    aes_sbox_ct(tmp[3]),
                    aes_sbox_ct(tmp[0]),
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - 4][j] ^ tmp[j];
            }
        }
        let mut rk = [[0u8; 16]; 11];
        for r in 0..11 {
            for c in 0..4 {
                rk[r][c * 4..(c + 1) * 4].copy_from_slice(&w[r * 4 + c]);
            }
        }
        for slot in &mut w {
            zeroize_bytes(slot);
        }
        Self { rk }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.rk[0][i];
        }
        for r in 1..=10 {
            for b in &mut s {
                *b = aes_sbox_ct(*b);
            }
            let t = s;
            s = [
                t[0], t[5], t[10], t[15], t[4], t[9], t[14], t[3], t[8], t[13], t[2], t[7], t[12],
                t[1], t[6], t[11],
            ];
            if r < 10 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let xor = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ xor ^ xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ xor ^ xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ xor ^ xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ xor ^ xtime(a3 ^ a0);
                }
            }
            for i in 0..16 {
                s[i] ^= self.rk[r][i];
            }
        }
        s
    }
}

fn aes128_gcm_ctr(aes: &Aes128, j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut ctr_blk = *j0;
    let mut ctr = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        ctr = ctr.wrapping_add(1);
        ctr_blk[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes.encrypt_block(&ctr_blk);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// NIST SP 800-38D AES-128-GCM AEAD seal (96-bit nonce, returns `ciphertext || tag(16)`).
#[must_use]
pub fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes128::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ct = aes128_gcm_ctr(&aes, &j0, plaintext);
    let s = ghash_compute(h, aad, &ct);
    let ej0 = aes.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    ct.extend_from_slice(&tag);
    ct
}

/// NIST SP 800-38D AES-128-GCM AEAD open (constant-time tag verification before plaintext release).
#[must_use]
pub fn aes128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let aes = Aes128::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash_compute(h, aad, ct);
    let ej0 = aes.encrypt_block(&j0);
    let mut expected = [0u8; 16];
    for i in 0..16 {
        expected[i] = s[i] ^ ej0[i];
    }
    if !ct_eq(&expected, tag) {
        return None;
    }
    Some(aes128_gcm_ctr(&aes, &j0, ct))
}

/// RFC 5869 HKDF-SHA256 Extract: `PRK = HMAC-SHA256(salt, ikm)`.
#[must_use]
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let key = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    hmac_sha256_raw(key, ikm)
}

/// RFC 5869 HKDF-SHA256 Expand: produces `out_len` bytes (`<= 255 * 32`).
#[must_use]
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Vec<u8> {
    let max_len = 255 * 32;
    let n_bytes = out_len.min(max_len);
    let mut okm = Vec::with_capacity(n_bytes);
    let mut t_prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < n_bytes {
        let mut msg = Vec::with_capacity(t_prev.len() + info.len() + 1);
        msg.extend_from_slice(&t_prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha256_raw(prk, &msg);
        let take = (n_bytes - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        t_prev = t.to_vec();
        if counter == 255 {
            break;
        }
        counter += 1;
    }
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        assert_eq!(b.len() % 2, 0);
        (0..b.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    #[test]
    fn fips202_sha3_and_shake256_vectors() {
        assert_eq!(
            hex_encode(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_encode(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex_encode(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        let mut s256 = [0u8; 32];
        shake256_into(&[b"abc"], &mut s256);
        assert_eq!(
            hex_encode(&s256),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn rfc7748_x25519_official_test_vectors() {
        let alice_sk: [u8; 32] =
            hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let alice_pk = x25519_public_key(&alice_sk);
        assert_eq!(
            hex_encode(&alice_pk),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );

        let bob_sk: [u8; 32] =
            hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .try_into()
                .unwrap();
        let bob_pk = x25519_public_key(&bob_sk);
        assert_eq!(
            hex_encode(&bob_pk),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let ss_a = x25519_dh(&alice_sk, &bob_pk).expect("alice dh");
        let ss_b = x25519_dh(&bob_sk, &alice_pk).expect("bob dh");
        assert_eq!(ss_a, ss_b);
        assert_eq!(
            hex_encode(&ss_a),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );

        // All 12 RFC 7748 / libsodium low-order Curve25519 encodings MUST be rejected!
        let low_order_hexes = [
            "0000000000000000000000000000000000000000000000000000000000000000", // 0
            "0100000000000000000000000000000000000000000000000000000000000000", // 1
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1
            "0000000000000000000000000000000000000000000000000000000000000080", // 0 | 2^255
            "0100000000000000000000000000000000000000000000000000000000000080", // 1 | 2^255
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // (p - 1) | 2^255
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // p | 2^255
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // (p + 1) | 2^255
        ];
        for hx in low_order_hexes {
            let pt: [u8; 32] = hex_decode(hx).try_into().unwrap();
            assert!(
                x25519_dh(&alice_sk, &pt).is_none(),
                "low-order point {hx} must be rejected"
            );
        }

        // RFC 7748 §5.2 iterated 1,000-round scalar multiplication stress vector
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = [0u8; 32];
        u[0] = 9;
        for _ in 0..1000 {
            let next = x25519_scalarmult(&k, &u);
            u = k;
            k = next;
        }
        assert_eq!(
            hex_encode(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    fn fips203_mlkem768_roundtrip_implicit_rejection_and_hybrid_ssh_kex() {
        // 0. Exhaustively verify constant-time `compress` matches exact FIPS 203 integer division
        for d in [1u32, 4, 10] {
            for x in 0..MLKEM_Q as u16 {
                let exact =
                    (((((x as u64) << d) + 1664) / (MLKEM_Q as u64)) as u16) & ((1u16 << d) - 1);
                assert_eq!(compress(x, d), exact, "compress mismatch at x={x}, d={d}");
            }
        }

        // 1. Deterministic KeyGen/Encaps/Decaps + implicit rejection on tampered ciphertext
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let (dk, ek) = mlkem768_keygen_internal(&d, &z);
        let (mut ct, ss_enc) = mlkem768_encaps_internal(&ek, &m).expect("encaps");
        let ss_dec = mlkem768_decaps_internal(&dk, &ct).expect("decaps");
        assert_eq!(ss_enc, ss_dec, "ML-KEM-768 shared secret mismatch");

        // Tamper 1 bit of ciphertext -> must NOT fail loudly, MUST return deterministic implicit-rejection key != ss_enc!
        ct[0] ^= 0x01;
        let ss_rej = mlkem768_decaps_internal(&dk, &ct).expect("implicit reject");
        assert_ne!(ss_rej, ss_enc);
        let mut expected_rej = [0u8; 32];
        shake256_into(&[&z, &ct], &mut expected_rej);
        assert_eq!(ss_rej, expected_rej);

        // Out-of-range encapsulation key coefficient (>= 3329) MUST be rejected per FIPS 203 §7.2
        let mut bad_ek = ek;
        bad_ek[0] = 0xff;
        bad_ek[1] = 0x0f; // 4095 >= 3329
        assert!(mlkem768_encaps_internal(&bad_ek, &m).is_none());

        // Corrupted `H(ek)` inside `dk` MUST be rejected per FIPS 203 §7.3
        let mut bad_dk = dk;
        bad_dk[2336] ^= 0xff;
        assert!(mlkem768_decaps_internal(&bad_dk, &ct).is_none());

        // 2. Randomized OpenSSH `mlkem768x25519-sha256` hybrid KEX roundtrip
        let (dk_c, ek_c) = mlkem768_keygen().expect("mlkem keygen");
        let (x_sk_c, x_pk_c) = x25519_keygen().expect("x25519 client");
        let (x_sk_s, x_pk_s) = x25519_keygen().expect("x25519 server");
        let (ct_s, ss_pq_s) = mlkem768_encaps(&ek_c).expect("mlkem encaps");
        let ss_pq_c = mlkem768_decaps_internal(&dk_c, &ct_s).expect("mlkem decaps");
        let ss_x_c = x25519_dh(&x_sk_c, &x_pk_s).expect("dh client");
        let ss_x_s = x25519_dh(&x_sk_s, &x_pk_c).expect("dh server");
        let mut comb_c = [0u8; 64];
        comb_c[..32].copy_from_slice(&ss_pq_c);
        comb_c[32..].copy_from_slice(&ss_x_c);
        let mut comb_s = [0u8; 64];
        comb_s[..32].copy_from_slice(&ss_pq_s);
        comb_s[32..].copy_from_slice(&ss_x_s);
        assert_eq!(sha256_bytes(&comb_c), sha256_bytes(&comb_s));
    }

    #[test]
    fn rfc8439_chacha20_poly1305_official_vector() {
        let key: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("070000004041424344454647").try_into().unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex_decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116\
             1ae10b594f09e26a7e902ecbd0600691",
        );

        let sealed = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(sealed, expected_ct);
        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &sealed).expect("open");
        assert_eq!(opened, pt);

        // Tamper 1 bit of tag -> must reject!
        let mut tampered = sealed;
        tampered[0] ^= 0x80;
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &tampered).is_none());
        // Truncated (< 16 bytes) must reject cleanly
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &[0u8; 15]).is_none());

        // RFC 8439 §2.5.2 standalone Poly1305 test vector (partial final block)
        let pkey: [u8; 32] =
            hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        let pmsg = b"Cryptographic Forum Research Group";
        assert_eq!(
            hex_encode(&poly1305_mac(&pkey, pmsg)),
            "a8061dc1305136c6c22b8baf0c0127a9"
        );
    }

    #[test]
    fn nist_sp800_38d_aes256_gcm_official_vectors() {
        // NIST GCM Test Case 13 (all-zero key, iv, empty pt/aad)
        let k0 = [0u8; 32];
        let n0 = [0u8; 12];
        let c0 = aes256_gcm_seal(&k0, &n0, b"", b"");
        assert_eq!(hex_encode(&c0), "530f8afbc74536b9a963b4f1c4cb738b");
        assert_eq!(aes256_gcm_open(&k0, &n0, b"", &c0).unwrap(), b"");

        // NIST GCM Test Case 16 (non-empty AAD + non-empty plaintext)
        let key: [u8; 32] =
            hex_decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt = hex_decode(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let expected = hex_decode(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
             76fc6ece0f4e1768cddf8853bb2d551b",
        );
        let sealed = aes256_gcm_seal(&key, &nonce, &aad, &pt);
        assert_eq!(sealed, expected);
        let opened = aes256_gcm_open(&key, &nonce, &aad, &sealed).expect("aes-gcm open");
        assert_eq!(opened, pt);

        let mut bad = sealed;
        *bad.last_mut().unwrap() ^= 1;
        assert!(aes256_gcm_open(&key, &nonce, &aad, &bad).is_none());
    }
}
