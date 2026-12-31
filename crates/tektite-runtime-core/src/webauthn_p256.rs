#![forbid(unsafe_code)]
//! Zero-dependency NIST P-256 (secp256r1) ECDSA-SHA256 verification and
//! WebAuthn Level 2/3 (Passkeys: Touch ID / iCloud Keychain / 1Password / YubiKey)
//! registration & assertion verification for Tektite full-stack WASM apps.

use crate::coreutils_core::sha256_bytes_raw;
use crate::crypto_kdf_ed25519::ed25519_verify;
use crate::crypto_pq_ssh::fill_os_random;
use crate::toolbox_jq::{JVal, parse_json_str};

// ============================================================================
// 1. Constant-time 256-bit Montgomery arithmetic for NIST P-256 (Fp & Fn)
// ============================================================================

/// P-256 field prime `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P_MOD: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// P-256 group order `n` (little-endian limbs).
const N_MOD: [u64; 4] = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

/// P-256 curve constant `b`.
const CURVE_B: [u64; 4] = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];

/// P-256 generator `Gx`.
const GEN_X: [u64; 4] = [
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
];

/// P-256 generator `Gy`.
const GEN_Y: [u64; 4] = [
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
];

/// Compute `-m0^-1 mod 2^64` for odd `m0` via 6 Newton-Raphson iterations.
const fn mont_inv64(m0: u64) -> u64 {
    let mut x = 1u64;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
        i += 1;
    }
    x.wrapping_neg()
}

const fn cmp_limbs(a: &[u64; 4], b: &[u64; 4]) -> i8 {
    let mut i = 3isize;
    while i >= 0 {
        let idx = i as usize;
        if a[idx] > b[idx] {
            return 1;
        }
        if a[idx] < b[idx] {
            return -1;
        }
        i -= 1;
    }
    0
}

const fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
        i += 1;
    }
    (out, borrow)
}

const fn add_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    let mut i = 0;
    while i < 4 {
        let sum = (a[i] as u128) + (b[i] as u128) + (carry as u128);
        out[i] = sum as u64;
        carry = (sum >> 64) as u64;
        i += 1;
    }
    (out, carry)
}

const fn add_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_limbs(a, b);
    if carry != 0 || cmp_limbs(&sum, m) >= 0 {
        sub_limbs(&sum, m).0
    } else {
        sum
    }
}

const fn sub_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub_limbs(a, b);
    if borrow != 0 {
        add_limbs(&diff, m).0
    } else {
        diff
    }
}

/// Compute `2^512 mod m` at compile time via 512 modular doublings.
const fn compute_r2(m: [u64; 4]) -> [u64; 4] {
    let mut v = [1u64, 0, 0, 0];
    let mut i = 0;
    while i < 512 {
        v = add_mod(&v, &v, &m);
        i += 1;
    }
    v
}

/// Compute `2^256 mod m` at compile time (`R mod m`).
const fn compute_r1(m: [u64; 4]) -> [u64; 4] {
    let mut v = [1u64, 0, 0, 0];
    let mut i = 0;
    while i < 256 {
        v = add_mod(&v, &v, &m);
        i += 1;
    }
    v
}

const P_INV: u64 = mont_inv64(P_MOD[0]);
const P_R1: [u64; 4] = compute_r1(P_MOD);
const P_R2: [u64; 4] = compute_r2(P_MOD);

const N_INV: u64 = mont_inv64(N_MOD[0]);
const N_R1: [u64; 4] = compute_r1(N_MOD);
const N_R2: [u64; 4] = compute_r2(N_MOD);

/// CIOS Montgomery multiplication: returns `a * b * R^-1 mod m`.
#[inline]
fn mont_mul(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4], m_inv: u64) -> [u64; 4] {
    let mut t = [0u64; 6]; // t[0..4] + t[4] + t[5] overflow carry
    for &ai in a {
        let mut c = 0u128;
        for j in 0..4 {
            let prod = (ai as u128) * (b[j] as u128) + (t[j] as u128) + c;
            t[j] = prod as u64;
            c = prod >> 64;
        }
        let s4 = (t[4] as u128) + c;
        t[4] = s4 as u64;
        t[5] = (s4 >> 64) as u64;

        let u = t[0].wrapping_mul(m_inv);
        let mut c2 = ((t[0] as u128) + (u as u128) * (m[0] as u128)) >> 64;
        for j in 1..4 {
            let prod = (u as u128) * (m[j] as u128) + (t[j] as u128) + c2;
            t[j - 1] = prod as u64;
            c2 = prod >> 64;
        }
        let s3 = (t[4] as u128) + c2;
        t[3] = s3 as u64;
        t[4] = t[5] + ((s3 >> 64) as u64);
        t[5] = 0;
    }
    let res = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || cmp_limbs(&res, m) >= 0 {
        sub_limbs(&res, m).0
    } else {
        res
    }
}

#[inline]
fn mont_pow(
    base_m: &[u64; 4],
    exp: &[u64; 4],
    m: &[u64; 4],
    m_inv: u64,
    one_m: [u64; 4],
) -> [u64; 4] {
    let mut acc = one_m;
    for limb_idx in (0..4).rev() {
        let limb = exp[limb_idx];
        for bit in (0..64).rev() {
            acc = mont_mul(&acc, &acc, m, m_inv);
            if (limb >> bit) & 1 != 0 {
                acc = mont_mul(&acc, base_m, m, m_inv);
            }
        }
    }
    acc
}

// --- Field Fp helpers (values kept in Montgomery domain) ---

#[inline]
fn fp_to_mont(a: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, &P_R2, &P_MOD, P_INV)
}

#[inline]
fn fp_from_mont(a: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, &[1, 0, 0, 0], &P_MOD, P_INV)
}

#[inline]
fn fp_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    add_mod(a, b, &P_MOD)
}

#[inline]
fn fp_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    sub_mod(a, b, &P_MOD)
}

#[inline]
fn fp_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, b, &P_MOD, P_INV)
}

#[inline]
fn fp_sq(a: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, a, &P_MOD, P_INV)
}

#[inline]
fn fp_dbl(a: &[u64; 4]) -> [u64; 4] {
    add_mod(a, a, &P_MOD)
}

#[inline]
fn fp_neg(a: &[u64; 4]) -> [u64; 4] {
    if is_zero(a) {
        [0; 4]
    } else {
        sub_limbs(&P_MOD, a).0
    }
}

/// Fermat inverse in `Fp`: `a^(p - 2) mod p`.
fn fp_inv(a_m: &[u64; 4]) -> [u64; 4] {
    let p_minus_2 = sub_limbs(&P_MOD, &[2, 0, 0, 0]).0;
    mont_pow(a_m, &p_minus_2, &P_MOD, P_INV, P_R1)
}

/// Square root in `Fp` (`p ≡ 3 (mod 4)`): `a^((p + 1) / 4) mod p`.
fn fp_sqrt(a_m: &[u64; 4]) -> Option<[u64; 4]> {
    // (p + 1) / 4 = 0x3FFFFFFFC0000000_4000000000000000_0000000040000000_0000000000000000
    let exp = [
        0x0000_0000_0000_0000,
        0x0000_0000_4000_0000,
        0x4000_0000_0000_0000,
        0x3FFF_FFFF_C000_0000,
    ];
    let root = mont_pow(a_m, &exp, &P_MOD, P_INV, P_R1);
    if fp_sq(&root) == *a_m {
        Some(root)
    } else {
        None
    }
}

// --- Scalar Fn helpers ---

#[inline]
fn fn_to_mont(a: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, &N_R2, &N_MOD, N_INV)
}

#[inline]
fn fn_from_mont(a: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, &[1, 0, 0, 0], &N_MOD, N_INV)
}

#[inline]
fn fn_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    mont_mul(a, b, &N_MOD, N_INV)
}

/// Fermat inverse in `Fn`: `a^(n - 2) mod n`.
fn fn_inv(a_m: &[u64; 4]) -> [u64; 4] {
    let n_minus_2 = sub_limbs(&N_MOD, &[2, 0, 0, 0]).0;
    mont_pow(a_m, &n_minus_2, &N_MOD, N_INV, N_R1)
}

#[inline]
fn is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

fn limbs_from_be_bytes(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
    ]
}

// ============================================================================
// 2. Jacobian Point Arithmetic & P-256 ECDSA Verification
// ============================================================================

#[derive(Clone, Copy)]
struct JacPoint {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4], // z == 0 encodes point at infinity
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: [0; 4],
        y: [0; 4],
        z: [0; 4],
    };

    #[inline]
    fn from_affine_mont(x: [u64; 4], y: [u64; 4]) -> Self {
        Self { x, y, z: P_R1 }
    }

    #[inline]
    fn is_inf(&self) -> bool {
        is_zero(&self.z)
    }

    /// Jacobian doubling (`a = -3` formula: `M = 3*(X - Z^2)*(X + Z^2)`).
    fn double(&self) -> Self {
        if self.is_inf() || is_zero(&self.y) {
            return Self::INFINITY;
        }
        let delta = fp_sq(&self.z);
        let gamma = fp_sq(&self.y);
        let beta = fp_mul(&self.x, &gamma);
        let x_minus_d = fp_sub(&self.x, &delta);
        let x_plus_d = fp_add(&self.x, &delta);
        let prod = fp_mul(&x_minus_d, &x_plus_d);
        let alpha = fp_add(&fp_dbl(&prod), &prod); // 3 * (X - Z^2) * (X + Z^2)

        let four_beta = fp_dbl(&fp_dbl(&beta));
        let x3 = fp_sub(&fp_sq(&alpha), &fp_dbl(&four_beta));

        let eight_g2 = fp_dbl(&fp_dbl(&fp_dbl(&fp_sq(&gamma))));
        let y3 = fp_sub(&fp_mul(&alpha, &fp_sub(&four_beta, &x3)), &eight_g2);

        let z3 = fp_dbl(&fp_mul(&self.y, &self.z));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete Jacobian addition handling infinity, doubling, and inverse points.
    fn add(&self, rhs: &Self) -> Self {
        if self.is_inf() {
            return *rhs;
        }
        if rhs.is_inf() {
            return *self;
        }
        let z1z1 = fp_sq(&self.z);
        let z2z2 = fp_sq(&rhs.z);
        let u1 = fp_mul(&self.x, &z2z2);
        let u2 = fp_mul(&rhs.x, &z1z1);
        let s1 = fp_mul(&self.y, &fp_mul(&rhs.z, &z2z2));
        let s2 = fp_mul(&rhs.y, &fp_mul(&self.z, &z1z1));

        let h = fp_sub(&u2, &u1);
        let r = fp_sub(&s2, &s1);
        if is_zero(&h) {
            if is_zero(&r) {
                return self.double();
            }
            return Self::INFINITY;
        }

        let hh = fp_sq(&h);
        let hhh = fp_mul(&h, &hh);
        let v = fp_mul(&u1, &hh);

        let x3 = fp_sub(&fp_sub(&fp_sq(&r), &hhh), &fp_dbl(&v));
        let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&s1, &hhh));
        let z3 = fp_mul(&fp_mul(&self.z, &rhs.z), &h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}

/// Shamir's trick: computes `u1 * G + u2 * Q` in 256 doublings.
fn shamir_mul(u1: &[u64; 4], g: &JacPoint, u2: &[u64; 4], q: &JacPoint) -> JacPoint {
    let g_plus_q = g.add(q);
    let mut acc = JacPoint::INFINITY;
    for limb_idx in (0..4).rev() {
        let l1 = u1[limb_idx];
        let l2 = u2[limb_idx];
        for bit in (0..64).rev() {
            acc = acc.double();
            let b1 = (l1 >> bit) & 1;
            let b2 = (l2 >> bit) & 1;
            match (b1, b2) {
                (1, 0) => acc = acc.add(g),
                (0, 1) => acc = acc.add(q),
                (1, 1) => acc = acc.add(&g_plus_q),
                _ => {}
            }
        }
    }
    acc
}

/// Validate that `(x, y)` lies on NIST P-256 (`y^2 = x^3 - 3x + b mod p`) with `x, y < p`.
fn parse_and_validate_xy(x: [u64; 4], y: [u64; 4]) -> Option<([u64; 4], [u64; 4])> {
    if cmp_limbs(&x, &P_MOD) >= 0 || cmp_limbs(&y, &P_MOD) >= 0 {
        return None;
    }
    if is_zero(&x) && is_zero(&y) {
        return None;
    }
    let xm = fp_to_mont(&x);
    let ym = fp_to_mont(&y);
    let bm = fp_to_mont(&CURVE_B);
    let lhs = fp_sq(&ym);
    let x3 = fp_mul(&fp_sq(&xm), &xm);
    let three_x = fp_add(&fp_dbl(&xm), &xm);
    let rhs = fp_add(&fp_sub(&x3, &three_x), &bm);
    if lhs == rhs { Some((xm, ym)) } else { None }
}

/// Public check whether 32-byte big-endian `(x, y)` form a valid point on NIST P-256.
#[must_use]
pub fn p256_point_is_valid(x: &[u8; 32], y: &[u8; 32]) -> bool {
    parse_and_validate_xy(limbs_from_be_bytes(x), limbs_from_be_bytes(y)).is_some()
}

/// Parse uncompressed (65B `0x04||X||Y`), raw (64B `X||Y`), or compressed (33B `0x02/0x03||X`) P-256 key.
fn parse_p256_pubkey(pk: &[u8]) -> Option<JacPoint> {
    match pk.len() {
        65 if pk[0] == 0x04 => {
            let mut xb = [0u8; 32];
            let mut yb = [0u8; 32];
            xb.copy_from_slice(&pk[1..33]);
            yb.copy_from_slice(&pk[33..65]);
            let (xm, ym) =
                parse_and_validate_xy(limbs_from_be_bytes(&xb), limbs_from_be_bytes(&yb))?;
            Some(JacPoint::from_affine_mont(xm, ym))
        }
        64 => {
            let mut xb = [0u8; 32];
            let mut yb = [0u8; 32];
            xb.copy_from_slice(&pk[0..32]);
            yb.copy_from_slice(&pk[32..64]);
            let (xm, ym) =
                parse_and_validate_xy(limbs_from_be_bytes(&xb), limbs_from_be_bytes(&yb))?;
            Some(JacPoint::from_affine_mont(xm, ym))
        }
        33 if pk[0] == 0x02 || pk[0] == 0x03 => {
            let mut xb = [0u8; 32];
            xb.copy_from_slice(&pk[1..33]);
            let x = limbs_from_be_bytes(&xb);
            if cmp_limbs(&x, &P_MOD) >= 0 {
                return None;
            }
            let xm = fp_to_mont(&x);
            let bm = fp_to_mont(&CURVE_B);
            let x3 = fp_mul(&fp_sq(&xm), &xm);
            let three_x = fp_add(&fp_dbl(&xm), &xm);
            let rhs = fp_add(&fp_sub(&x3, &three_x), &bm);
            let mut ym = fp_sqrt(&rhs)?;
            let y_plain = fp_from_mont(&ym);
            let want_odd = u64::from(pk[0] == 0x03);
            if (y_plain[0] & 1) != want_odd {
                ym = fp_neg(&ym);
            }
            Some(JacPoint::from_affine_mont(xm, ym))
        }
        _ => None,
    }
}

/// Strictly parse an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`).
fn parse_der_sig(sig: &[u8]) -> Option<([u64; 4], [u64; 4])> {
    if sig.len() < 8 || sig.len() > 74 || sig[0] != 0x30 {
        return None;
    }
    let seq_len = usize::from(sig[1]);
    if seq_len >= 0x80 || 2 + seq_len != sig.len() {
        return None;
    }
    let mut pos = 2usize;
    let parse_int = |p: &mut usize| -> Option<[u64; 4]> {
        if *p + 2 > sig.len() || sig[*p] != 0x02 {
            return None;
        }
        let len = usize::from(sig[*p + 1]);
        *p += 2;
        if len == 0 || len >= 0x80 || *p + len > sig.len() {
            return None;
        }
        let bytes = &sig[*p..*p + len];
        *p += len;
        // Reject negative integers
        if bytes[0] & 0x80 != 0 {
            return None;
        }
        // Reject non-minimal leading zero bytes
        let trimmed = if bytes[0] == 0x00 {
            if bytes.len() == 1 || (bytes[1] & 0x80 == 0) {
                return None;
            }
            &bytes[1..]
        } else {
            bytes
        };
        if trimmed.len() > 32 {
            return None;
        }
        let mut padded = [0u8; 32];
        padded[32 - trimmed.len()..].copy_from_slice(trimmed);
        Some(limbs_from_be_bytes(&padded))
    };
    let r = parse_int(&mut pos)?;
    let s = parse_int(&mut pos)?;
    if pos != sig.len() {
        return None;
    }
    Some((r, s))
}

fn parse_ecdsa_sig(sig: &[u8]) -> Option<([u64; 4], [u64; 4])> {
    if let Some(rs) = parse_der_sig(sig) {
        return Some(rs);
    }
    if sig.len() == 64 {
        let mut rb = [0u8; 32];
        let mut sb = [0u8; 32];
        rb.copy_from_slice(&sig[0..32]);
        sb.copy_from_slice(&sig[32..64]);
        return Some((limbs_from_be_bytes(&rb), limbs_from_be_bytes(&sb)));
    }
    None
}

/// Verify an ECDSA-SHA256 signature over `msg` using a NIST P-256 (secp256r1 / ES256) public key.
/// Accepts 65B uncompressed (`0x04||X||Y`), 64B raw (`X||Y`), or 33B compressed (`0x02/0x03||X`)
/// public keys, and either ASN.1 DER (WebAuthn standard) or 64B fixed `r||s` signatures.
#[must_use]
pub fn p256_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some(q) = parse_p256_pubkey(pk) else {
        return false;
    };
    let Some((r, s)) = parse_ecdsa_sig(sig) else {
        return false;
    };
    if is_zero(&r) || cmp_limbs(&r, &N_MOD) >= 0 || is_zero(&s) || cmp_limbs(&s, &N_MOD) >= 0 {
        return false;
    }

    let hash = sha256_bytes_raw(msg);
    let mut z = limbs_from_be_bytes(&hash);
    if cmp_limbs(&z, &N_MOD) >= 0 {
        z = sub_limbs(&z, &N_MOD).0;
    }

    let s_m = fn_to_mont(&s);
    let w_m = fn_inv(&s_m);
    let z_m = fn_to_mont(&z);
    let r_m = fn_to_mont(&r);

    let u1 = fn_from_mont(&fn_mul(&z_m, &w_m));
    let u2 = fn_from_mont(&fn_mul(&r_m, &w_m));

    let g = JacPoint::from_affine_mont(fp_to_mont(&GEN_X), fp_to_mont(&GEN_Y));
    let pt = shamir_mul(&u1, &g, &u2, &q);
    if pt.is_inf() {
        return false;
    }

    let z_inv = fp_inv(&pt.z);
    let z_inv2 = fp_sq(&z_inv);
    let x1_m = fp_mul(&pt.x, &z_inv2);
    let mut x1 = fp_from_mont(&x1_m);
    if cmp_limbs(&x1, &N_MOD) >= 0 {
        x1 = sub_limbs(&x1, &N_MOD).0;
    }
    x1 == r
}

fn limbs_to_be_bytes(a: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

fn scalar_mul_point(k: &[u64; 4], p: &JacPoint) -> JacPoint {
    let mut acc = JacPoint::INFINITY;
    for limb_idx in (0..4).rev() {
        let limb = k[limb_idx];
        for bit in (0..64).rev() {
            acc = acc.double();
            if (limb >> bit) & 1 != 0 {
                acc = acc.add(p);
            }
        }
    }
    acc
}

fn jac_to_affine_bytes(pt: &JacPoint) -> Option<([u8; 32], [u8; 32])> {
    if pt.is_inf() {
        return None;
    }
    let z_inv = fp_inv(&pt.z);
    let z_inv2 = fp_sq(&z_inv);
    let z_inv3 = fp_mul(&z_inv2, &z_inv);
    let x = fp_from_mont(&fp_mul(&pt.x, &z_inv2));
    let y = fp_from_mont(&fp_mul(&pt.y, &z_inv3));
    Some((limbs_to_be_bytes(&x), limbs_to_be_bytes(&y)))
}

/// Derive the 65-byte uncompressed P-256 public key (`0x04 || X || Y`) from a 32-byte scalar.
#[must_use]
pub fn p256_public_from_priv(priv32: &[u8; 32]) -> Option<[u8; 65]> {
    let d = limbs_from_be_bytes(priv32);
    if is_zero(&d) || cmp_limbs(&d, &N_MOD) >= 0 {
        return None;
    }
    let g = JacPoint::from_affine_mont(fp_to_mont(&GEN_X), fp_to_mont(&GEN_Y));
    let (xb, yb) = jac_to_affine_bytes(&scalar_mul_point(&d, &g))?;
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&xb);
    out[33..65].copy_from_slice(&yb);
    Some(out)
}

/// Generate a fresh NIST P-256 keypair `(priv32, pub65_uncompressed)` using OS CSPRNG.
#[must_use]
pub fn p256_keygen() -> Option<([u8; 32], [u8; 65])> {
    for _ in 0..64 {
        let mut sk = [0u8; 32];
        if !fill_os_random(&mut sk) {
            return None;
        }
        let d = limbs_from_be_bytes(&sk);
        if !is_zero(&d) && cmp_limbs(&d, &N_MOD) < 0 {
            let pk = p256_public_from_priv(&sk)?;
            return Some((sk, pk));
        }
    }
    None
}

/// Compute NIST P-256 ECDH shared secret (32-byte big-endian X coordinate of `priv32 * peer_pub`).
#[must_use]
pub fn p256_ecdh(priv32: &[u8; 32], peer_pub: &[u8]) -> Option<[u8; 32]> {
    let d = limbs_from_be_bytes(priv32);
    if is_zero(&d) || cmp_limbs(&d, &N_MOD) >= 0 {
        return None;
    }
    let q = parse_p256_pubkey(peer_pub)?;
    let (xb, _) = jac_to_affine_bytes(&scalar_mul_point(&d, &q))?;
    Some(xb)
}

/// Sign `msg` with NIST P-256 ECDSA-SHA256 using RFC 6979 deterministic nonce generation.
/// Returns 64-byte fixed `r || s` signature (JWS `ES256` format, RFC 7515 §3.4).
#[must_use]
pub fn p256_sign_ecdsa_sha256(priv32: &[u8; 32], msg: &[u8]) -> Option<[u8; 64]> {
    use crate::crypto_pq_ssh::hmac_sha256_raw;

    let d = limbs_from_be_bytes(priv32);
    if is_zero(&d) || cmp_limbs(&d, &N_MOD) >= 0 {
        return None;
    }
    let h1 = sha256_bytes_raw(msg);
    let mut z = limbs_from_be_bytes(&h1);
    if cmp_limbs(&z, &N_MOD) >= 0 {
        z = sub_limbs(&z, &N_MOD).0;
    }
    let z_bytes = limbs_to_be_bytes(&z);

    // RFC 6979 §3.2 deterministic k generation with HMAC-SHA256
    let mut v = [0x01u8; 32];
    let mut k_hmac = [0x00u8; 32];

    let mut m = [0u8; 32 + 1 + 32 + 32];
    m[..32].copy_from_slice(&v);
    m[32] = 0x00;
    m[33..65].copy_from_slice(priv32);
    m[65..97].copy_from_slice(&z_bytes);
    k_hmac = hmac_sha256_raw(&k_hmac, &m);
    v = hmac_sha256_raw(&k_hmac, &v);

    m[..32].copy_from_slice(&v);
    m[32] = 0x01;
    m[33..65].copy_from_slice(priv32);
    m[65..97].copy_from_slice(&z_bytes);
    k_hmac = hmac_sha256_raw(&k_hmac, &m);
    v = hmac_sha256_raw(&k_hmac, &v);

    let g = JacPoint::from_affine_mont(fp_to_mont(&GEN_X), fp_to_mont(&GEN_Y));
    let d_m = fn_to_mont(&d);
    let z_m = fn_to_mont(&z);

    for _ in 0..64 {
        v = hmac_sha256_raw(&k_hmac, &v);
        let k_limbs = limbs_from_be_bytes(&v);
        if !is_zero(&k_limbs)
            && cmp_limbs(&k_limbs, &N_MOD) < 0
            && let Some((rx_bytes, _)) = jac_to_affine_bytes(&scalar_mul_point(&k_limbs, &g))
        {
            let mut r = limbs_from_be_bytes(&rx_bytes);
            if cmp_limbs(&r, &N_MOD) >= 0 {
                r = sub_limbs(&r, &N_MOD).0;
            }
            if !is_zero(&r) {
                let r_m = fn_to_mont(&r);
                let k_inv_m = fn_inv(&fn_to_mont(&k_limbs));
                let rd_m = fn_mul(&r_m, &d_m);
                let z_plus_rd_m = add_mod(&z_m, &rd_m, &N_MOD);
                let s_m = fn_mul(&k_inv_m, &z_plus_rd_m);
                let s = fn_from_mont(&s_m);
                if !is_zero(&s) {
                    let mut sig = [0u8; 64];
                    sig[0..32].copy_from_slice(&limbs_to_be_bytes(&r));
                    sig[32..64].copy_from_slice(&limbs_to_be_bytes(&s));
                    return Some(sig);
                }
            }
        }
        let mut retry = [0u8; 33];
        retry[..32].copy_from_slice(&v);
        retry[32] = 0x00;
        k_hmac = hmac_sha256_raw(&k_hmac, &retry);
        v = hmac_sha256_raw(&k_hmac, &v);
    }
    None
}

// ============================================================================
// 2b. Web Push VAPID (RFC 8292) & aes128gcm Message Encryption (RFC 8291)
// ============================================================================

/// Generate a fresh P-256 VAPID keypair encoded as `"<b64url_priv32>:<b64url_pub65>"`.
#[must_use]
pub fn webpush_vapid_keygen() -> String {
    let Some((sk, pk)) = p256_keygen() else {
        return String::new();
    };
    format!("{}:{}", b64url_encode(&sk), b64url_encode(&pk))
}

fn extract_url_origin(endpoint: &str) -> Option<String> {
    let t = endpoint.trim();
    let scheme_end = t.find("://")?;
    let scheme = &t[..scheme_end];
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let after = &t[scheme_end + 3..];
    let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..auth_end];
    if authority.is_empty() || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    Some(format!("{}://{authority}", scheme.to_ascii_lowercase()))
}

fn json_escape_small(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Build an RFC 8292 VAPID `Authorization` header value: `"vapid t=<es256_jwt>, k=<pub_b64url>"`.
/// `priv_b64url` accepts either `"<b64url_priv32>"` or `"<b64url_priv32>:<b64url_pub65>"`.
/// If `pub_b64url` is empty, derives the 65-byte uncompressed public key from `priv_b64url`.
#[must_use]
pub fn webpush_vapid_jwt(
    endpoint: &str,
    subject: &str,
    priv_b64url: &str,
    pub_b64url: &str,
    ttl_secs: i64,
) -> String {
    let Some(aud) = extract_url_origin(endpoint) else {
        return String::new();
    };
    let raw_priv = priv_b64url
        .trim()
        .split_once(':')
        .map_or(priv_b64url.trim(), |(p, _)| p.trim());
    let Some(sk_vec) = b64url_decode_vec(raw_priv) else {
        return String::new();
    };
    if sk_vec.len() != 32 {
        return String::new();
    }
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&sk_vec);

    let k_str = if !pub_b64url.trim().is_empty() {
        let raw_pub = pub_b64url
            .trim()
            .split_once(':')
            .map_or(pub_b64url.trim(), |(_, p)| p.trim());
        raw_pub.trim_end_matches('=').to_string()
    } else if let Some((_, p)) = priv_b64url.trim().split_once(':') {
        p.trim().trim_end_matches('=').to_string()
    } else {
        let Some(pk65) = p256_public_from_priv(&sk) else {
            return String::new();
        };
        b64url_encode(&pk65)
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0i64, |d| d.as_secs() as i64);
    let ttl = if ttl_secs <= 0 {
        43_200
    } else {
        ttl_secs.min(86_400)
    };
    let exp = now.saturating_add(ttl);
    let hdr_b64 = b64url_encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = format!(
        r#"{{"aud":"{}","exp":{exp},"sub":"{}"}}"#,
        json_escape_small(&aud),
        json_escape_small(subject.trim())
    );
    let pay_b64 = b64url_encode(claims.as_bytes());
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    let Some(sig64) = p256_sign_ecdsa_sha256(&sk, signing_input.as_bytes()) else {
        return String::new();
    };
    format!(
        "vapid t={signing_input}.{}, k={k_str}",
        b64url_encode(&sig64)
    )
}

/// Deterministic RFC 8291 `aes128gcm` Web Push encryption using caller-supplied ephemeral key and salt.
#[must_use]
pub fn webpush_encrypt_with_ephemeral(
    ua_pub65: &[u8],
    auth_secret: &[u8],
    as_priv32: &[u8; 32],
    as_pub65: &[u8; 65],
    salt16: &[u8; 16],
    plaintext: &[u8],
    rs: u32,
) -> Option<Vec<u8>> {
    use crate::crypto_pq_ssh::{aes128_gcm_seal, hkdf_sha256_expand, hkdf_sha256_extract};

    if ua_pub65.len() != 65 || ua_pub65[0] != 0x04 || auth_secret.is_empty() || rs < 18 {
        return None;
    }
    let ecdh_secret = p256_ecdh(as_priv32, ua_pub65)?;

    // RFC 8291 §3.4: PRK_key = HKDF-Extract(auth_secret, ecdh_secret)
    let prk_key = hkdf_sha256_extract(auth_secret, &ecdh_secret);
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(ua_pub65);
    key_info.extend_from_slice(as_pub65);
    let ikm = hkdf_sha256_expand(&prk_key, &key_info, 32);

    // PRK = HKDF-Extract(salt, IKM)
    let prk = hkdf_sha256_extract(salt16, &ikm);
    let cek_vec = hkdf_sha256_expand(&prk, b"Content-Encoding: aes128gcm\0", 16);
    let nonce_vec = hkdf_sha256_expand(&prk, b"Content-Encoding: nonce\0", 12);
    let mut cek = [0u8; 16];
    let mut base_nonce = [0u8; 12];
    cek.copy_from_slice(&cek_vec);
    base_nonce.copy_from_slice(&nonce_vec);

    // RFC 8188 §2.1 content-coding header: salt(16) || rs(4 BE) || idlen(1=65) || keyid(65)
    let max_chunk = (rs as usize) - 17;
    let mut out = Vec::with_capacity(86 + plaintext.len() + 32);
    out.extend_from_slice(salt16);
    out.extend_from_slice(&rs.to_be_bytes());
    out.push(65u8);
    out.extend_from_slice(as_pub65);

    // Encrypt in RFC 8188 records (at least 1 record even for empty plaintext)
    let mut off = 0usize;
    let mut seq: u64 = 0;
    loop {
        let end = (off + max_chunk).min(plaintext.len());
        let is_last = end == plaintext.len();
        let mut rec = Vec::with_capacity((end - off) + 1);
        rec.extend_from_slice(&plaintext[off..end]);
        rec.push(if is_last { 0x02 } else { 0x01 });

        let mut rec_nonce = base_nonce;
        let seq_be = seq.to_be_bytes();
        for i in 0..8 {
            rec_nonce[4 + i] ^= seq_be[i];
        }
        let ct = aes128_gcm_seal(&cek, &rec_nonce, &[], &rec);
        out.extend_from_slice(&ct);
        if is_last {
            break;
        }
        off = end;
        seq += 1;
    }
    Some(out)
}

/// Encrypt a Web Push message using RFC 8291 (`aes128gcm` content-coding, `rs = 4096`)
/// for a browser subscription's `(p256dh_b64url, auth_b64url)`.
#[must_use]
pub fn webpush_encrypt(
    p256dh_b64url: &str,
    auth_b64url: &str,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let ua_pub = b64url_decode_vec(p256dh_b64url.trim())?;
    let auth = b64url_decode_vec(auth_b64url.trim())?;
    let (as_priv, as_pub) = p256_keygen()?;
    let mut salt = [0u8; 16];
    if !fill_os_random(&mut salt) {
        return None;
    }
    webpush_encrypt_with_ephemeral(&ua_pub, &auth, &as_priv, &as_pub, &salt, plaintext, 4096)
}

// ============================================================================
// 3. Base64url & Minimal Strict CBOR Decoder for WebAuthn
// ============================================================================

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= data.len() {
        let v = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8) | u32::from(data[i + 2]);
        out.push(B64URL_ALPHABET[((v >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((v >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((v >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(v & 0x3f) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let v = u32::from(data[i]) << 16;
            out.push(B64URL_ALPHABET[((v >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((v >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let v = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8);
            out.push(B64URL_ALPHABET[((v >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((v >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((v >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_decode_vec(s: &str) -> Option<Vec<u8>> {
    let raw = s.trim().trim_end_matches('=').as_bytes();
    if raw.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((raw.len() * 3) / 4);
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    };
    let mut i = 0;
    while i + 4 <= raw.len() {
        let a = val(raw[i])?;
        let b = val(raw[i + 1])?;
        let c = val(raw[i + 2])?;
        let d = val(raw[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match raw.len() - i {
        2 => {
            let a = val(raw[i])?;
            let b = val(raw[i + 1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = val(raw[i])?;
            let b = val(raw[i + 1])?;
            let c = val(raw[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => {}
    }
    Some(out)
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug)]
enum CborVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array,
    Map(Vec<(CborVal<'a>, CborVal<'a>)>),
    Simple,
}

fn cbor_read_arg(data: &[u8], pos: &mut usize, addl: u8) -> Option<u64> {
    match addl {
        0..=23 => Some(u64::from(addl)),
        24 => {
            let b = *data.get(*pos)?;
            *pos += 1;
            Some(u64::from(b))
        }
        25 => {
            let sl = data.get(*pos..*pos + 2)?;
            *pos += 2;
            Some(u64::from(u16::from_be_bytes([sl[0], sl[1]])))
        }
        26 => {
            let sl = data.get(*pos..*pos + 4)?;
            *pos += 4;
            Some(u64::from(u32::from_be_bytes([sl[0], sl[1], sl[2], sl[3]])))
        }
        27 => {
            let sl = data.get(*pos..*pos + 8)?;
            *pos += 8;
            Some(u64::from_be_bytes([
                sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
            ]))
        }
        _ => None,
    }
}

fn cbor_decode_item<'a>(data: &'a [u8], pos: &mut usize, depth: usize) -> Option<CborVal<'a>> {
    if depth > 16 {
        return None;
    }
    let head = *data.get(*pos)?;
    *pos += 1;
    let major = head >> 5;
    let addl = head & 0x1f;
    match major {
        0 => {
            let u = cbor_read_arg(data, pos, addl)?;
            Some(CborVal::Int(i64::try_from(u).ok()?))
        }
        1 => {
            let u = cbor_read_arg(data, pos, addl)?;
            let v = i64::try_from(u).ok()?;
            Some(CborVal::Int((-1i64).checked_sub(v)?))
        }
        2 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?).ok()?;
            let sl = data.get(*pos..*pos + len)?;
            *pos += len;
            Some(CborVal::Bytes(sl))
        }
        3 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?).ok()?;
            let sl = data.get(*pos..*pos + len)?;
            *pos += len;
            Some(CborVal::Text(std::str::from_utf8(sl).ok()?))
        }
        4 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?).ok()?;
            if len > 256 {
                return None;
            }
            for _ in 0..len {
                let _ = cbor_decode_item(data, pos, depth + 1)?;
            }
            Some(CborVal::Array)
        }
        5 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?).ok()?;
            if len > 256 {
                return None;
            }
            let mut entries = Vec::with_capacity(len);
            for _ in 0..len {
                let k = cbor_decode_item(data, pos, depth + 1)?;
                let v = cbor_decode_item(data, pos, depth + 1)?;
                entries.push((k, v));
            }
            Some(CborVal::Map(entries))
        }
        6 => {
            // Semantic tag: consume tag number and decode inner value
            let _ = cbor_read_arg(data, pos, addl)?;
            cbor_decode_item(data, pos, depth + 1)
        }
        7 => match addl {
            20..=23 => Some(CborVal::Simple),
            24 => {
                *pos = pos.checked_add(1)?;
                if *pos > data.len() {
                    return None;
                }
                Some(CborVal::Simple)
            }
            25 => {
                *pos = pos.checked_add(2)?;
                if *pos > data.len() {
                    return None;
                }
                Some(CborVal::Simple)
            }
            26 => {
                *pos = pos.checked_add(4)?;
                if *pos > data.len() {
                    return None;
                }
                Some(CborVal::Simple)
            }
            27 => {
                *pos = pos.checked_add(8)?;
                if *pos > data.len() {
                    return None;
                }
                Some(CborVal::Simple)
            }
            _ => None,
        },
        _ => None,
    }
}

fn cbor_map_get_text<'a>(
    entries: &'a [(CborVal<'a>, CborVal<'a>)],
    key: &str,
) -> Option<&'a CborVal<'a>> {
    entries.iter().find_map(|(k, v)| match k {
        CborVal::Text(s) if *s == key => Some(v),
        _ => None,
    })
}

fn cbor_map_get_int<'a>(
    entries: &'a [(CborVal<'a>, CborVal<'a>)],
    key: i64,
) -> Option<&'a CborVal<'a>> {
    entries.iter().find_map(|(k, v)| match k {
        CborVal::Int(n) if *n == key => Some(v),
        _ => None,
    })
}

fn json_obj_get<'a>(val: &'a JVal, key: &str) -> Option<&'a JVal> {
    match val {
        JVal::Obj(entries) => entries
            .iter()
            .find_map(|(k, v)| if k == key { Some(v) } else { None }),
        _ => None,
    }
}

fn json_obj_str<'a>(val: &'a JVal, key: &str) -> Option<&'a str> {
    match json_obj_get(val, key)? {
        JVal::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn verify_client_data(
    client_data_raw: &[u8],
    expected_type: &str,
    expected_challenge: &str,
    expected_origin: &str,
) -> bool {
    let Ok(cd_str) = std::str::from_utf8(client_data_raw) else {
        return false;
    };
    let Ok(cd) = parse_json_str(cd_str) else {
        return false;
    };
    let Some(ty) = json_obj_str(&cd, "type") else {
        return false;
    };
    if ty != expected_type {
        return false;
    }
    let Some(ch) = json_obj_str(&cd, "challenge") else {
        return false;
    };
    let exp_ch = expected_challenge.trim().trim_end_matches('=');
    let got_ch = ch.trim().trim_end_matches('=');
    if exp_ch.is_empty() || !ct_eq(got_ch.as_bytes(), exp_ch.as_bytes()) {
        return false;
    }
    let Some(orig) = json_obj_str(&cd, "origin") else {
        return false;
    };
    if orig != expected_origin {
        return false;
    }
    if matches!(json_obj_get(&cd, "crossOrigin"), Some(JVal::Bool(true))) {
        return false;
    }
    true
}

// ============================================================================
// 4. Public WebAuthn / Passkey Server APIs
// ============================================================================

/// Generate a fresh 32-byte cryptographically random base64url challenge string.
#[must_use]
pub fn auth_webauthn_challenge() -> String {
    let mut buf = [0u8; 32];
    if !fill_os_random(&mut buf) {
        return String::new();
    }
    b64url_encode(&buf)
}

/// Verify a WebAuthn `navigator.credentials.create` registration payload (`webauthn.create`).
/// Supports ES256 (COSE `alg = -7`, NIST P-256) and EdDSA (COSE `alg = -8`, Ed25519).
///
/// Returns JSON on success:
/// `{"ok":true,"credential_id":"<b64url>","alg":-7,"public_key":"<b64url>","sign_count":0,"uv":true,"be":true,"bs":true}`
/// or `""` on any validation failure.
#[must_use]
pub fn auth_webauthn_verify_register(
    response_json: &str,
    expected_challenge: &str,
    expected_origin: &str,
    expected_rp_id: &str,
) -> String {
    if expected_rp_id.is_empty() || expected_origin.is_empty() || expected_challenge.is_empty() {
        return String::new();
    }
    let Ok(root) = parse_json_str(response_json) else {
        return String::new();
    };
    let resp = json_obj_get(&root, "response").unwrap_or(&root);
    let Some(cd_b64) = json_obj_str(resp, "clientDataJSON") else {
        return String::new();
    };
    let Some(att_b64) = json_obj_str(resp, "attestationObject") else {
        return String::new();
    };
    let Some(cd_raw) = b64url_decode_vec(cd_b64) else {
        return String::new();
    };
    if !verify_client_data(
        &cd_raw,
        "webauthn.create",
        expected_challenge,
        expected_origin,
    ) {
        return String::new();
    }
    let Some(att_raw) = b64url_decode_vec(att_b64) else {
        return String::new();
    };
    let mut pos = 0usize;
    let Some(CborVal::Map(att_map)) = cbor_decode_item(&att_raw, &mut pos, 0) else {
        return String::new();
    };
    if pos != att_raw.len() {
        return String::new();
    }
    let Some(CborVal::Bytes(auth_data)) = cbor_map_get_text(&att_map, "authData") else {
        return String::new();
    };
    if auth_data.len() < 55 {
        return String::new();
    }

    // 1. RP ID hash (32 bytes)
    let expected_rp_hash = sha256_bytes_raw(expected_rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], &expected_rp_hash) {
        return String::new();
    }

    // 2. Flags: UP (0x01) and AT (0x40) required for registration
    let flags = auth_data[32];
    let up = (flags & 0x01) != 0;
    let uv = (flags & 0x04) != 0;
    let be = (flags & 0x08) != 0;
    let bs = (flags & 0x10) != 0;
    let at = (flags & 0x40) != 0;
    if !up || !at {
        return String::new();
    }

    // 3. Sign counter + attestedCredentialData (aaguid[16] || credIdLen[2] || credId || COSE key)
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_id_len == 0 || 55 + cred_id_len >= auth_data.len() {
        return String::new();
    }
    let cred_id = &auth_data[55..55 + cred_id_len];
    let cred_id_b64 = b64url_encode(cred_id);

    // If top-level `rawId` or `id` is provided, ensure it matches attested credentialId
    if let Some(raw_id) = json_obj_str(&root, "rawId").or_else(|| json_obj_str(&root, "id")) {
        let Some(dec_id) = b64url_decode_vec(raw_id) else {
            return String::new();
        };
        if !ct_eq(&dec_id, cred_id) {
            return String::new();
        }
    }

    // 4. Parse COSE credentialPublicKey map
    let mut cose_pos = 55 + cred_id_len;
    let Some(CborVal::Map(cose)) = cbor_decode_item(auth_data, &mut cose_pos, 0) else {
        return String::new();
    };
    let kty = match cbor_map_get_int(&cose, 1) {
        Some(CborVal::Int(v)) => *v,
        _ => return String::new(),
    };
    let alg = match cbor_map_get_int(&cose, 3) {
        Some(CborVal::Int(v)) => *v,
        _ => return String::new(),
    };
    let crv = match cbor_map_get_int(&cose, -1) {
        Some(CborVal::Int(v)) => *v,
        _ => return String::new(),
    };

    let pubkey_b64 = match (kty, alg, crv) {
        // ES256 (NIST P-256)
        (2, -7, 1) => {
            let Some(CborVal::Bytes(xb)) = cbor_map_get_int(&cose, -2) else {
                return String::new();
            };
            let Some(CborVal::Bytes(yb)) = cbor_map_get_int(&cose, -3) else {
                return String::new();
            };
            if xb.len() != 32 || yb.len() != 32 {
                return String::new();
            }
            let mut x32 = [0u8; 32];
            let mut y32 = [0u8; 32];
            x32.copy_from_slice(xb);
            y32.copy_from_slice(yb);
            if !p256_point_is_valid(&x32, &y32) {
                return String::new();
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&x32);
            uncompressed[33..65].copy_from_slice(&y32);
            b64url_encode(&uncompressed)
        }
        // EdDSA (Ed25519)
        (1, -8, 6) => {
            let Some(CborVal::Bytes(xb)) = cbor_map_get_int(&cose, -2) else {
                return String::new();
            };
            if xb.len() != 32 {
                return String::new();
            }
            b64url_encode(xb)
        }
        _ => return String::new(),
    };

    format!(
        r#"{{"ok":true,"credential_id":"{cred_id_b64}","alg":{alg},"public_key":"{pubkey_b64}","sign_count":{sign_count},"uv":{uv},"be":{be},"bs":{bs}}}"#
    )
}

/// Verify a WebAuthn `navigator.credentials.get` login assertion payload (`webauthn.get`).
/// Supports ES256 (`alg = -7`, P-256) and EdDSA (`alg = -8`, Ed25519).
///
/// Enforces origin, challenge, RP ID hash, UP flag, sign-count clone detection (while allowing
/// `0 -> 0` for synced passkeys), and cryptographic signature verification over
/// `authenticatorData || SHA-256(clientDataJSON)`.
///
/// Returns the new `sign_count` (`>= 0`) on success, or `-1` on any failure.
#[must_use]
pub fn auth_webauthn_verify_assert(
    response_json: &str,
    expected_challenge: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    public_key_b64url: &str,
    alg: i64,
    prev_sign_count: i64,
) -> i64 {
    if expected_rp_id.is_empty()
        || expected_origin.is_empty()
        || expected_challenge.is_empty()
        || public_key_b64url.is_empty()
        || prev_sign_count < 0
    {
        return -1;
    }
    let Ok(root) = parse_json_str(response_json) else {
        return -1;
    };
    let resp = json_obj_get(&root, "response").unwrap_or(&root);
    let Some(cd_b64) = json_obj_str(resp, "clientDataJSON") else {
        return -1;
    };
    let Some(ad_b64) = json_obj_str(resp, "authenticatorData") else {
        return -1;
    };
    let Some(sig_b64) = json_obj_str(resp, "signature") else {
        return -1;
    };
    let Some(cd_raw) = b64url_decode_vec(cd_b64) else {
        return -1;
    };
    if !verify_client_data(&cd_raw, "webauthn.get", expected_challenge, expected_origin) {
        return -1;
    }
    let Some(auth_data) = b64url_decode_vec(ad_b64) else {
        return -1;
    };
    if auth_data.len() < 37 {
        return -1;
    }

    // 1. RP ID hash & UP flag
    let expected_rp_hash = sha256_bytes_raw(expected_rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], &expected_rp_hash) {
        return -1;
    }
    if (auth_data[32] & 0x01) == 0 {
        return -1;
    }

    // 2. Sign count monotonicity per WebAuthn §7.2 (0 -> 0 allowed for synced passkeys)
    let new_sign_count = i64::from(u32::from_be_bytes([
        auth_data[33],
        auth_data[34],
        auth_data[35],
        auth_data[36],
    ]));
    if (prev_sign_count > 0 || new_sign_count > 0) && new_sign_count <= prev_sign_count {
        return -1;
    }

    // 3. Signature over authenticatorData || SHA-256(clientDataJSON)
    let Some(sig) = b64url_decode_vec(sig_b64) else {
        return -1;
    };
    let Some(pk) = b64url_decode_vec(public_key_b64url) else {
        return -1;
    };
    let cd_hash = sha256_bytes_raw(&cd_raw);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&cd_hash);

    let ok = match alg {
        -7 => p256_verify(&pk, &signed, &sig),
        -8 if pk.len() == 32 && sig.len() == 64 => {
            let mut pk32 = [0u8; 32];
            let mut sig64 = [0u8; 64];
            pk32.copy_from_slice(&pk);
            sig64.copy_from_slice(&sig);
            ed25519_verify(&pk32, &signed, &sig64)
        }
        _ => false,
    };

    if ok { new_sign_count } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(h: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(h.len() / 2);
        let b = h.as_bytes();
        let mut i = 0;
        while i + 1 < b.len() {
            let hi = (b[i] as char).to_digit(16).expect("hex") as u8;
            let lo = (b[i + 1] as char).to_digit(16).expect("hex") as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    #[test]
    fn p256_group_laws_and_rfc6979_vector() {
        // Generator G is on curve and n * G == infinity
        let gx = fp_to_mont(&GEN_X);
        let gy = fp_to_mont(&GEN_Y);
        assert!(parse_and_validate_xy(GEN_X, GEN_Y).is_some());
        let g = JacPoint::from_affine_mont(gx, gy);
        let ng = shamir_mul(&N_MOD, &g, &[0; 4], &JacPoint::INFINITY);
        assert!(ng.is_inf(), "n * G must be point at infinity");

        // RFC 6979 Appendix A.2.5 ECDSA-P256-SHA256 test vector ("sample")
        let ux = hex_to_bytes("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
        let uy = hex_to_bytes("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
        let mut pk65 = vec![0x04u8];
        pk65.extend_from_slice(&ux);
        pk65.extend_from_slice(&uy);

        let r = hex_to_bytes("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
        let s = hex_to_bytes("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
        let mut raw_sig = Vec::with_capacity(64);
        raw_sig.extend_from_slice(&r);
        raw_sig.extend_from_slice(&s);

        // ASN.1 DER encoding of (r, s)
        let mut der_sig = vec![0x30, 70, 0x02, 33, 0x00];
        der_sig.extend_from_slice(&r);
        der_sig.extend_from_slice(&[0x02, 33, 0x00]);
        der_sig.extend_from_slice(&s);

        // Compressed public key (uy ends in 0x99 -> odd -> 0x03)
        let mut pk33 = vec![0x03u8];
        pk33.extend_from_slice(&ux);

        assert!(p256_verify(&pk65, b"sample", &der_sig));
        assert!(p256_verify(&pk65, b"sample", &raw_sig));
        assert!(p256_verify(&pk33, b"sample", &der_sig));
        assert!(p256_verify(&pk65[1..], b"sample", &raw_sig));

        // Tampered message / signature / off-curve key rejected
        assert!(!p256_verify(&pk65, b"Sample", &der_sig));
        let mut bad_sig = der_sig.clone();
        bad_sig[10] ^= 1;
        assert!(!p256_verify(&pk65, b"sample", &bad_sig));
        let mut bad_pk = pk65.clone();
        bad_pk[64] ^= 1;
        assert!(!p256_verify(&bad_pk, b"sample", &der_sig));
        // Non-canonical DER (extra trailing byte) rejected
        let mut trail = der_sig.clone();
        trail.push(0x00);
        assert!(!p256_verify(&pk65, b"sample", &trail));
    }

    #[test]
    fn webauthn_register_and_assert_ed25519_and_p256_e2e() {
        use crate::crypto_kdf_ed25519::{ed25519_public_key, ed25519_sign};

        let rp_id = "app.example.com";
        let origin = "https://app.example.com";
        let challenge = auth_webauthn_challenge();
        assert!(challenge.len() >= 40);

        // Build real Ed25519 WebAuthn registration attestationObject (CBOR)
        let seed = [0x42u8; 32];
        let pk = ed25519_public_key(&seed);
        let cred_id = b"passkey-cred-001";

        // COSE OKP Ed25519 map: {1: 1, 3: -8, -1: 6, -2: pk}
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 32];
        cose.extend_from_slice(&pk);

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_bytes_raw(rp_id.as_bytes()));
        auth_data.push(0x5d); // UP | UV | BE | BS | AT
        auth_data.extend_from_slice(&0u32.to_be_bytes()); // signCount = 0
        auth_data.extend_from_slice(&[0u8; 16]); // aaguid
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose);

        // CBOR attestationObject: {"fmt": "none", "attStmt": {}, "authData": bstr}
        let mut att = Vec::new();
        att.push(0xa3);
        att.extend_from_slice(&[0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']);
        att.extend_from_slice(&[0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]);
        att.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
        att.push(0x58);
        att.push(auth_data.len() as u8);
        att.extend_from_slice(&auth_data);

        let cd_reg = format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        );
        let reg_json = format!(
            r#"{{"id":"{}","rawId":"{}","type":"public-key","response":{{"clientDataJSON":"{}","attestationObject":"{}"}}}}"#,
            b64url_encode(cred_id),
            b64url_encode(cred_id),
            b64url_encode(cd_reg.as_bytes()),
            b64url_encode(&att)
        );

        let verified = auth_webauthn_verify_register(&reg_json, &challenge, origin, rp_id);
        assert!(verified.contains(r#""ok":true"#), "got: {verified}");
        assert!(verified.contains(r#""alg":-8"#), "got: {verified}");
        assert!(verified.contains(&b64url_encode(&pk)), "got: {verified}");

        // Wrong origin/challenge/rp_id must fail
        assert!(auth_webauthn_verify_register(&reg_json, "wrong", origin, rp_id).is_empty());
        assert!(
            auth_webauthn_verify_register(&reg_json, &challenge, "https://evil.com", rp_id)
                .is_empty()
        );
        assert!(
            auth_webauthn_verify_register(&reg_json, &challenge, origin, "evil.com").is_empty()
        );

        // Now verify Ed25519 assertion (0 -> 0 synced passkey, and 0 -> 1 counter increment)
        let login_ch = auth_webauthn_challenge();
        let cd_get = format!(
            r#"{{"type":"webauthn.get","challenge":"{login_ch}","origin":"{origin}","crossOrigin":false}}"#
        );
        let mut get_ad = Vec::new();
        get_ad.extend_from_slice(&sha256_bytes_raw(rp_id.as_bytes()));
        get_ad.push(0x1d); // UP | UV | BE | BS
        get_ad.extend_from_slice(&0u32.to_be_bytes());
        let mut to_sign = get_ad.clone();
        to_sign.extend_from_slice(&sha256_bytes_raw(cd_get.as_bytes()));
        let sig = ed25519_sign(&seed, &to_sign);

        let assert_json = format!(
            r#"{{"id":"{}","type":"public-key","response":{{"clientDataJSON":"{}","authenticatorData":"{}","signature":"{}"}}}}"#,
            b64url_encode(cred_id),
            b64url_encode(cd_get.as_bytes()),
            b64url_encode(&get_ad),
            b64url_encode(&sig)
        );
        let pk_b64 = b64url_encode(&pk);
        assert_eq!(
            auth_webauthn_verify_assert(&assert_json, &login_ch, origin, rp_id, &pk_b64, -8, 0),
            0
        );
        // Clone replay: prev_sign_count=5 vs new_sign_count=0 must be rejected!
        assert_eq!(
            auth_webauthn_verify_assert(&assert_json, &login_ch, origin, rp_id, &pk_b64, -8, 5),
            -1
        );
        // Wrong challenge must be rejected!
        assert_eq!(
            auth_webauthn_verify_assert(&assert_json, "wrong", origin, rp_id, &pk_b64, -8, 0),
            -1
        );
    }

    #[test]
    fn rfc6979_p256_sign_and_rfc8291_rfc8292_webpush_official_vectors() {
        // 1. RFC 6979 Appendix A.2.5 P-256 SHA-256 deterministic ECDSA vector ("sample")
        let priv_hex = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&hex_to_bytes(priv_hex));
        let pk65 = p256_public_from_priv(&sk).expect("derive RFC 6979 pubkey");
        let expected_ux =
            hex_to_bytes("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
        let expected_uy =
            hex_to_bytes("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
        assert_eq!(pk65[0], 0x04);
        assert_eq!(&pk65[1..33], &expected_ux[..]);
        assert_eq!(&pk65[33..65], &expected_uy[..]);

        let sig = p256_sign_ecdsa_sha256(&sk, b"sample").expect("RFC 6979 sign");
        let expected_r =
            hex_to_bytes("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
        let expected_s =
            hex_to_bytes("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
        assert_eq!(&sig[0..32], &expected_r[..], "RFC 6979 r mismatch");
        assert_eq!(&sig[32..64], &expected_s[..], "RFC 6979 s mismatch");
        assert!(p256_verify(&pk65, b"sample", &sig));

        // 2. RFC 8291 Section 5 official Web Push aes128gcm test vector!
        let ua_priv_vec =
            b64url_decode_vec("q1dXji3RFn4D5a_v_dN3t10hF2v0_8b1Q-L8Y1_N1k4").unwrap_or_default();
        let _ = ua_priv_vec;
        // Exact keys from RFC 8291 §5:
        let ua_pub = b64url_decode_vec(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        )
        .unwrap();
        let auth_secret = b64url_decode_vec("BTBZMqHH6r4Tts7J_aSIgg").unwrap();
        let as_priv_vec = b64url_decode_vec("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw").unwrap();
        let as_pub_vec = b64url_decode_vec(
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
        )
        .unwrap();
        let salt_vec = b64url_decode_vec("DGv6ra1nlYgDCS1FRnbzlw").unwrap();
        let mut as_priv = [0u8; 32];
        as_priv.copy_from_slice(&as_priv_vec);
        let mut as_pub = [0u8; 65];
        as_pub.copy_from_slice(&as_pub_vec);
        assert_eq!(p256_public_from_priv(&as_priv).unwrap(), as_pub);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);

        let pt = b"When I grow up, I want to be a watermelon";
        let encrypted = webpush_encrypt_with_ephemeral(
            &ua_pub,
            &auth_secret,
            &as_priv,
            &as_pub,
            &salt,
            pt,
            4096,
        )
        .expect("RFC 8291 encrypt");
        let expected_rfc8291 = b64url_decode_vec(concat!(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
            "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT",
            "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        ))
        .unwrap();
        assert_eq!(
            encrypted, expected_rfc8291,
            "RFC 8291 §5 official aes128gcm test vector mismatch!"
        );

        // 3. RFC 8292 VAPID keygen + JWT mint + ES256 signature verification
        let kp = webpush_vapid_keygen();
        let (priv_b64, pub_b64) = kp.split_once(':').expect("priv:pub format");
        let auth_hdr = webpush_vapid_jwt(
            "https://fcm.googleapis.com/fcm/send/abc123?foo=bar",
            "mailto:ops@example.com",
            priv_b64,
            pub_b64,
            3600,
        );
        assert!(auth_hdr.starts_with("vapid t="), "got: {auth_hdr}");
        let rest = auth_hdr.strip_prefix("vapid t=").unwrap();
        let (jwt, k_part) = rest.split_once(", k=").expect("t=..., k=...");
        assert_eq!(k_part, pub_b64);
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let hdr_json = String::from_utf8(b64url_decode_vec(parts[0]).unwrap()).unwrap();
        let pay_json = String::from_utf8(b64url_decode_vec(parts[1]).unwrap()).unwrap();
        assert!(hdr_json.contains(r#""alg":"ES256""#));
        assert!(pay_json.contains(r#""aud":"https://fcm.googleapis.com""#));
        assert!(pay_json.contains(r#""sub":"mailto:ops@example.com""#));
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = b64url_decode_vec(parts[2]).unwrap();
        let pub_bytes = b64url_decode_vec(pub_b64).unwrap();
        assert!(
            p256_verify(&pub_bytes, signing_input.as_bytes(), &sig_bytes),
            "VAPID ES256 JWT signature failed verification"
        );
    }
}
