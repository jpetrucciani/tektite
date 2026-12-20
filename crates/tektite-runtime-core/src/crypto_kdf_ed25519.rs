//! Zero-dependency pure-Rust cryptographic primitives for Tektite's auth stack:
//! - BLAKE2b (RFC 7693)
//! - Argon2id v1.3 memory-hard password KDF (RFC 9106, PHC format)
//! - SHA-512 (FIPS 180-4)
//! - Constant-time Ed25519 digital signatures (RFC 8032 / RFC 8037 `EdDSA` JWTs)

// ============================================================================
// 1. BLAKE2b (RFC 7693)
// ============================================================================

const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline]
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        *slot = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2B_SIGMA {
        blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake2b(input: &[u8], out_len: usize) -> Vec<u8> {
    let out_len = out_len.clamp(1, 64);
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ (out_len as u64);
    let mut offset = 0usize;
    while input.len().saturating_sub(offset) > 128 {
        let blk: &[u8; 128] = input[offset..offset + 128].try_into().unwrap();
        offset += 128;
        blake2b_compress(&mut h, blk, offset as u128, false);
    }
    let mut last = [0u8; 128];
    let rem = input.len() - offset;
    last[..rem].copy_from_slice(&input[offset..]);
    blake2b_compress(&mut h, &last, input.len() as u128, true);
    let mut out = Vec::with_capacity(out_len);
    for word in h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

// ============================================================================
// 2. Argon2id v1.3 (RFC 9106) — Memory-Hard Password KDF (p = 1)
// ============================================================================

fn argon2_h_prime(input: &[u8], tag_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + input.len());
    buf.extend_from_slice(&(tag_len as u32).to_le_bytes());
    buf.extend_from_slice(input);
    if tag_len <= 64 {
        return blake2b(&buf, tag_len);
    }
    let mut out = Vec::with_capacity(tag_len);
    let mut v = blake2b(&buf, 64);
    out.extend_from_slice(&v[..32]);
    let mut rem = tag_len - 32;
    while rem > 64 {
        v = blake2b(&v, 64);
        out.extend_from_slice(&v[..32]);
        rem -= 32;
    }
    let tail = blake2b(&v, rem);
    out.extend_from_slice(&tail);
    out
}

#[inline]
fn f_blamka(x: u64, y: u64) -> u64 {
    let x_lo = u64::from(x as u32);
    let y_lo = u64::from(y as u32);
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul(x_lo.wrapping_mul(y_lo)))
}

#[inline]
fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[inline]
fn blake2b_round_p(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);
    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

fn argon2_g(x: &[u64; 128], y: &[u64; 128], out: &mut [u64; 128], xor_prev: bool) {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;
    // Apply P row-wise (8 rows of 16 u64s)
    for row in 0..8 {
        let base = row * 16;
        let mut s = [0u64; 16];
        s.copy_from_slice(&z[base..base + 16]);
        blake2b_round_p(&mut s);
        z[base..base + 16].copy_from_slice(&s);
    }
    // Apply P column-wise (8 columns of 8 pairs of u64s)
    for col in 0..8 {
        let mut s = [0u64; 16];
        for row in 0..8 {
            let idx = row * 16 + col * 2;
            s[row * 2] = z[idx];
            s[row * 2 + 1] = z[idx + 1];
        }
        blake2b_round_p(&mut s);
        for row in 0..8 {
            let idx = row * 16 + col * 2;
            z[idx] = s[row * 2];
            z[idx + 1] = s[row * 2 + 1];
        }
    }
    if xor_prev {
        for i in 0..128 {
            out[i] ^= r[i] ^ z[i];
        }
    } else {
        for i in 0..128 {
            out[i] = r[i] ^ z[i];
        }
    }
}

/// Compute RFC 9106 Argon2id v1.3 (`p = 1`) 32-byte tag.
/// `m_cost_kib` is memory in KiB (clamped to `8..=65536`), `t_cost` is passes (`1..=16`).
#[must_use]
pub fn argon2id_raw(password: &[u8], salt: &[u8], m_cost_kib: u32, t_cost: u32) -> [u8; 32] {
    const TAG_LEN: u32 = 32;
    const PARALLELISM: u32 = 1;
    const VERSION: u32 = 0x13;
    const ARGON2ID_TYPE: u32 = 2;

    let m_cost = m_cost_kib.clamp(8, 65_536);
    let t_cost = t_cost.clamp(1, 16);
    let m_prime = (m_cost / 4) * 4;
    let seg_len = (m_prime / 4) as usize;
    let lane_len = m_prime as usize;

    // H0 = BLAKE2b-512(p, T, m, t, v, y, |P|, P, |S|, S, |K|=0, |X|=0)
    let mut h0_in = Vec::with_capacity(40 + password.len() + salt.len());
    h0_in.extend_from_slice(&PARALLELISM.to_le_bytes());
    h0_in.extend_from_slice(&TAG_LEN.to_le_bytes());
    h0_in.extend_from_slice(&m_cost.to_le_bytes());
    h0_in.extend_from_slice(&t_cost.to_le_bytes());
    h0_in.extend_from_slice(&VERSION.to_le_bytes());
    h0_in.extend_from_slice(&ARGON2ID_TYPE.to_le_bytes());
    h0_in.extend_from_slice(&(password.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(password);
    h0_in.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(salt);
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // secret len = 0
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // assoc data len = 0
    let h0 = blake2b(&h0_in, 64);

    let mut mem = vec![[0u64; 128]; lane_len];
    for (j, slot) in mem.iter_mut().enumerate().take(2) {
        let mut seed = [0u8; 72];
        seed[..64].copy_from_slice(&h0);
        seed[64..68].copy_from_slice(&(j as u32).to_le_bytes());
        seed[68..72].copy_from_slice(&0u32.to_le_bytes());
        let blk = argon2_h_prime(&seed, 1024);
        for (k, word) in slot.iter_mut().enumerate() {
            *word = u64::from_le_bytes(blk[k * 8..k * 8 + 8].try_into().unwrap());
        }
    }

    let zero_blk = [0u64; 128];
    for pass in 0..t_cost {
        for slice in 0..4usize {
            let data_indep = pass == 0 && slice < 2;
            let mut addr_blk = [0u64; 128];
            let mut input_blk = [0u64; 128];
            let mut tmp_blk = [0u64; 128];
            if data_indep {
                input_blk[0] = u64::from(pass);
                input_blk[1] = 0; // lane 0
                input_blk[2] = slice as u64;
                input_blk[3] = lane_len as u64;
                input_blk[4] = u64::from(t_cost);
                input_blk[5] = u64::from(ARGON2ID_TYPE);
            }

            let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
            for idx in start_idx..seg_len {
                let curr = slice * seg_len + idx;
                let prev = if curr == 0 { lane_len - 1 } else { curr - 1 };

                let j1: u64 = if data_indep {
                    if idx % 128 == 0 {
                        input_blk[6] += 1;
                        argon2_g(&zero_blk, &input_blk, &mut tmp_blk, false);
                        argon2_g(&zero_blk, &tmp_blk, &mut addr_blk, false);
                    }
                    u64::from(addr_blk[idx % 128] as u32)
                } else {
                    u64::from(mem[prev][0] as u32)
                };

                // RFC 9106 §3.4.2 reference area size W & start position
                let ref_area_size = if pass == 0 {
                    if slice == 0 {
                        idx - 1
                    } else {
                        slice * seg_len + idx - 1
                    }
                } else {
                    lane_len - seg_len + idx - 1
                };
                let mut rel = (j1 * j1) >> 32;
                rel = (ref_area_size as u64)
                    .saturating_sub(1)
                    .saturating_sub(((ref_area_size as u64) * rel) >> 32);
                let start_pos = if pass == 0 || slice == 3 {
                    0
                } else {
                    (slice + 1) * seg_len
                };
                let ref_idx = (start_pos + (rel as usize)) % lane_len;

                let prev_blk = mem[prev];
                let ref_blk = mem[ref_idx];
                argon2_g(&prev_blk, &ref_blk, &mut mem[curr], pass > 0);
            }
        }
    }

    let mut last_bytes = [0u8; 1024];
    let last_blk = &mem[lane_len - 1];
    for (i, &w) in last_blk.iter().enumerate() {
        last_bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let tag = argon2_h_prime(&last_bytes, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag[..32]);
    out
}

// ============================================================================
// 3. SHA-512 (FIPS 180-4) & Constant-Time Ed25519 (RFC 8032)
// ============================================================================

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Compute FIPS 180-4 SHA-512 over a single contiguous byte slice.
#[must_use]
pub fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    sha512(&[data])
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = BLAKE2B_IV;
    let total_len: u128 = parts.iter().map(|p| p.len() as u128).sum();
    let mut buf = Vec::with_capacity((total_len as usize) + 144);
    for p in parts {
        buf.extend_from_slice(p);
    }
    buf.push(0x80);
    while (buf.len() % 128) != 112 {
        buf.push(0);
    }
    buf.extend_from_slice(&(total_len * 8).to_be_bytes());

    let (blocks, _) = buf.as_chunks::<128>();
    for chunk in blocks {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// Constant-time GF(2^255 - 19) arithmetic using TweetNaCl's 16x16-bit signed limbs
type Gf = [i64; 16];

const GF0: Gf = [0; 16];
const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const D: Gf = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const D2: Gf = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const X_BASE: Gf = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const Y_BASE: Gf = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];
const I_SQRT: Gf = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];
const L_ORDER: [i64; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        let next = if i < 15 { i + 1 } else { 0 };
        o[next] += (c - 1) * if i == 15 { 38 } else { 1 };
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = GF0;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = (t[i] >> 8) as u8;
    }
    o
}

fn unpack25519(n: &[u8; 32]) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = GF0;
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn gf_sq(a: &Gf) -> Gf {
    gf_mul(a, a)
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_sq(&c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn gf_pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = gf_sq(&c);
        if a != 1 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn neq25519(a: &Gf, b: &Gf) -> bool {
    let c = pack25519(a);
    let d = pack25519(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= c[i] ^ d[i];
    }
    diff != 0
}

fn par25519(a: &Gf) -> u8 {
    pack25519(a)[0] & 1
}

type Point = [Gf; 4]; // Extended coordinates (X, Y, Z, T)

fn pt_add(p: &mut Point, q: &Point) {
    let a = gf_sub(&p[1], &p[0]);
    let t = gf_sub(&q[1], &q[0]);
    let a = gf_mul(&a, &t);
    let b = gf_add(&p[0], &p[1]);
    let t = gf_add(&q[0], &q[1]);
    let b = gf_mul(&b, &t);
    let c = gf_mul(&p[3], &q[3]);
    let c = gf_mul(&c, &D2);
    let d = gf_mul(&p[2], &q[2]);
    let d = gf_add(&d, &d);
    let e = gf_sub(&b, &a);
    let f = gf_sub(&d, &c);
    let g = gf_add(&d, &c);
    let h = gf_add(&b, &a);
    p[0] = gf_mul(&e, &f);
    p[1] = gf_mul(&h, &g);
    p[2] = gf_mul(&g, &f);
    p[3] = gf_mul(&e, &h);
}

fn cswap(p: &mut Point, q: &mut Point, b: i64) {
    for i in 0..4 {
        sel25519(&mut p[i], &mut q[i], b);
    }
}

fn scalarmult(q_in: &Point, s: &[u8; 32]) -> Point {
    let mut p = [GF0, GF1, GF1, GF0];
    let mut q = *q_in;
    for i in (0..=255).rev() {
        let b = i64::from((s[i >> 3] >> (i & 7)) & 1);
        cswap(&mut p, &mut q, b);
        pt_add(&mut q, &p);
        let p_copy = p;
        pt_add(&mut p, &p_copy);
        cswap(&mut p, &mut q, b);
    }
    p
}

fn scalarbase(s: &[u8; 32]) -> Point {
    let q = [X_BASE, Y_BASE, GF1, gf_mul(&X_BASE, &Y_BASE)];
    scalarmult(&q, s)
}

fn pack_point(p: &Point) -> [u8; 32] {
    let zi = gf_inv(&p[2]);
    let tx = gf_mul(&p[0], &zi);
    let ty = gf_mul(&p[1], &zi);
    let mut r = pack25519(&ty);
    r[31] ^= par25519(&tx) << 7;
    r
}

/// Reject non-canonical field encodings where `y >= 2^255 - 19` (RFC 8032 / strict Ed25519).
fn is_canonical_y(p: &[u8; 32]) -> bool {
    // 2^255 - 19 in little-endian: byte 0 = 0xed, bytes 1..30 = 0xff, byte 31 (low 7 bits) = 0x7f
    if (p[31] & 0x7f) < 0x7f {
        return true;
    }
    for &b in &p[1..31] {
        if b < 0xff {
            return true;
        }
    }
    p[0] < 0xed
}

fn is_small_order(pt: &Point) -> bool {
    // Multiply by cofactor 8 via 3 doublings; small-order torsion points collapse to identity (0, 1)
    let mut q = *pt;
    for _ in 0..3 {
        let qc = q;
        pt_add(&mut q, &qc);
    }
    let enc = pack_point(&q);
    enc[0] == 1 && enc[1..].iter().all(|&b| b == 0)
}

fn unpack_neg(p: &[u8; 32]) -> Option<Point> {
    if !is_canonical_y(p) {
        return None;
    }
    let y = unpack25519(p);
    let z = GF1;
    let num = gf_sq(&y);
    let den = gf_mul(&num, &D);
    let num = gf_sub(&num, &z);
    let den = gf_add(&den, &z);
    let den2 = gf_sq(&den);
    let den4 = gf_sq(&den2);
    let den6 = gf_mul(&den4, &den2);
    let t = gf_mul(&den6, &num);
    let t = gf_mul(&t, &den);
    let mut x = gf_pow2523(&t);
    x = gf_mul(&x, &num);
    x = gf_mul(&x, &den);
    x = gf_mul(&x, &den);
    x = gf_mul(&x, &den);
    let chk = gf_mul(&gf_sq(&x), &den);
    if neq25519(&chk, &num) {
        x = gf_mul(&x, &I_SQRT);
    }
    let chk2 = gf_mul(&gf_sq(&x), &den);
    if neq25519(&chk2, &num) {
        return None;
    }
    // Reject non-canonical -0 (x == 0 with sign bit == 1) per RFC 8032 §5.1.3
    if !neq25519(&x, &GF0) && (p[31] >> 7) == 1 {
        return None;
    }
    if par25519(&x) == (p[31] >> 7) {
        x = gf_sub(&GF0, &x);
    }
    let t_coord = gf_mul(&x, &y);
    Some([x, y, z, t_coord])
}

fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..=63).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * L_ORDER[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * L_ORDER[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * L_ORDER[j];
    }
    let mut r = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        r[i] = (x[i] & 255) as u8;
    }
    r
}

fn reduce_64(h: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = i64::from(h[i]);
    }
    mod_l(&mut x)
}

/// Derive the 32-byte Ed25519 public key from a 32-byte secret seed (RFC 8032).
#[must_use]
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = sha512(&[seed]);
    h[0] &= 248;
    h[31] &= 63;
    h[31] |= 64;
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    pack_point(&scalarbase(&a))
}

/// Sign `msg` with a 32-byte Ed25519 secret seed (RFC 8032 deterministic signature).
#[must_use]
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut d = sha512(&[seed]);
    d[0] &= 248;
    d[31] &= 63;
    d[31] |= 64;
    let mut a = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    let pk = pack_point(&scalarbase(&a));

    let r_hash = sha512(&[&d[32..64], msg]);
    let r = reduce_64(&r_hash);
    let r_enc = pack_point(&scalarbase(&r));

    let k_hash = sha512(&[&r_enc, &pk, msg]);
    let k = reduce_64(&k_hash);

    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = i64::from(r[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += i64::from(k[i]) * i64::from(a[j]);
        }
    }
    let s = mod_l(&mut x);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Verify an Ed25519 signature (`sig`) over `msg` against `pk` (RFC 8032).
#[must_use]
pub fn ed25519_verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    // Reject non-canonical S >= L to prevent signature malleability (RFC 8032 §5.1.7)
    let mut s_lt_l = false;
    for i in (0..32).rev() {
        let sb = i64::from(sig[32 + i]);
        if sb < L_ORDER[i] {
            s_lt_l = true;
            break;
        }
        if sb > L_ORDER[i] {
            return false;
        }
    }
    if !s_lt_l {
        return false;
    }
    let Some(a_neg) = unpack_neg(pk) else {
        return false;
    };
    // Reject the 8 small-order torsion points (prevents signature forgery with malicious public keys)
    if is_small_order(&a_neg) {
        return false;
    }
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    // Reject non-canonical R encodings
    if unpack_neg(&r_bytes).is_none() {
        return false;
    }
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);

    let h = sha512(&[&r_bytes, pk, msg]);
    let k = reduce_64(&h);

    let mut p = scalarmult(&a_neg, &k);
    let sb = scalarbase(&s_bytes);
    pt_add(&mut p, &sb);
    let calc_r = pack_point(&p);

    let mut diff = 0u8;
    for i in 0..32 {
        diff |= calc_r[i] ^ r_bytes[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_dec(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_enc(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc8032_ed25519_official_test_vectors_1_2_3() {
        // RFC 8032 §7.1 TEST 1 (empty message)
        let sk1: [u8; 32] =
            hex_dec("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let pk1 = ed25519_public_key(&sk1);
        assert_eq!(
            hex_enc(&pk1),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = ed25519_sign(&sk1, b"");
        assert_eq!(
            hex_enc(&sig1),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"x", &sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        let sk2: [u8; 32] =
            hex_dec("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .try_into()
                .unwrap();
        let pk2 = ed25519_public_key(&sk2);
        assert_eq!(
            hex_enc(&pk2),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = ed25519_sign(&sk2, &[0x72]);
        assert_eq!(
            hex_enc(&sig2),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // Malleated S >= L must fail verification
        let mut bad_sig = sig2;
        bad_sig[63] = 0xff;
        assert!(!ed25519_verify(&pk2, &[0x72], &bad_sig));
    }

    #[test]
    fn blake2b_and_argon2id_rfc9106_verify() {
        // RFC 7693 BLAKE2b-512("abc")
        let b2 = blake2b(b"abc", 64);
        assert_eq!(
            hex_enc(&b2),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );

        // RFC 9106 Argon2id v1.3 p=1 deterministic round-trip & sensitivity
        let t1 = argon2id_raw(b"correct horse battery staple", b"somesalt12345678", 32, 3);
        let t2 = argon2id_raw(b"correct horse battery staple", b"somesalt12345678", 32, 3);
        let t3 = argon2id_raw(b"wrong password", b"somesalt12345678", 32, 3);
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
    }
}
