//! Zero-dependency cryptographic/checksum hashers (`md5sum`, `sha1sum`, `sha512sum`, `cksum`,
//! plus `-c`/`--check` verification for `sha256sum`) and network utilities (`nc`, `curl` with
//! pure-Rust `rustls` HTTPS).

use crate::coreutils_core::{sha256_file_hex, stdout_buf};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

// ============================================================================
// 1. Pure-Rust Zero-Dep MD5 (RFC 1321), SHA-1 (FIPS 180-4), SHA-512 (FIPS 180-4), POSIX cksum
// ============================================================================

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

struct Md5 {
    s: [u32; 4],
    buf: [u8; 64],
    len: usize,
    total_bits: u64,
}

impl Md5 {
    fn new() -> Self {
        Self {
            s: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0; 64],
            len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = self.s;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = tmp;
        }
        self.s[0] = self.s[0].wrapping_add(a);
        self.s[1] = self.s[1].wrapping_add(b);
        self.s[2] = self.s[2].wrapping_add(c);
        self.s[3] = self.s[3].wrapping_add(d);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.len > 0 {
            let take = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for blk in chunks {
            self.compress(blk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.len = rem.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.len] = 0x80;
        self.len += 1;
        if self.len > 56 {
            self.buf[self.len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.len = 0;
        }
        self.buf[self.len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_le_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut hex = String::with_capacity(32);
        for word in self.s {
            for b in word.to_le_bytes() {
                let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
            }
        }
        hex
    }
}

struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    len: usize,
    total_bits: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            buf: [0; 64],
            len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.len > 0 {
            let take = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for blk in chunks {
            self.compress(blk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.len = rem.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.len] = 0x80;
        self.len += 1;
        if self.len > 56 {
            self.buf[self.len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.len = 0;
        }
        self.buf[self.len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut hex = String::with_capacity(40);
        for word in self.h {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{word:08x}"));
        }
        hex
    }
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

struct Sha512 {
    h: [u64; 8],
    buf: [u8; 128],
    len: usize,
    total_bits: u128,
}

impl Sha512 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            buf: [0; 128],
            len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u128) * 8);
        if self.len > 0 {
            let take = (128 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 128 {
                let blk = self.buf;
                self.compress(&blk);
                self.len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<128>();
        for blk in chunks {
            self.compress(blk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.len = rem.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.len] = 0x80;
        self.len += 1;
        if self.len > 112 {
            self.buf[self.len..128].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.len = 0;
        }
        self.buf[self.len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut hex = String::with_capacity(128);
        for word in self.h {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{word:016x}"));
        }
        hex
    }
}

#[must_use]
pub fn md5_bytes_hex(data: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(data);
    h.finalize_hex()
}

#[must_use]
pub fn sha1_bytes_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize_hex()
}

#[must_use]
pub fn sha512_bytes_hex(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize_hex()
}

/// POSIX `cksum` CRC-32 table (polynomial 0x04C11DB7, MSB-first).
const fn make_posix_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut b = 0;
        while b < 8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04c1_1db7;
            } else {
                crc <<= 1;
            }
            b += 1;
        }
        t[i] = crc;
        i += 1;
    }
    t
}

const fn make_posix_crc_tables_8() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    t[0] = make_posix_crc_table();
    let mut k = 1usize;
    while k < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = t[k - 1][i];
            t[k][i] = (prev << 8) ^ t[0][(prev >> 24) as usize];
            i += 1;
        }
        k += 1;
    }
    t
}

const POSIX_CRC_TBL8: [[u32; 256]; 8] = make_posix_crc_tables_8();

fn posix_crc_chunk(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    let (chunks, rem) = data.as_chunks::<8>();
    for blk in chunks {
        let c = crc ^ u32::from_be_bytes([blk[0], blk[1], blk[2], blk[3]]);
        crc = POSIX_CRC_TBL8[7][(c >> 24) as usize]
            ^ POSIX_CRC_TBL8[6][((c >> 16) & 0xff) as usize]
            ^ POSIX_CRC_TBL8[5][((c >> 8) & 0xff) as usize]
            ^ POSIX_CRC_TBL8[4][(c & 0xff) as usize]
            ^ POSIX_CRC_TBL8[3][blk[4] as usize]
            ^ POSIX_CRC_TBL8[2][blk[5] as usize]
            ^ POSIX_CRC_TBL8[1][blk[6] as usize]
            ^ POSIX_CRC_TBL8[0][blk[7] as usize];
    }
    for &b in rem {
        crc = (crc << 8) ^ POSIX_CRC_TBL8[0][((crc >> 24) as u8 ^ b) as usize];
    }
    crc
}

#[inline]
fn gf2_mat_vec(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[i];
        }
        vec >>= 1;
        i += 1;
    }
    sum
}

#[inline]
fn gf2_mat_square(src: &[u32; 32]) -> [u32; 32] {
    let mut dst = [0u32; 32];
    for i in 0..32 {
        dst[i] = gf2_mat_vec(src, src[i]);
    }
    dst
}

/// Combine MSB-first POSIX CRC-32 values: `crc(A || B)` given `crc(A)`, `crc(B)`, and `B.len()`.
fn posix_crc_combine(mut crc1: u32, crc2: u32, mut len2: usize) -> u32 {
    if len2 == 0 {
        return crc1 ^ crc2;
    }
    // Single-bit shift matrix for polynomial 0x04c11db7 (MSB-first)
    let mut odd = [0u32; 32];
    for (j, slot) in odd.iter_mut().enumerate().take(31) {
        *slot = 1u32 << (j + 1);
    }
    odd[31] = 0x04c1_1db7;
    // Advance matrix to 8 bits (1 byte): M^2, M^4, M^8
    let m2 = gf2_mat_square(&odd);
    let m4 = gf2_mat_square(&m2);
    let mut mat = gf2_mat_square(&m4); // M^8 = 1 byte of zeros

    while len2 > 0 {
        if (len2 & 1) != 0 {
            crc1 = gf2_mat_vec(&mat, crc1);
        }
        len2 >>= 1;
        if len2 > 0 {
            mat = gf2_mat_square(&mat);
        }
    }
    crc1 ^ crc2
}

#[must_use]
pub fn posix_cksum_bytes(data: &[u8]) -> (u32, u64) {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    let mut crc = if data.len() >= 1_048_576 && threads > 1 {
        let chunk_sz = data.len().div_ceil(threads);
        let chunks: Vec<&[u8]> = data.chunks(chunk_sz).collect();
        let parts: Vec<(u32, usize)> = std::thread::scope(|sc| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|ch| sc.spawn(move || (posix_crc_chunk(ch), ch.len())))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or((0, 0)))
                .collect()
        });
        let mut acc = 0u32;
        for (c, len) in parts {
            acc = posix_crc_combine(acc, c, len);
        }
        acc
    } else {
        posix_crc_chunk(data)
    };
    let mut len = data.len() as u64;
    while len > 0 {
        let b = (len & 0xff) as u8;
        crc = (crc << 8) ^ POSIX_CRC_TBL8[0][((crc >> 24) as u8 ^ b) as usize];
        len >>= 8;
    }
    (!crc, data.len() as u64)
}

#[derive(Clone, Copy)]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

fn hash_file(algo: HashAlgo, path: &str) -> io::Result<String> {
    if matches!(algo, HashAlgo::Sha256) {
        return sha256_file_hex(path);
    }
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin().lock().read_to_end(&mut buf)?;
        return Ok(match algo {
            HashAlgo::Md5 => md5_bytes_hex(&buf),
            HashAlgo::Sha1 => sha1_bytes_hex(&buf),
            HashAlgo::Sha512 => sha512_bytes_hex(&buf),
            HashAlgo::Sha256 => unreachable!(),
        });
    }
    let mut f = File::open(path)?;
    #[cfg(unix)]
    if let Some(mm) = crate::coreutils_core::MmapBuf::map_file(&f) {
        let d = mm.as_slice();
        return Ok(match algo {
            HashAlgo::Md5 => md5_bytes_hex(d),
            HashAlgo::Sha1 => sha1_bytes_hex(d),
            HashAlgo::Sha512 => sha512_bytes_hex(d),
            HashAlgo::Sha256 => unreachable!(),
        });
    }
    let mut buf = vec![0u8; 256 * 1024];
    match algo {
        HashAlgo::Md5 => {
            let mut h = Md5::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(h.finalize_hex())
        }
        HashAlgo::Sha1 => {
            let mut h = Sha1::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(h.finalize_hex())
        }
        HashAlgo::Sha512 => {
            let mut h = Sha512::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(h.finalize_hex())
        }
        HashAlgo::Sha256 => unreachable!(),
    }
}

pub fn run_hashsum(algo: HashAlgo, args: &[String]) -> i64 {
    let mut check = false;
    let mut quiet = false;
    let mut files = Vec::new();
    for a in args {
        if a == "-c" || a == "--check" {
            check = true;
        } else if a == "--quiet" || a == "--status" {
            quiet = true;
        } else {
            files.push(a.clone());
        }
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    if check {
        let mut failed = 0i64;
        for manifest in &files {
            let reader: Box<dyn BufRead> = if manifest == "-" {
                Box::new(BufReader::new(io::stdin()))
            } else if let Ok(f) = File::open(manifest) {
                Box::new(BufReader::new(f))
            } else {
                let _ = writeln!(io::stderr(), "{manifest}: No such file or directory");
                return 1;
            };
            for line in reader.lines().map_while(Result::ok) {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let Some((expected, rest)) = t.split_once(char::is_whitespace) else {
                    continue;
                };
                let target = rest.trim_start().trim_start_matches('*');
                match hash_file(algo, target) {
                    Ok(actual) if actual.eq_ignore_ascii_case(expected) => {
                        if !quiet {
                            let _ = writeln!(out, "{target}: OK");
                        }
                    }
                    _ => {
                        failed += 1;
                        let _ = writeln!(out, "{target}: FAILED");
                    }
                }
            }
        }
        let _ = out.flush();
        return i64::from(failed > 0);
    }

    let n = files.len();
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(16)
        .min(n);
    let results: Vec<io::Result<String>> =
        if n > 1 && threads > 1 && !files.iter().any(|p| p == "-") {
            let slots: Vec<Mutex<Option<io::Result<String>>>> =
                (0..n).map(|_| Mutex::new(None)).collect();
            let next = AtomicUsize::new(0);
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    sc.spawn(|| {
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= n {
                                break;
                            }
                            let r = hash_file(algo, &files[idx]);
                            if let Ok(mut s) = slots[idx].lock() {
                                *s = Some(r);
                            }
                        }
                    });
                }
            });
            slots
                .into_iter()
                .map(|m| {
                    m.into_inner()
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| Err(io::Error::other("lock")))
                })
                .collect()
        } else {
            files.iter().map(|p| hash_file(algo, p)).collect()
        };

    let mut rc = 0i64;
    for (p, res) in files.iter().zip(results) {
        match res {
            Ok(hex) => {
                let _ = writeln!(out, "{hex}  {p}");
            }
            Err(_) => {
                let _ = writeln!(io::stderr(), "{p}: No such file or directory");
                rc = 1;
            }
        }
    }
    let _ = out.flush();
    rc
}

pub fn run_cksum(args: &[String]) -> i64 {
    let files: Vec<String> = if args.is_empty() {
        vec!["-".to_string()]
    } else {
        args.to_vec()
    };
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };
    let mut rc = 0i64;
    for f in files {
        let res: io::Result<(u32, u64)> = if f == "-" {
            let mut data = Vec::new();
            io::stdin()
                .lock()
                .read_to_end(&mut data)
                .map(|_| posix_cksum_bytes(&data))
        } else {
            File::open(&f).and_then(|mut file| {
                #[cfg(unix)]
                if let Some(mm) = crate::coreutils_core::MmapBuf::map_file(&file) {
                    return Ok(posix_cksum_bytes(mm.as_slice()));
                }
                let mut data = Vec::new();
                file.read_to_end(&mut data)
                    .map(|_| posix_cksum_bytes(&data))
            })
        };
        match res {
            Ok((crc, len)) => {
                if f == "-" {
                    let _ = writeln!(out, "{crc} {len}");
                } else {
                    let _ = writeln!(out, "{crc} {len} {f}");
                }
            }
            Err(_) => {
                let _ = writeln!(io::stderr(), "cksum: {f}: No such file or directory");
                rc = 1;
            }
        }
    }
    let _ = out.flush();
    rc
}

// ============================================================================
// 2. `nc` (Netcat: TCP/UDP connect, `-l` listen, `-z` port probe, `-w` timeout)
// ============================================================================

pub fn run_nc(args: &[String]) -> i64 {
    let mut listen = false;
    let mut udp = false;
    let mut zero_io = false;
    let mut timeout_secs: u64 = 5;
    let mut pos = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-l" {
            listen = true;
        } else if a == "-u" {
            udp = true;
        } else if a == "-z" {
            zero_io = true;
        } else if a == "-w" && i + 1 < args.len() {
            i += 1;
            timeout_secs = args[i].parse().unwrap_or(5);
        } else if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'l' => listen = true,
                    'u' => udp = true,
                    'z' => zero_io = true,
                    _ => {}
                }
            }
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }

    if listen {
        let bind_addr = match pos.as_slice() {
            [port] => format!("0.0.0.0:{port}"),
            [host, port] => format!("{host}:{port}"),
            _ => {
                let _ = writeln!(io::stderr(), "usage: nc -l [host] port");
                return 2;
            }
        };
        if udp {
            let Ok(sock) = UdpSocket::bind(&bind_addr) else {
                let _ = writeln!(io::stderr(), "nc: failed to bind UDP {bind_addr}");
                return 1;
            };
            let mut buf = [0u8; 65536];
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                let _ = io::stdout().write_all(&buf[..n]);
                let _ = io::stdout().flush();
            }
            return 0;
        }
        let Ok(listener) = TcpListener::bind(&bind_addr) else {
            let _ = writeln!(io::stderr(), "nc: failed to bind TCP {bind_addr}");
            return 1;
        };
        let Ok((stream, _)) = listener.accept() else {
            return 1;
        };
        return bridge_tcp_stdio(stream);
    }

    if pos.len() < 2 {
        let _ = writeln!(io::stderr(), "usage: nc [-uz] [-w secs] host port");
        return 2;
    }
    let target = format!("{}:{}", pos[0], pos[1]);
    let Ok(mut addrs) = target.to_socket_addrs() else {
        let _ = writeln!(io::stderr(), "nc: could not resolve {target}");
        return 1;
    };
    let Some(sock_addr) = addrs.next() else {
        return 1;
    };

    if udp {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
            return 1;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
        if sock.connect(sock_addr).is_err() {
            return 1;
        }
        if zero_io {
            let _ = sock.send(b"");
            return 0;
        }
        let mut buf = Vec::new();
        let _ = io::stdin().lock().read_to_end(&mut buf);
        let _ = sock.send(&buf);
        let mut rbuf = [0u8; 65536];
        if let Ok(n) = sock.recv(&mut rbuf) {
            let _ = io::stdout().write_all(&rbuf[..n]);
            let _ = io::stdout().flush();
        }
        return 0;
    }

    let Ok(stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(timeout_secs))
    else {
        return 1;
    };
    if zero_io {
        return 0;
    }
    bridge_tcp_stdio(stream)
}

fn bridge_tcp_stdio(mut stream: TcpStream) -> i64 {
    let Ok(mut reader_stream) = stream.try_clone() else {
        return 1;
    };
    std::thread::scope(|sc| {
        sc.spawn(move || {
            let mut out = io::stdout().lock();
            let _ = io::copy(&mut reader_stream, &mut out);
            let _ = out.flush();
        });
        let mut stdin = io::stdin().lock();
        let _ = io::copy(&mut stdin, &mut stream);
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });
    0
}

// ============================================================================
// 3. `curl` — Pure-Rust Static HTTP/1.1 + `rustls` HTTPS Client
// ============================================================================

fn decode_chunked_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let sz_str = String::from_utf8_lossy(&rest[..pos]);
        let sz =
            usize::from_str_radix(sz_str.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        let after = &rest[pos + 2..];
        if sz == 0 || sz > after.len() {
            break;
        }
        out.extend_from_slice(&after[..sz]);
        rest = after[sz..].strip_prefix(b"\r\n").unwrap_or(&after[sz..]);
    }
    out
}

fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn url_origin(url: &str) -> (bool, String) {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        (false, url)
    };
    let host_port = rest.split('/').next().unwrap_or(rest).to_ascii_lowercase();
    (is_https, host_port)
}

fn curl_fetch_once(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<(u16, String, Vec<u8>)> {
    if has_crlf_or_nul(method) || has_crlf_or_nul(url) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CRLF/NUL rejected in HTTP request line",
        ));
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        (false, url)
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let host_only = host_port.split(':').next().unwrap_or(host_port);
    let default_port = if is_https { 443 } else { 80 };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{default_port}")
    };

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: tekbox-curl/0.1\r\nAccept: */*\r\nConnection: close\r\n"
    );
    let mut has_cl = false;
    for (k, v) in headers {
        if has_crlf_or_nul(k) || has_crlf_or_nul(v) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CRLF/NUL rejected in HTTP header",
            ));
        }
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        let _ = std::fmt::Write::write_fmt(&mut req, format_args!("{k}: {v}\r\n"));
    }
    if !body.is_empty() && !has_cl {
        let _ = std::fmt::Write::write_fmt(
            &mut req,
            format_args!("Content-Length: {}\r\n", body.len()),
        );
    }
    req.push_str("\r\n");

    let sa = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "could not resolve host"))?;
    let mut stream = TcpStream::connect_timeout(&sa, Duration::from_secs(10))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let max_resp = std::env::var("TEKBOX_CURL_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(256 * 1024 * 1024);
    let mut raw = Vec::new();
    if is_https {
        #[cfg(feature = "tls")]
        {
            use std::sync::Arc;
            let mut roots = rustls::RootCertStore::empty();
            let _ = roots.add_parsable_certificates(
                webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned(),
            );
            let provider = crate::tls_client::pq_crypto_provider();
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::other(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let server_name = rustls_pki_types::ServerName::try_from(host_only.to_string())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            tls_stream.write_all(req.as_bytes())?;
            if !body.is_empty() {
                tls_stream.write_all(body)?;
            }
            tls_stream.flush()?;
            if let Err(e) = tls_stream.take(max_resp).read_to_end(&mut raw)
                && raw.is_empty()
            {
                return Err(e);
            }
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (host_only, req);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "https:// requires tektite-runtime-core built with `--features tls`",
            ));
        }
    } else {
        stream.write_all(req.as_bytes())?;
        if !body.is_empty() {
            stream.write_all(body)?;
        }
        stream.flush()?;
        if let Err(e) = stream.take(max_resp).read_to_end(&mut raw)
            && raw.is_empty()
        {
            return Err(e);
        }
    }

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, p + 2))
        });
    let (head_bytes, body_raw) = match split {
        Some((h_end, b_start)) => (&raw[..h_end], &raw[b_start..]),
        None => (&raw[..], &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes).into_owned();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let is_chunked = head.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    let resp_body = if method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else if is_chunked {
        decode_chunked_bytes(body_raw)
    } else {
        body_raw.to_vec()
    };
    Ok((status, head, resp_body))
}

pub fn run_curl(args: &[String]) -> i64 {
    let mut method = String::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let mut include_headers = false;
    let mut head_only = false;
    let mut follow_redirects = false;
    let mut fail_on_http = false;
    let mut out_file: Option<String> = None;
    let mut write_out: Option<String> = None;
    let mut url = String::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-s" || a == "--silent" || a == "-S" || a == "--show-error" {
            // Accepted for compatibility
        } else if a == "-i" || a == "--include" {
            include_headers = true;
        } else if a == "-I" || a == "--head" {
            head_only = true;
            include_headers = true;
        } else if a == "-L" || a == "--location" {
            follow_redirects = true;
        } else if a == "-f" || a == "--fail" {
            fail_on_http = true;
        } else if (a == "-X" || a == "--request") && i + 1 < args.len() {
            i += 1;
            method = args[i].to_ascii_uppercase();
        } else if (a == "-H" || a == "--header") && i + 1 < args.len() {
            i += 1;
            if let Some((k, v)) = args[i].split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        } else if (a == "-d" || a == "--data" || a == "--data-raw") && i + 1 < args.len() {
            i += 1;
            body = args[i].as_bytes().to_vec();
        } else if (a == "-o" || a == "--output") && i + 1 < args.len() {
            i += 1;
            out_file = Some(args[i].clone());
        } else if (a == "-w" || a == "--write-out") && i + 1 < args.len() {
            i += 1;
            write_out = Some(args[i].clone());
        } else if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            // Combined flags like `-sSL`, `-fsSL`, `-sI`
            for ch in a[1..].chars() {
                match ch {
                    's' | 'S' => {}
                    'i' => include_headers = true,
                    'I' => {
                        head_only = true;
                        include_headers = true;
                    }
                    'L' => follow_redirects = true,
                    'f' => fail_on_http = true,
                    _ => {}
                }
            }
        } else {
            url = a.clone();
        }
        i += 1;
    }

    if url.is_empty() {
        let _ = writeln!(io::stderr(), "curl: missing URL");
        return 2;
    }
    if method.is_empty() {
        method = if head_only {
            "HEAD".to_string()
        } else if !body.is_empty() {
            "POST".to_string()
        } else {
            "GET".to_string()
        };
    }

    let mut cur_url = url;
    let mut final_res = None;
    for _ in 0..10 {
        match curl_fetch_once(&method, &cur_url, &headers, &body) {
            Ok((status, head, resp_body)) => {
                if follow_redirects
                    && matches!(status, 301 | 302 | 303 | 307 | 308)
                    && let Some(loc) = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("location") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                {
                    let prev_origin = url_origin(&cur_url);
                    cur_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                        loc
                    } else if loc.starts_with("//") {
                        let scheme = if cur_url.starts_with("https://") {
                            "https:"
                        } else {
                            "http:"
                        };
                        format!("{scheme}{loc}")
                    } else {
                        let scheme_end = cur_url.find("://").map_or(0, |p| p + 3);
                        let host_end = cur_url[scheme_end..]
                            .find('/')
                            .map_or(cur_url.len(), |p| scheme_end + p);
                        if loc.starts_with('/') {
                            format!("{}{loc}", &cur_url[..host_end])
                        } else {
                            let base_dir = if host_end < cur_url.len() {
                                match cur_url[host_end..].rfind('/') {
                                    Some(sl) => &cur_url[..host_end + sl + 1],
                                    None => &cur_url[..host_end],
                                }
                            } else {
                                &cur_url[..host_end]
                            };
                            if base_dir.ends_with('/') {
                                format!("{base_dir}{loc}")
                            } else {
                                format!("{base_dir}/{loc}")
                            }
                        }
                    };
                    let next_origin = url_origin(&cur_url);
                    // Strip sensitive credentials on cross-origin redirect or HTTPS->HTTP downgrade
                    if prev_origin.1 != next_origin.1 || (prev_origin.0 && !next_origin.0) {
                        headers.retain(|(k, _)| {
                            !k.eq_ignore_ascii_case("authorization")
                                && !k.eq_ignore_ascii_case("proxy-authorization")
                                && !k.eq_ignore_ascii_case("cookie")
                        });
                    }
                    if status == 303 {
                        method = "GET".to_string();
                        body.clear();
                    }
                    continue;
                }
                final_res = Some((status, head, resp_body));
                break;
            }
            Err(e) => {
                let _ = writeln!(io::stderr(), "curl: {e}");
                return 7;
            }
        }
    }

    let Some((status, head, resp_body)) = final_res else {
        return 47; // too many redirects
    };
    if fail_on_http && status >= 400 {
        return 22;
    }

    let write_res: io::Result<()> = (|| {
        if let Some(ref path) = out_file {
            let mut f = File::create(path)?;
            if include_headers {
                f.write_all(head.as_bytes())?;
                f.write_all(b"\r\n\r\n")?;
            }
            f.write_all(&resp_body)
        } else {
            let Ok(mut out) = stdout_buf().lock() else {
                return Err(io::Error::other("stdout lock"));
            };
            if include_headers {
                out.write_all(head.as_bytes())?;
                out.write_all(b"\r\n\r\n")?;
            }
            out.write_all(&resp_body)?;
            out.flush()
        }
    })();
    if write_res.is_err() {
        return 23;
    }

    if let Some(fmt) = write_out {
        let rendered = fmt
            .replace("%{http_code}", &status.to_string())
            .replace("%{size_download}", &resp_body.len().to_string())
            .replace("\\n", "\n");
        let _ = io::stdout().write_all(rendered.as_bytes());
        let _ = io::stdout().flush();
    }
    0
}

// ============================================================================
// Pure-Rust Zero-Dep Official BLAKE3 Implementation (always available in Core)
// ============================================================================

const B3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

#[inline]
fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn b3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(state, 0, 4, 8, 12, m[0], m[1]);
    b3_g(state, 1, 5, 9, 13, m[2], m[3]);
    b3_g(state, 2, 6, 10, 14, m[4], m[5]);
    b3_g(state, 3, 7, 11, 15, m[6], m[7]);
    b3_g(state, 0, 5, 10, 15, m[8], m[9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7, 8, 13, m[12], m[13]);
    b3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        b3_round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[B3_MSG_PERM[i]];
            }
            m = next;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[inline]
fn words_from_le_bytes(block: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    w
}

struct B3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Output {
    fn chaining_value(&self) -> [u32; 8] {
        let out = b3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&out[..8]);
        cv
    }

    fn root_bytes(&self, out_slice: &mut [u8]) {
        for (ctr, chunk) in out_slice.chunks_mut(64).enumerate() {
            let words = b3_compress(
                &self.input_cv,
                &self.block_words,
                ctr as u64,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, dst) in words.iter().zip(chunk.chunks_mut(4)) {
                let b = word.to_le_bytes();
                dst.copy_from_slice(&b[..dst.len()]);
            }
        }
    }
}

fn b3_chunk_output(chunk: &[u8], chunk_counter: u64) -> B3Output {
    let mut cv = B3_IV;
    if chunk.is_empty() {
        return B3Output {
            input_cv: cv,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: CHUNK_START | CHUNK_END,
        };
    }
    let mut off = 0usize;
    let mut blocks_compressed = 0usize;
    while chunk.len() - off > 64 {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&chunk[off..off + 64]);
        let flags = if blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        };
        let out = b3_compress(&cv, &words_from_le_bytes(&blk), chunk_counter, 64, flags);
        cv.copy_from_slice(&out[..8]);
        off += 64;
        blocks_compressed += 1;
    }
    let rem = &chunk[off..];
    let mut blk = [0u8; 64];
    blk[..rem.len()].copy_from_slice(rem);
    let mut flags = CHUNK_END;
    if blocks_compressed == 0 {
        flags |= CHUNK_START;
    }
    B3Output {
        input_cv: cv,
        block_words: words_from_le_bytes(&blk),
        counter: chunk_counter,
        block_len: rem.len() as u32,
        flags,
    }
}

fn b3_parent_output(left: [u32; 8], right: [u32; 8]) -> B3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..].copy_from_slice(&right);
    B3Output {
        input_cv: B3_IV,
        block_words,
        counter: 0,
        block_len: 64,
        flags: PARENT,
    }
}

#[must_use]
pub fn blake3_bytes_hex(data: &[u8], out_len: usize) -> String {
    let root = if data.len() <= 1024 {
        b3_chunk_output(data, 0)
    } else {
        let num_chunks = data.len().div_ceil(1024);
        let threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(8);
        let cvs: Vec<[u32; 8]> = if data.len() >= 131_072 && threads > 1 {
            let per_t = num_chunks.div_ceil(threads);
            std::thread::scope(|sc| {
                let mut handles = Vec::new();
                for t in 0..threads {
                    let c_start = t * per_t;
                    let c_end = ((t + 1) * per_t).min(num_chunks);
                    if c_start >= c_end {
                        break;
                    }
                    handles.push(sc.spawn(move || {
                        let mut local = Vec::with_capacity(c_end - c_start);
                        for idx in c_start..c_end {
                            let s = idx * 1024;
                            let e = (s + 1024).min(data.len());
                            local.push(b3_chunk_output(&data[s..e], idx as u64).chaining_value());
                        }
                        local
                    }));
                }
                let mut all = Vec::with_capacity(num_chunks);
                for h in handles {
                    all.extend(h.join().unwrap_or_default());
                }
                all
            })
        } else {
            (0..num_chunks)
                .map(|idx| {
                    let s = idx * 1024;
                    let e = (s + 1024).min(data.len());
                    b3_chunk_output(&data[s..e], idx as u64).chaining_value()
                })
                .collect()
        };

        let mut stack: Vec<[u32; 8]> = Vec::with_capacity(64);
        for (idx, mut cv) in cvs.into_iter().enumerate() {
            let mut total_chunks = (idx + 1) as u64;
            while (total_chunks & 1) == 0 && idx + 1 < num_chunks {
                if let Some(left) = stack.pop() {
                    cv = b3_parent_output(left, cv).chaining_value();
                }
                total_chunks >>= 1;
            }
            stack.push(cv);
        }
        while stack.len() > 2 {
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            stack.push(b3_parent_output(left, right).chaining_value());
        }
        let right = stack.pop().unwrap();
        let left = stack.pop().unwrap();
        b3_parent_output(left, right)
    };

    let mut digest = vec![0u8; out_len];
    root.root_bytes(&mut digest);
    let mut hex = String::with_capacity(out_len * 2);
    for b in digest {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_rejects_crlf_and_computes_origins() {
        assert!(has_crlf_or_nul("foo\r\nX-Evil: 1"));
        assert!(!has_crlf_or_nul("Bearer token123"));
        let err = curl_fetch_once(
            "GET",
            "http://127.0.0.1:1/test",
            &[("X-Test".into(), "ok\r\nInjected: yes".into())],
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            url_origin("https://Example.COM:443/a"),
            (true, "example.com:443".to_string())
        );
    }

    #[test]
    fn md5_sha1_sha512_and_posix_cksum_match_standard_vectors() {
        assert_eq!(md5_bytes_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_bytes_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            sha1_bytes_hex(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            sha512_bytes_hex(b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(posix_cksum_bytes(b""), (4294967295, 0));
        assert_eq!(posix_cksum_bytes(b"hello\n"), (3015617425, 6));
    }
}
