//! Zero-dependency pure-Rust media, image, audio, vector, archive, compression, and data-format
//! runtime libraries for Tektite (`std::image`, `std::audio`, `std::svg`, `std::yaml`, `std::cbor`,
//! `std::msgpack`, `std::md`, `std::lz4`, `std::zip`, `std::git`).
//!
//! Compiles unconditionally across all feature matrices (`c_abi`, `c_abi,web`, `c_abi,tls`),
//! static musl Linux, macOS, and Windows with zero external crate dependencies.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

static NEXT_MEDIA_HANDLE: AtomicI64 = AtomicI64::new(1);

fn next_handle() -> i64 {
    NEXT_MEDIA_HANDLE.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// 1. Shared Checksums & RFC 1951 / RFC 1950 DEFLATE + ZLIB (PNG & ZIP)
// ============================================================================

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xedb8_8320;
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

const CRC32_SLICE8: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        tables[0][i] = CRC32_TABLE[i];
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let c = tables[t - 1][j];
            tables[t][j] = (c >> 8) ^ tables[0][(c & 0xff) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    let (chunks, rem) = data.as_chunks::<8>();
    for ch in chunks {
        let lo = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]) ^ crc;
        let hi = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]);
        crc = CRC32_SLICE8[7][(lo & 0xff) as usize]
            ^ CRC32_SLICE8[6][((lo >> 8) & 0xff) as usize]
            ^ CRC32_SLICE8[5][((lo >> 16) & 0xff) as usize]
            ^ CRC32_SLICE8[4][((lo >> 24) & 0xff) as usize]
            ^ CRC32_SLICE8[3][(hi & 0xff) as usize]
            ^ CRC32_SLICE8[2][((hi >> 8) & 0xff) as usize]
            ^ CRC32_SLICE8[1][((hi >> 16) & 0xff) as usize]
            ^ CRC32_SLICE8[0][((hi >> 24) & 0xff) as usize];
    }
    for &b in rem {
        crc = (crc >> 8) ^ CRC32_SLICE8[0][((crc ^ u32::from(b)) & 0xff) as usize];
    }
    !crc
}

#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const fn rev_bits_const(val: u32, n: u32) -> u16 {
    let mut rev = 0u32;
    let mut i = 0u32;
    while i < n {
        if ((val >> i) & 1) != 0 {
            rev |= 1 << (n - 1 - i);
        }
        i += 1;
    }
    rev as u16
}

const FIXED_LIT_CODES: [(u16, u8); 288] = {
    let mut tbl = [(0u16, 0u8); 288];
    let mut sym = 0usize;
    while sym < 288 {
        tbl[sym] = if sym <= 143 {
            (rev_bits_const(0x30 + sym as u32, 8), 8)
        } else if sym <= 255 {
            (rev_bits_const(0x190 + (sym - 144) as u32, 9), 9)
        } else if sym <= 279 {
            (rev_bits_const((sym - 256) as u32, 7), 7)
        } else {
            (rev_bits_const(0xc0 + (sym - 280) as u32, 8), 8)
        };
        sym += 1;
    }
    tbl
};

const REV5: [u8; 32] = {
    let mut tbl = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        tbl[i] = rev_bits_const(i as u32, 5) as u8;
        i += 1;
    }
    tbl
};

const LEN_CODE_LUT: [u8; 259] = {
    let mut tbl = [0u8; 259];
    let mut l = 3usize;
    while l <= 258 {
        let mut c = 0usize;
        while c + 1 < 29 && LEN_BASE[c + 1] as usize <= l {
            c += 1;
        }
        tbl[l] = c as u8;
        l += 1;
    }
    tbl
};

#[inline(always)]
fn dist_code_fast(dist: u32) -> usize {
    if dist <= 4 {
        return (dist - 1) as usize;
    }
    let d = dist - 1;
    let msb = 31 - d.leading_zeros();
    let base = (msb as usize) * 2;
    let second_bit = ((d >> (msb - 1)) & 1) as usize;
    base + second_bit
}

#[inline(always)]
fn match_len_fast(data: &[u8], a: usize, b: usize, max_len: usize) -> usize {
    let sa = &data[a..a + max_len];
    let sb = &data[b..b + max_len];
    let mut l = 0usize;
    let (ca_chunks, _) = sa.as_chunks::<8>();
    let (cb_chunks, _) = sb.as_chunks::<8>();
    for (ca, cb) in ca_chunks.iter().zip(cb_chunks.iter()) {
        let wa = u64::from_le_bytes(*ca);
        let wb = u64::from_le_bytes(*cb);
        let diff = wa ^ wb;
        if diff != 0 {
            return l + (diff.trailing_zeros() as usize >> 3);
        }
        l += 8;
    }
    while l < max_len && sa[l] == sb[l] {
        l += 1;
    }
    l
}

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    bits: u32,
}

impl BitWriter {
    fn new(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            buf: 0,
            bits: 0,
        }
    }

    #[inline(always)]
    fn write_bits(&mut self, val: u32, n: u32) {
        self.buf |= u64::from(val) << self.bits;
        self.bits += n;
        if self.bits >= 32 {
            self.out.extend_from_slice(&(self.buf as u32).to_le_bytes());
            self.buf >>= 32;
            self.bits -= 32;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        while self.bits >= 8 {
            self.out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
        if self.bits > 0 {
            self.out.push((self.buf & 0xff) as u8);
        }
        self.out
    }
}

#[inline(always)]
fn write_fixed_lit(bw: &mut BitWriter, sym: usize) {
    let (code, nbits) = FIXED_LIT_CODES[sym];
    bw.write_bits(u32::from(code), u32::from(nbits));
}

/// Fast pure-Rust RFC 1951 DEFLATE compressor (LZ77 hash table + precomputed fixed Huffman).
#[must_use]
pub fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new(data.len() / 2 + 32);
    // BFINAL = 1, BTYPE = 01 (fixed Huffman)
    bw.write_bits(3, 3);

    const HASH_BITS: usize = 13;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut head = [u32::MAX; HASH_SIZE];
    let n = data.len();
    let mut pos = 0usize;

    let hash3 = |p: usize| -> usize {
        let v = u32::from(data[p]) | (u32::from(data[p + 1]) << 8) | (u32::from(data[p + 2]) << 16);
        ((v.wrapping_mul(0x1e35_a7bd)) >> (32 - HASH_BITS)) as usize
    };

    let limit = n.saturating_sub(3);
    while pos < limit {
        let h = hash3(pos);
        let prev = head[h];
        head[h] = pos as u32;
        if prev != u32::MAX {
            let p = prev as usize;
            let dist = pos - p;
            if dist > 0
                && dist <= 32768
                && data[p] == data[pos]
                && data[p + 1] == data[pos + 1]
                && data[p + 2] == data[pos + 2]
            {
                let max_l = (n - pos).min(258);
                let best_len = 3 + match_len_fast(data, p + 3, pos + 3, max_l - 3);
                let lcode = usize::from(LEN_CODE_LUT[best_len]);
                write_fixed_lit(&mut bw, 257 + lcode);
                let lextra = u32::from(LEN_EXTRA[lcode]);
                if lextra > 0 {
                    bw.write_bits(u32::from(best_len as u16 - LEN_BASE[lcode]), lextra);
                }
                let dcode = dist_code_fast(dist as u32);
                bw.write_bits(u32::from(REV5[dcode]), 5);
                let dextra = u32::from(DIST_EXTRA[dcode]);
                if dextra > 0 {
                    bw.write_bits(u32::from(dist as u16 - DIST_BASE[dcode]), dextra);
                }
                let next_pos = pos + best_len;
                if pos + 1 < limit && pos + 1 < next_pos {
                    head[hash3(pos + 1)] = (pos + 1) as u32;
                }
                pos = next_pos;
                continue;
            }
        }
        write_fixed_lit(&mut bw, usize::from(data[pos]));
        pos += 1;
    }
    while pos < n {
        write_fixed_lit(&mut bw, usize::from(data[pos]));
        pos += 1;
    }
    write_fixed_lit(&mut bw, 256); // EOB
    bw.finish()
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bits <= 56 && self.pos < self.data.len() {
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if self.bits < n {
            self.fill();
            if self.bits < n {
                return Err("unexpected EOF in deflate stream".to_string());
            }
        }
        let v = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(v)
    }

    fn align_byte(&mut self) {
        let drop = self.bits & 7;
        self.buf >>= drop;
        self.bits -= drop;
    }

    fn read_u16_le(&mut self) -> Result<u16, String> {
        let lo = self.read_bits(8)?;
        let hi = self.read_bits(8)?;
        Ok((lo | (hi << 8)) as u16)
    }

    fn bytes_consumed(&self) -> usize {
        self.pos - (self.bits as usize / 8)
    }
}

struct HuffTable {
    fast: Vec<u16>,
    max_bits: u32,
}

impl HuffTable {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u32; 16];
        let mut max_bits = 0u32;
        for &l in lengths {
            if l > 15 {
                return Err("invalid huffman length".to_string());
            }
            if l > 0 {
                counts[usize::from(l)] += 1;
                max_bits = max_bits.max(u32::from(l));
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                fast: vec![0; 2],
                max_bits: 1,
            });
        }
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = (code + counts[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let tbl_size = 1usize << max_bits;
        let mut fast = vec![0u16; tbl_size];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let l = usize::from(len);
            let c = next_code[l];
            next_code[l] += 1;
            let mut rev = 0usize;
            for b in 0..l {
                if ((c >> b) & 1) != 0 {
                    rev |= 1 << (l - 1 - b);
                }
            }
            let entry = ((sym as u16) << 5) | u16::from(len);
            let step = 1usize << l;
            let mut idx = rev;
            while idx < tbl_size {
                fast[idx] = entry;
                idx += step;
            }
        }
        Ok(Self { fast, max_bits })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        if br.bits < self.max_bits {
            br.fill();
        }
        let mask = (1u64 << self.max_bits) - 1;
        let entry = self.fast[(br.buf & mask) as usize];
        let len = u32::from(entry & 31);
        if len == 0 || br.bits < len {
            return Err("invalid huffman symbol".to_string());
        }
        br.buf >>= len;
        br.bits -= len;
        Ok(entry >> 5)
    }
}

fn fixed_huff_tables() -> Result<(HuffTable, HuffTable), String> {
    let mut lit = [0u8; 288];
    lit[..144].fill(8);
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    lit[280..288].fill(8);
    let dist = [5u8; 32];
    Ok((HuffTable::build(&lit)?, HuffTable::build(&dist)?))
}

/// Pure-Rust RFC 1951 DEFLATE decompressor (stored + fixed + dynamic Huffman).
pub fn inflate_raw(data: &[u8]) -> Result<Vec<u8>, String> {
    const MAX_OUT: usize = 256 * 1024 * 1024;
    let mut br = BitReader::new(data);
    let mut out = Vec::with_capacity(data.len().saturating_mul(2).clamp(256, 4 * 1024 * 1024));
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_u16_le()?;
                let nlen = br.read_u16_le()?;
                if len != !nlen {
                    return Err("corrupt stored block".to_string());
                }
                let need = usize::from(len);
                let byte_pos = br.bytes_consumed();
                if byte_pos + need > data.len() {
                    return Err("truncated stored block".to_string());
                }
                if out.len().saturating_add(need) > MAX_OUT {
                    return Err("deflate output limit exceeded".to_string());
                }
                out.extend_from_slice(&data[byte_pos..byte_pos + need]);
                br.pos = byte_pos + need;
                br.buf = 0;
                br.bits = 0;
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    fixed_huff_tables()?
                } else {
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for &slot in CL_ORDER.iter().take(hclen) {
                        cl_lens[slot] = br.read_bits(3)? as u8;
                    }
                    let cl_tbl = HuffTable::build(&cl_lens)?;
                    let total = hlit + hdist;
                    let mut lens = Vec::with_capacity(total);
                    while lens.len() < total {
                        let sym = cl_tbl.decode(&mut br)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let rep = br.read_bits(2)? as usize + 3;
                                let prev = *lens
                                    .last()
                                    .ok_or_else(|| "invalid repeat code 16".to_string())?;
                                for _ in 0..rep {
                                    lens.push(prev);
                                }
                            }
                            17 => {
                                let rep = br.read_bits(3)? as usize + 3;
                                lens.resize(lens.len() + rep, 0);
                            }
                            18 => {
                                let rep = br.read_bits(7)? as usize + 11;
                                lens.resize(lens.len() + rep, 0);
                            }
                            _ => return Err("invalid code-length symbol".to_string()),
                        }
                    }
                    if lens.len() > total {
                        return Err("code-length overflow".to_string());
                    }
                    (
                        HuffTable::build(&lens[..hlit])?,
                        HuffTable::build(&lens[hlit..total])?,
                    )
                };
                loop {
                    let sym = lit_tbl.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= MAX_OUT {
                            return Err("deflate output limit exceeded".to_string());
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym - 257) as usize;
                        if lidx >= 29 {
                            return Err("invalid length symbol".to_string());
                        }
                        let len = usize::from(LEN_BASE[lidx])
                            + br.read_bits(u32::from(LEN_EXTRA[lidx]))? as usize;
                        let dsym = dist_tbl.decode(&mut br)? as usize;
                        if dsym >= 30 {
                            return Err("invalid distance symbol".to_string());
                        }
                        let dist = usize::from(DIST_BASE[dsym])
                            + br.read_bits(u32::from(DIST_EXTRA[dsym]))? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err("invalid backreference distance".to_string());
                        }
                        if out.len().saturating_add(len) > MAX_OUT {
                            return Err("deflate output limit exceeded".to_string());
                        }
                        for _ in 0..len {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("invalid deflate block type".to_string()),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// RFC 1950 zlib wrapper around `deflate_raw`.
#[must_use]
pub fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let deflated = deflate_raw(data);
    let mut out = Vec::with_capacity(2 + deflated.len() + 4);
    out.push(0x78); // CMF: deflate, 32K window
    out.push(0x9c); // FLG: default compression, check bits valid (0x789c % 31 == 0)
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// RFC 1950 zlib decompressor.
pub fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 6 {
        return Err("zlib stream too short".to_string());
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0f) != 8 || ((u16::from(cmf) * 256 + u16::from(flg)) % 31) != 0 {
        return Err("invalid zlib header".to_string());
    }
    let start = if (flg & 0x20) != 0 { 6 } else { 2 };
    if start > data.len() - 4 {
        return Err("truncated zlib header".to_string());
    }
    inflate_raw(&data[start..data.len() - 4])
}

// ============================================================================
// 2. Image Canvas + RFC 2083 PNG Encode/Decode + BMP + PPM (`std::image`)
// ============================================================================

#[derive(Clone)]
pub struct ImageBuf {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>, // 4 bytes per pixel: R, G, B, A
}

static IMAGES: OnceLock<Mutex<BTreeMap<i64, ImageBuf>>> = OnceLock::new();

fn images() -> &'static Mutex<BTreeMap<i64, ImageBuf>> {
    IMAGES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[inline]
fn unpack_rgba(c: i64) -> [u8; 4] {
    let u = c as u32;
    [
        ((u >> 24) & 0xff) as u8,
        ((u >> 16) & 0xff) as u8,
        ((u >> 8) & 0xff) as u8,
        (u & 0xff) as u8,
    ]
}

#[inline]
fn pack_rgba(px: [u8; 4]) -> i64 {
    i64::from(
        (u32::from(px[0]) << 24)
            | (u32::from(px[1]) << 16)
            | (u32::from(px[2]) << 8)
            | u32::from(px[3]),
    )
}

#[inline]
fn blend_pixel(dst: &mut [u8], src: [u8; 4]) {
    let sa = u32::from(src[3]);
    if sa == 255 {
        dst[0] = src[0];
        dst[1] = src[1];
        dst[2] = src[2];
        dst[3] = 255;
    } else if sa > 0 {
        let inv = 255 - sa;
        dst[0] = ((u32::from(src[0]) * sa + u32::from(dst[0]) * inv + 127) / 255) as u8;
        dst[1] = ((u32::from(src[1]) * sa + u32::from(dst[1]) * inv + 127) / 255) as u8;
        dst[2] = ((u32::from(src[2]) * sa + u32::from(dst[2]) * inv + 127) / 255) as u8;
        dst[3] = (sa + (u32::from(dst[3]) * inv + 127) / 255).min(255) as u8;
    }
}

pub fn img_new(w: i64, h: i64) -> i64 {
    if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
        return -1;
    }
    let width = w as u32;
    let height = h as u32;
    let id = next_handle();
    let buf = ImageBuf {
        width,
        height,
        rgba: vec![0u8; (width as usize) * (height as usize) * 4],
    };
    if let Ok(mut tbl) = images().lock() {
        tbl.insert(id, buf);
    }
    id
}

pub fn img_width(id: i64) -> i64 {
    images()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|im| i64::from(im.width)))
        .unwrap_or(0)
}

pub fn img_height(id: i64) -> i64 {
    images()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|im| i64::from(im.height)))
        .unwrap_or(0)
}

pub fn img_fill(id: i64, rgba: i64) -> i64 {
    let px = unpack_rgba(rgba);
    if let Ok(mut tbl) = images().lock()
        && let Some(im) = tbl.get_mut(&id)
    {
        for chunk in im.rgba.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&px);
        }
        return 0;
    }
    -1
}

pub fn img_set_pixel(id: i64, x: i64, y: i64, rgba: i64) -> i64 {
    let px = unpack_rgba(rgba);
    if let Ok(mut tbl) = images().lock()
        && let Some(im) = tbl.get_mut(&id)
        && x >= 0
        && y >= 0
        && (x as u32) < im.width
        && (y as u32) < im.height
    {
        let off = ((y as usize) * (im.width as usize) + (x as usize)) * 4;
        blend_pixel(&mut im.rgba[off..off + 4], px);
        return 0;
    }
    -1
}

pub fn img_get_pixel(id: i64, x: i64, y: i64) -> i64 {
    if let Ok(tbl) = images().lock()
        && let Some(im) = tbl.get(&id)
        && x >= 0
        && y >= 0
        && (x as u32) < im.width
        && (y as u32) < im.height
    {
        let off = ((y as usize) * (im.width as usize) + (x as usize)) * 4;
        return pack_rgba([
            im.rgba[off],
            im.rgba[off + 1],
            im.rgba[off + 2],
            im.rgba[off + 3],
        ]);
    }
    0
}

pub fn img_fill_rect(id: i64, x: i64, y: i64, w: i64, h: i64, rgba: i64) -> i64 {
    let px = unpack_rgba(rgba);
    if let Ok(mut tbl) = images().lock()
        && let Some(im) = tbl.get_mut(&id)
    {
        let x0 = x.max(0).min(i64::from(im.width)) as usize;
        let y0 = y.max(0).min(i64::from(im.height)) as usize;
        let x1 = (x + w).max(0).min(i64::from(im.width)) as usize;
        let y1 = (y + h).max(0).min(i64::from(im.height)) as usize;
        let stride = im.width as usize;
        for py in y0..y1 {
            let row = py * stride;
            for px_i in x0..x1 {
                let off = (row + px_i) * 4;
                blend_pixel(&mut im.rgba[off..off + 4], px);
            }
        }
        return 0;
    }
    -1
}

pub fn img_fill_circle(id: i64, cx: i64, cy: i64, r: i64, rgba: i64) -> i64 {
    if r <= 0 {
        return 0;
    }
    let px = unpack_rgba(rgba);
    if let Ok(mut tbl) = images().lock()
        && let Some(im) = tbl.get_mut(&id)
    {
        let x0 = (cx - r - 1).max(0) as usize;
        let y0 = (cy - r - 1).max(0) as usize;
        let x1 = (cx + r + 2).min(i64::from(im.width)) as usize;
        let y1 = (cy + r + 2).min(i64::from(im.height)) as usize;
        let stride = im.width as usize;
        let rf = r as f64;
        for py in y0..y1 {
            let dy = (py as f64) - (cy as f64);
            for px_i in x0..x1 {
                let dx = (px_i as f64) - (cx as f64);
                let dist = (dx * dx + dy * dy).sqrt();
                let cov = (rf + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    let a = ((f64::from(px[3]) * cov).round() as u32).min(255) as u8;
                    let off = (py * stride + px_i) * 4;
                    blend_pixel(&mut im.rgba[off..off + 4], [px[0], px[1], px[2], a]);
                }
            }
        }
        return 0;
    }
    -1
}

pub fn img_draw_line(id: i64, mut x0: i64, mut y0: i64, x1: i64, y1: i64, rgba: i64) -> i64 {
    let px = unpack_rgba(rgba);
    if let Ok(mut tbl) = images().lock()
        && let Some(im) = tbl.get_mut(&id)
    {
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let w = i64::from(im.width);
        let h = i64::from(im.height);
        loop {
            if x0 >= 0 && y0 >= 0 && x0 < w && y0 < h {
                let off = ((y0 as usize) * (im.width as usize) + (x0 as usize)) * 4;
                blend_pixel(&mut im.rgba[off..off + 4], px);
            }
            if x0 == x1 && y0 == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x0 += sx;
            }
            if e2 <= dx {
                err += dx;
                y0 += sy;
            }
        }
        return 0;
    }
    -1
}

pub fn img_resize(id: i64, nw: i64, nh: i64) -> i64 {
    if nw <= 0 || nh <= 0 || nw > 16384 || nh > 16384 {
        return -1;
    }
    let src = {
        let Ok(tbl) = images().lock() else {
            return -1;
        };
        let Some(im) = tbl.get(&id) else {
            return -1;
        };
        im.clone()
    };
    let dst_w = nw as u32;
    let dst_h = nh as u32;
    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    let sw = src.width as f64;
    let sh = src.height as f64;
    for y in 0..dst_h {
        let fy = ((f64::from(y) + 0.5) * sh / f64::from(dst_h) - 0.5).clamp(0.0, sh - 1.0);
        let y0 = fy.floor() as u32;
        let y1 = (y0 + 1).min(src.height - 1);
        let wy = fy - f64::from(y0);
        for x in 0..dst_w {
            let fx = ((f64::from(x) + 0.5) * sw / f64::from(dst_w) - 0.5).clamp(0.0, sw - 1.0);
            let x0 = fx.floor() as u32;
            let x1 = (x0 + 1).min(src.width - 1);
            let wx = fx - f64::from(x0);
            let o00 = ((y0 as usize) * (src.width as usize) + (x0 as usize)) * 4;
            let o10 = ((y0 as usize) * (src.width as usize) + (x1 as usize)) * 4;
            let o01 = ((y1 as usize) * (src.width as usize) + (x0 as usize)) * 4;
            let o11 = ((y1 as usize) * (src.width as usize) + (x1 as usize)) * 4;
            let dst_o = ((y as usize) * (dst_w as usize) + (x as usize)) * 4;
            for c in 0..4 {
                let top =
                    f64::from(src.rgba[o00 + c]) * (1.0 - wx) + f64::from(src.rgba[o10 + c]) * wx;
                let bot =
                    f64::from(src.rgba[o01 + c]) * (1.0 - wx) + f64::from(src.rgba[o11 + c]) * wx;
                out[dst_o + c] = (top * (1.0 - wy) + bot * wy).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    let new_id = next_handle();
    if let Ok(mut tbl) = images().lock() {
        tbl.insert(
            new_id,
            ImageBuf {
                width: dst_w,
                height: dst_h,
                rgba: out,
            },
        );
    }
    new_id
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encode raw RGBA pixel slice (`w * h * 4` bytes) to a valid RFC 2083 PNG byte vector.
#[must_use]
pub fn encode_rgba_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let stride = (w as usize) * 4;
    let mut raw = Vec::with_capacity((h as usize) * (stride + 1));
    for y in 0..(h as usize) {
        let row = &rgba[y * stride..(y + 1) * stride];
        // Use Sub filter (type 1) — great compression for solid UI regions & gradients
        raw.push(1u8);
        for x in 0..stride {
            let left = if x >= 4 { row[x - 4] } else { 0 };
            raw.push(row[x].wrapping_sub(left));
        }
    }
    let compressed = zlib_compress(&raw);
    let mut png = Vec::with_capacity(64 + compressed.len());
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&w.to_be_bytes());
    ihdr[4..8].copy_from_slice(&h.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type: RGBA
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &compressed);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Decode an RFC 2083 PNG byte slice (8-bit Gray, RGB, Palette, GrayAlpha, RGBA) into `ImageBuf`.
pub fn decode_rgba_png(data: &[u8]) -> Result<ImageBuf, String> {
    if data.len() < 33 || &data[0..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("invalid PNG signature".to_string());
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut idat = Vec::new();
    let mut palette: Vec<[u8; 4]> = Vec::new();

    while pos + 12 <= data.len() {
        let len =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let ctype = &data[pos + 4..pos + 8];
        let body_start = pos + 8;
        let body_end = body_start + len;
        if body_end + 4 > data.len() {
            return Err("truncated PNG chunk".to_string());
        }
        let body = &data[body_start..body_end];
        match ctype {
            b"IHDR" if body.len() >= 13 => {
                width = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                height = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                bit_depth = body[8];
                color_type = body[9];
            }
            b"PLTE" => {
                for rgb in body.as_chunks::<3>().0 {
                    palette.push([rgb[0], rgb[1], rgb[2], 255]);
                }
            }
            b"tRNS" if color_type == 3 => {
                for (i, &a) in body.iter().enumerate() {
                    if let Some(p) = palette.get_mut(i) {
                        p[3] = a;
                    }
                }
            }
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        pos = body_end + 4;
    }
    if width == 0 || height == 0 || bit_depth != 8 {
        return Err("unsupported PNG dimensions or bit depth".to_string());
    }
    let bpp: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err("unsupported PNG color type".to_string()),
    };
    let raw = zlib_decompress(&idat)?;
    let row_bytes = (width as usize) * bpp;
    if raw.len() < (height as usize) * (row_bytes + 1) {
        return Err("truncated PNG scanlines".to_string());
    }
    let mut prev = vec![0u8; row_bytes];
    let mut cur = vec![0u8; row_bytes];
    let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);
    for y in 0..(height as usize) {
        let base = y * (row_bytes + 1);
        let filter = raw[base];
        let src = &raw[base + 1..base + 1 + row_bytes];
        for i in 0..row_bytes {
            let a = if i >= bpp { cur[i - bpp] } else { 0 };
            let b = prev[i];
            let c = if i >= bpp { prev[i - bpp] } else { 0 };
            cur[i] = match filter {
                0 => src[i],
                1 => src[i].wrapping_add(a),
                2 => src[i].wrapping_add(b),
                3 => src[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[i].wrapping_add(paeth(a, b, c)),
                _ => return Err("unknown PNG filter type".to_string()),
            };
        }
        match color_type {
            0 => {
                for &g in &cur {
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
            }
            2 => {
                for rgb in cur.as_chunks::<3>().0 {
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
                }
            }
            3 => {
                for &idx in &cur {
                    let px = palette
                        .get(usize::from(idx))
                        .copied()
                        .unwrap_or([0, 0, 0, 255]);
                    rgba.extend_from_slice(&px);
                }
            }
            4 => {
                for ga in cur.as_chunks::<2>().0 {
                    rgba.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
                }
            }
            6 => rgba.extend_from_slice(&cur),
            _ => {}
        }
        prev.copy_from_slice(&cur);
    }
    Ok(ImageBuf {
        width,
        height,
        rgba,
    })
}

pub fn img_encode_png(id: i64) -> Vec<u8> {
    if let Ok(tbl) = images().lock()
        && let Some(im) = tbl.get(&id)
    {
        return encode_rgba_png(im.width, im.height, &im.rgba);
    }
    Vec::new()
}

pub fn img_decode_png(data: &[u8]) -> i64 {
    let Ok(im) = decode_rgba_png(data) else {
        return -1;
    };
    let id = next_handle();
    if let Ok(mut tbl) = images().lock() {
        tbl.insert(id, im);
    }
    id
}

pub fn img_save_png(id: i64, path: &str) -> i64 {
    let bytes = img_encode_png(id);
    if bytes.is_empty() {
        return -1;
    }
    if fs::write(path, bytes).is_ok() {
        0
    } else {
        -1
    }
}

pub fn img_load_png(path: &str) -> i64 {
    let Ok(bytes) = fs::read(path) else {
        return -1;
    };
    img_decode_png(&bytes)
}

pub fn img_encode_bmp(id: i64) -> Vec<u8> {
    let Ok(tbl) = images().lock() else {
        return Vec::new();
    };
    let Some(im) = tbl.get(&id) else {
        return Vec::new();
    };
    let pixel_bytes = (im.width as usize) * (im.height as usize) * 4;
    let file_size = (54 + pixel_bytes) as u32;
    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(im.width as i32).to_le_bytes());
    out.extend_from_slice(&(-(im.height as i32)).to_le_bytes()); // top-down
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // 32bpp BGRA
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for px in im.rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    out
}

pub fn img_encode_ppm(id: i64) -> Vec<u8> {
    let Ok(tbl) = images().lock() else {
        return Vec::new();
    };
    let Some(im) = tbl.get(&id) else {
        return Vec::new();
    };
    let hdr = format!("P6\n{} {}\n255\n", im.width, im.height);
    let mut out = Vec::with_capacity(hdr.len() + (im.width as usize) * (im.height as usize) * 3);
    out.extend_from_slice(hdr.as_bytes());
    for px in im.rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&px[0..3]);
    }
    out
}

pub fn img_free(id: i64) -> i64 {
    if let Ok(mut tbl) = images().lock()
        && tbl.remove(&id).is_some()
    {
        return 0;
    }
    -1
}

// ============================================================================
// 3. Audio PCM Synthesis & RIFF/WAVE 16-bit Encode/Decode (`std::audio`)
// ============================================================================

#[derive(Clone)]
pub struct AudioBuf {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

static AUDIOS: OnceLock<Mutex<BTreeMap<i64, AudioBuf>>> = OnceLock::new();

fn audios() -> &'static Mutex<BTreeMap<i64, AudioBuf>> {
    AUDIOS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn audio_new(sample_rate: i64, channels: i64) -> i64 {
    let sr = sample_rate.clamp(8000, 192_000) as u32;
    let ch = channels.clamp(1, 2) as u16;
    let id = next_handle();
    if let Ok(mut tbl) = audios().lock() {
        tbl.insert(
            id,
            AudioBuf {
                sample_rate: sr,
                channels: ch,
                samples: Vec::new(),
            },
        );
    }
    id
}

pub fn audio_len(id: i64) -> i64 {
    audios()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|a| a.samples.len() as i64))
        .unwrap_or(0)
}

pub fn audio_sample_rate(id: i64) -> i64 {
    audios()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|a| i64::from(a.sample_rate)))
        .unwrap_or(0)
}

pub fn audio_gen_sine(id: i64, freq_hz: i64, dur_ms: i64, amp_permille: i64) -> i64 {
    let Ok(mut tbl) = audios().lock() else {
        return -1;
    };
    let Some(a) = tbl.get_mut(&id) else {
        return -1;
    };
    let frames = ((u64::from(a.sample_rate) * (dur_ms.max(0) as u64)) / 1000) as usize;
    let amp = ((amp_permille.clamp(0, 1000) as f64) / 1000.0) * 32767.0;
    let freq = freq_hz.max(1) as f64;
    let sr = f64::from(a.sample_rate);
    let omega = std::f64::consts::TAU * freq / sr;
    let k = 2.0 * omega.cos();
    let ch = usize::from(a.channels.max(1));
    a.samples.reserve(frames * ch);
    // 2nd-order digital oscillator (`y[n] = 2*cos(w)*y[n-1] - y[n-2]`), re-seeded every 4,096
    // frames for exact phase stability with 1 multiply + 1 subtract per sample (zero `sin()`!).
    let mut base = 0usize;
    while base < frames {
        let end = (base + 4096).min(frames);
        let mut y0 = (omega * (base as f64)).sin() * amp;
        let mut y1 = (omega * ((base + 1) as f64)).sin() * amp;
        if ch == 1 {
            for _ in base..end {
                let s = y0.clamp(-32768.0, 32767.0) as i16;
                a.samples.push(s);
                let next = k * y1 - y0;
                y0 = y1;
                y1 = next;
            }
        } else {
            for _ in base..end {
                let s = y0.clamp(-32768.0, 32767.0) as i16;
                for _ in 0..ch {
                    a.samples.push(s);
                }
                let next = k * y1 - y0;
                y0 = y1;
                y1 = next;
            }
        }
        base = end;
    }
    frames as i64
}

pub fn audio_gen_square(id: i64, freq_hz: i64, dur_ms: i64, amp_permille: i64) -> i64 {
    let Ok(mut tbl) = audios().lock() else {
        return -1;
    };
    let Some(a) = tbl.get_mut(&id) else {
        return -1;
    };
    let frames = ((u64::from(a.sample_rate) * (dur_ms.max(0) as u64)) / 1000) as usize;
    let amp = (((amp_permille.clamp(0, 1000) as f64) / 1000.0) * 32767.0) as i16;
    let freq = freq_hz.max(1) as f64;
    let sr = f64::from(a.sample_rate);
    a.samples.reserve(frames * usize::from(a.channels));
    for i in 0..frames {
        let phase = ((i as f64) * freq / sr).fract();
        let s = if phase < 0.5 { amp } else { -amp };
        for _ in 0..a.channels {
            a.samples.push(s);
        }
    }
    frames as i64
}

pub fn audio_mix(dst_id: i64, src_id: i64, gain_permille: i64) -> i64 {
    let Ok(mut tbl) = audios().lock() else {
        return -1;
    };
    let Some(src_samples) = tbl.get(&src_id).map(|s| s.samples.clone()) else {
        return -1;
    };
    let Some(dst) = tbl.get_mut(&dst_id) else {
        return -1;
    };
    if dst.samples.len() < src_samples.len() {
        dst.samples.resize(src_samples.len(), 0);
    }
    for (d, &s) in dst.samples.iter_mut().zip(src_samples.iter()) {
        let mixed = i64::from(*d) + (i64::from(s) * gain_permille) / 1000;
        *d = mixed.clamp(-32768, 32767) as i16;
    }
    0
}

pub fn audio_apply_adsr(id: i64, a_ms: i64, d_ms: i64, s_permille: i64, r_ms: i64) -> i64 {
    let Ok(mut tbl) = audios().lock() else {
        return -1;
    };
    let Some(a) = tbl.get_mut(&id) else {
        return -1;
    };
    let ch = usize::from(a.channels.max(1));
    let total_frames = a.samples.len() / ch;
    if total_frames == 0 {
        return 0;
    }
    let sr = f64::from(a.sample_rate);
    let a_f = ((a_ms.max(0) as f64) * sr / 1000.0) as usize;
    let d_f = ((d_ms.max(0) as f64) * sr / 1000.0) as usize;
    let r_f = ((r_ms.max(0) as f64) * sr / 1000.0) as usize;
    let s_lvl = (s_permille.clamp(0, 1000) as f64) / 1000.0;
    let r_start = total_frames.saturating_sub(r_f);
    let a_end = a_f.min(total_frames);
    let d_end = a_f.saturating_add(d_f).min(total_frames);

    // Fast branchless segment pass for Attack / Decay / Sustain (fixed-point Q15!) / Release
    let sus_start = d_end.min(r_start);
    let sus_end = r_start;
    for f in 0..a_end.min(r_start) {
        let env = (f as f64) / (a_f as f64);
        for c in 0..ch {
            let idx = f * ch + c;
            a.samples[idx] = (f64::from(a.samples[idx]) * env).clamp(-32768.0, 32767.0) as i16;
        }
    }
    for f in a_end.min(r_start)..sus_start {
        let t = ((f - a_f) as f64) / (d_f.max(1) as f64);
        let env = 1.0 + (s_lvl - 1.0) * t;
        for c in 0..ch {
            let idx = f * ch + c;
            a.samples[idx] = (f64::from(a.samples[idx]) * env).clamp(-32768.0, 32767.0) as i16;
        }
    }
    if sus_start < sus_end {
        let s_q15 = (s_lvl * 32768.0).round() as i32;
        if s_q15 != 32768 {
            for s in &mut a.samples[sus_start * ch..sus_end * ch] {
                *s = ((i32::from(*s) * s_q15 + 16384) >> 15).clamp(-32768, 32767) as i16;
            }
        }
    }
    for f in r_start..total_frames {
        let mut env = if a_f > 0 && f < a_f {
            (f as f64) / (a_f as f64)
        } else if d_f > 0 && f < a_f + d_f {
            let t = ((f - a_f) as f64) / (d_f as f64);
            1.0 + (s_lvl - 1.0) * t
        } else {
            s_lvl
        };
        if r_f > 0 {
            let t = ((f - r_start) as f64) / (r_f as f64);
            env *= (1.0 - t).clamp(0.0, 1.0);
        }
        for c in 0..ch {
            let idx = f * ch + c;
            a.samples[idx] = (f64::from(a.samples[idx]) * env).clamp(-32768.0, 32767.0) as i16;
        }
    }
    0
}

pub fn audio_peak(id: i64) -> i64 {
    audios()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&id).map(|a| {
                a.samples
                    .iter()
                    .map(|&s| i64::from(s).abs())
                    .max()
                    .unwrap_or(0)
            })
        })
        .unwrap_or(0)
}

pub fn audio_encode_wav(id: i64) -> Vec<u8> {
    let Ok(tbl) = audios().lock() else {
        return Vec::new();
    };
    let Some(a) = tbl.get(&id) else {
        return Vec::new();
    };
    let data_bytes = (a.samples.len() * 2) as u32;
    let byte_rate = a.sample_rate * u32::from(a.channels) * 2;
    let block_align = a.channels * 2;
    let mut out = Vec::with_capacity(44 + data_bytes as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&a.channels.to_le_bytes());
    out.extend_from_slice(&a.sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    #[cfg(target_endian = "little")]
    {
        // SAFETY: `a.samples` is a contiguous initialized `&[i16]` and on little-endian
        // targets its in-memory representation is identical to packed LE 16-bit PCM.
        let raw = unsafe {
            std::slice::from_raw_parts(a.samples.as_ptr().cast::<u8>(), a.samples.len() * 2)
        };
        out.extend_from_slice(raw);
    }
    #[cfg(not(target_endian = "little"))]
    {
        for &s in &a.samples {
            out.extend_from_slice(&s.to_le_bytes());
        }
    }
    out
}

pub fn audio_decode_wav(data: &[u8]) -> i64 {
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return -1;
    }
    let mut pos = 12usize;
    let mut channels = 1u16;
    let mut sample_rate = 44100u32;
    let mut samples = Vec::new();
    while pos + 8 <= data.len() {
        let cid = &data[pos..pos + 4];
        let clen = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let body_start = pos + 8;
        let body_end = (body_start + clen).min(data.len());
        let body = &data[body_start..body_end];
        if cid == b"fmt " && body.len() >= 16 {
            channels = u16::from_le_bytes([body[2], body[3]]);
            sample_rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        } else if cid == b"data" {
            samples.reserve(body.len() / 2);
            for pair in body.as_chunks::<2>().0 {
                samples.push(i16::from_le_bytes([pair[0], pair[1]]));
            }
        }
        pos = body_end + (clen & 1);
    }
    let id = next_handle();
    if let Ok(mut tbl) = audios().lock() {
        tbl.insert(
            id,
            AudioBuf {
                sample_rate,
                channels,
                samples,
            },
        );
    }
    id
}

pub fn audio_save_wav(id: i64, path: &str) -> i64 {
    let bytes = audio_encode_wav(id);
    if bytes.is_empty() {
        return -1;
    }
    if fs::write(path, bytes).is_ok() {
        0
    } else {
        -1
    }
}

pub fn audio_load_wav(path: &str) -> i64 {
    let Ok(bytes) = fs::read(path) else {
        return -1;
    };
    audio_decode_wav(&bytes)
}

pub fn audio_free(id: i64) -> i64 {
    if let Ok(mut tbl) = audios().lock()
        && tbl.remove(&id).is_some()
    {
        return 0;
    }
    -1
}

// ============================================================================
// 4. Declarative SVG Vector Builder (`std::svg`)
// ============================================================================

struct SvgDoc {
    w: i64,
    h: i64,
    elements: Vec<String>,
}

static SVGS: OnceLock<Mutex<BTreeMap<i64, SvgDoc>>> = OnceLock::new();

fn svgs() -> &'static Mutex<BTreeMap<i64, SvgDoc>> {
    SVGS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn svg_new(w: i64, h: i64) -> i64 {
    let id = next_handle();
    if let Ok(mut tbl) = svgs().lock() {
        tbl.insert(
            id,
            SvgDoc {
                w,
                h,
                elements: Vec::new(),
            },
        );
    }
    id
}

pub fn svg_rect(id: i64, x: i64, y: i64, w: i64, h: i64, fill: &str, rx: i64) -> i64 {
    if let Ok(mut tbl) = svgs().lock()
        && let Some(doc) = tbl.get_mut(&id)
    {
        let f = xml_escape(fill);
        if rx > 0 {
            doc.elements.push(format!(
                "<rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" rx=\"{rx}\" fill=\"{f}\"/>"
            ));
        } else {
            doc.elements.push(format!(
                "<rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" fill=\"{f}\"/>"
            ));
        }
        return 0;
    }
    -1
}

pub fn svg_circle(id: i64, cx: i64, cy: i64, r: i64, fill: &str) -> i64 {
    if let Ok(mut tbl) = svgs().lock()
        && let Some(doc) = tbl.get_mut(&id)
    {
        let f = xml_escape(fill);
        doc.elements.push(format!(
            "<circle cx=\"{cx}\" cy=\"{cy}\" r=\"{r}\" fill=\"{f}\"/>"
        ));
        return 0;
    }
    -1
}

pub fn svg_line(id: i64, x1: i64, y1: i64, x2: i64, y2: i64, stroke: &str, sw: i64) -> i64 {
    if let Ok(mut tbl) = svgs().lock()
        && let Some(doc) = tbl.get_mut(&id)
    {
        let s = xml_escape(stroke);
        doc.elements.push(format!(
            "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"{s}\" stroke-width=\"{sw}\"/>"
        ));
        return 0;
    }
    -1
}

pub fn svg_text(id: i64, x: i64, y: i64, text: &str, fill: &str, size: i64) -> i64 {
    if let Ok(mut tbl) = svgs().lock()
        && let Some(doc) = tbl.get_mut(&id)
    {
        let t = xml_escape(text);
        let f = xml_escape(fill);
        doc.elements.push(format!(
            "<text x=\"{x}\" y=\"{y}\" fill=\"{f}\" font-size=\"{size}\" font-family=\"sans-serif\">{t}</text>"
        ));
        return 0;
    }
    -1
}

pub fn svg_to_str(id: i64) -> String {
    let Ok(tbl) = svgs().lock() else {
        return String::new();
    };
    let Some(doc) = tbl.get(&id) else {
        return String::new();
    };
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\">\n",
        doc.w, doc.h, doc.w, doc.h
    );
    for el in &doc.elements {
        out.push_str("  ");
        out.push_str(el);
        out.push('\n');
    }
    out.push_str("</svg>");
    out
}

pub fn svg_free(id: i64) -> i64 {
    if let Ok(mut tbl) = svgs().lock()
        && tbl.remove(&id).is_some()
    {
        return 0;
    }
    -1
}

// ============================================================================
// 5. Minimal Zero-Dependency JSON AST (Shared by YAML, CBOR, MessagePack)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum DynVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<DynVal>),
    Obj(Vec<(String, DynVal)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<DynVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(DynVal::Null)
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(DynVal::Bool(true))
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(DynVal::Bool(false))
            }
            Some(b'"') => self.parse_str().map(DynVal::Str),
            Some(b'[') => {
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(DynVal::Arr(arr));
                }
                loop {
                    arr.push(self.parse_val()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err("expected `,` or `]` in JSON array".to_string()),
                    }
                }
                Ok(DynVal::Arr(arr))
            }
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(DynVal::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_str()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("expected `:` in JSON object".to_string());
                    }
                    self.pos += 1;
                    let v = self.parse_val()?;
                    pairs.push((k, v));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err("expected `,` or `}` in JSON object".to_string()),
                    }
                }
                Ok(DynVal::Obj(pairs))
            }
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            _ => Err("invalid JSON token".to_string()),
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected `\"`".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' && self.pos < self.bytes.len() {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' if self.pos + 4 <= self.bytes.len() => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .unwrap_or("0000");
                        self.pos += 4;
                        if let Ok(cp) = u32::from_str_radix(hex, 16)
                            && let Some(ch) = char::from_u32(cp)
                        {
                            out.push(ch);
                        }
                    }
                    c => out.push(c as char),
                }
            } else {
                // Handle UTF-8 multi-byte slices cleanly
                let start = self.pos - 1;
                let rest = &self.bytes[start..];
                if let Ok(s) = std::str::from_utf8(rest)
                    && let Some(ch) = s.chars().next()
                {
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                } else {
                    out.push(b as char);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_num(&mut self) -> Result<DynVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' if self.pos > start => {
                    is_float = true;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "utf8")?;
        if is_float {
            s.parse::<f64>()
                .map(DynVal::Float)
                .map_err(|_| "bad float".to_string())
        } else {
            s.parse::<i64>()
                .map(DynVal::Int)
                .or_else(|_| s.parse::<f64>().map(DynVal::Float))
                .map_err(|_| "bad int".to_string())
        }
    }
}

pub fn parse_json_val(s: &str) -> Result<DynVal, String> {
    let mut p = JsonParser {
        bytes: s.as_bytes(),
        pos: 0,
    };
    p.parse_val()
}

pub fn dyn_to_json(v: &DynVal, out: &mut String) {
    match v {
        DynVal::Null => out.push_str("null"),
        DynVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        DynVal::Int(n) => {
            use std::fmt::Write as _;
            let _ = write!(out, "{n}");
        }
        DynVal::Float(f) => {
            if f.is_finite() {
                use std::fmt::Write as _;
                let _ = write!(out, "{f}");
            } else {
                out.push_str("null");
            }
        }
        DynVal::Str(s) => {
            out.push('"');
            crate::http_data_core::json_escape_append(s, out);
            out.push('"');
        }
        DynVal::Arr(xs) => {
            out.push('[');
            for (i, item) in xs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                dyn_to_json(item, out);
            }
            out.push(']');
        }
        DynVal::Obj(pairs) => {
            out.push('{');
            for (i, (k, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                crate::http_data_core::json_escape_append(k, out);
                out.push_str("\":");
                dyn_to_json(val, out);
            }
            out.push('}');
        }
    }
}

// ============================================================================
// 6. YAML <-> JSON (`std::yaml`)
// ============================================================================

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_sq = false;
    let mut in_dq = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b'#' if !in_sq && !in_dq && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return line[..i].trim_end();
            }
            _ => {}
        }
    }
    line.trim_end()
}

fn parse_yaml_scalar(raw: &str) -> DynVal {
    let s = raw.trim();
    if s.is_empty() || s == "null" || s == "~" {
        return DynVal::Null;
    }
    if s == "true" {
        return DynVal::Bool(true);
    }
    if s == "false" {
        return DynVal::Bool(false);
    }
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        return DynVal::Str(s[1..s.len() - 1].to_string());
    }
    if (s.starts_with('[') && s.ends_with(']')) || (s.starts_with('{') && s.ends_with('}')) {
        if let Ok(v) = parse_json_val(s) {
            return v;
        }
        if s.starts_with('[') && s.ends_with(']') {
            let inner = s[1..s.len() - 1].trim();
            if inner.is_empty() {
                return DynVal::Arr(Vec::new());
            }
            let items = inner.split(',').map(parse_yaml_scalar).collect();
            return DynVal::Arr(items);
        }
    }
    if let Ok(n) = s.parse::<i64>() {
        return DynVal::Int(n);
    }
    if let Ok(f) = s.parse::<f64>() {
        return DynVal::Float(f);
    }
    DynVal::Str(s.to_string())
}

fn parse_yaml_block(lines: &[(usize, &str)], idx: &mut usize, min_indent: usize) -> DynVal {
    if *idx >= lines.len() || lines[*idx].0 < min_indent {
        return DynVal::Null;
    }
    let block_indent = lines[*idx].0;
    if lines[*idx].1.starts_with("- ") || lines[*idx].1 == "-" {
        let mut arr = Vec::new();
        while *idx < lines.len() && lines[*idx].0 == block_indent {
            let content = lines[*idx].1;
            if !content.starts_with("- ") && content != "-" {
                break;
            }
            let rest = if content.len() > 2 {
                content[2..].trim()
            } else {
                ""
            };
            *idx += 1;
            if rest.is_empty() {
                if *idx < lines.len() && lines[*idx].0 > block_indent {
                    arr.push(parse_yaml_block(lines, idx, block_indent + 1));
                } else {
                    arr.push(DynVal::Null);
                }
            } else if let Some((k, v)) = split_yaml_kv(rest) {
                let mut pairs = Vec::new();
                if v.is_empty() && *idx < lines.len() && lines[*idx].0 > block_indent {
                    pairs.push((
                        k.to_string(),
                        parse_yaml_block(lines, idx, block_indent + 1),
                    ));
                } else {
                    pairs.push((k.to_string(), parse_yaml_scalar(v)));
                }
                while *idx < lines.len() && lines[*idx].0 > block_indent {
                    let sub_indent = lines[*idx].0;
                    if let Some((sk, sv)) = split_yaml_kv(lines[*idx].1) {
                        *idx += 1;
                        if sv.is_empty() && *idx < lines.len() && lines[*idx].0 > sub_indent {
                            pairs.push((
                                sk.to_string(),
                                parse_yaml_block(lines, idx, sub_indent + 1),
                            ));
                        } else {
                            pairs.push((sk.to_string(), parse_yaml_scalar(sv)));
                        }
                    } else {
                        break;
                    }
                }
                arr.push(DynVal::Obj(pairs));
            } else {
                arr.push(parse_yaml_scalar(rest));
            }
        }
        return DynVal::Arr(arr);
    }

    let mut pairs = Vec::new();
    while *idx < lines.len() && lines[*idx].0 == block_indent {
        let content = lines[*idx].1;
        let Some((k, v)) = split_yaml_kv(content) else {
            break;
        };
        *idx += 1;
        if v.is_empty() {
            if *idx < lines.len() && lines[*idx].0 > block_indent {
                pairs.push((
                    k.to_string(),
                    parse_yaml_block(lines, idx, block_indent + 1),
                ));
            } else {
                pairs.push((k.to_string(), DynVal::Null));
            }
        } else {
            pairs.push((k.to_string(), parse_yaml_scalar(v)));
        }
    }
    DynVal::Obj(pairs)
}

fn split_yaml_kv(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b':' if !in_sq
                && !in_dq
                && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) =>
            {
                let k = s[..i].trim().trim_matches('"').trim_matches('\'');
                let v = s[i + 1..].trim();
                return Some((k, v));
            }
            _ => {}
        }
    }
    None
}

#[must_use]
pub fn yaml_to_json(yaml: &str) -> String {
    let mut lines: Vec<(usize, &str)> = Vec::new();
    for raw in yaml.lines() {
        let cleaned = strip_yaml_comment(raw);
        let trimmed = cleaned.trim_start();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = cleaned.len() - trimmed.len();
        lines.push((indent, trimmed));
    }
    if lines.is_empty() {
        return "{}".to_string();
    }
    let mut idx = 0usize;
    let val = parse_yaml_block(&lines, &mut idx, 0);
    let mut out = String::new();
    dyn_to_json(&val, &mut out);
    out
}

fn write_yaml(v: &DynVal, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        DynVal::Null => out.push_str("null"),
        DynVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        DynVal::Int(n) => {
            use std::fmt::Write as _;
            let _ = write!(out, "{n}");
        }
        DynVal::Float(f) => {
            use std::fmt::Write as _;
            let _ = write!(out, "{f}");
        }
        DynVal::Str(s) => {
            let needs_quote = s.is_empty()
                || s.contains(':')
                || s.contains('#')
                || s.contains('\n')
                || matches!(s.as_str(), "true" | "false" | "null" | "~")
                || s.parse::<f64>().is_ok();
            if needs_quote {
                out.push('"');
                crate::http_data_core::json_escape_append(s, out);
                out.push('"');
            } else {
                out.push_str(s);
            }
        }
        DynVal::Arr(xs) => {
            if xs.is_empty() {
                out.push_str("[]");
                return;
            }
            for (i, item) in xs.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str("- ");
                match item {
                    DynVal::Obj(_) | DynVal::Arr(_) => {
                        out.push('\n');
                        write_yaml(item, indent + 2, out);
                    }
                    _ => write_yaml(item, indent + 2, out),
                }
            }
        }
        DynVal::Obj(pairs) => {
            if pairs.is_empty() {
                out.push_str("{}");
                return;
            }
            for (i, (k, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str(k);
                match val {
                    DynVal::Obj(p) if !p.is_empty() => {
                        out.push_str(":\n");
                        write_yaml(val, indent + 2, out);
                    }
                    DynVal::Arr(a) if !a.is_empty() => {
                        out.push_str(":\n");
                        write_yaml(val, indent + 2, out);
                    }
                    _ => {
                        out.push_str(": ");
                        write_yaml(val, indent + 2, out);
                    }
                }
            }
        }
    }
}

#[must_use]
pub fn json_to_yaml(json: &str) -> String {
    let Ok(val) = parse_json_val(json) else {
        return String::new();
    };
    let mut out = String::new();
    write_yaml(&val, 0, &mut out);
    out
}

#[must_use]
pub fn yaml_get(yaml: &str, dotted_path: &str) -> String {
    let json = yaml_to_json(yaml);
    let Ok(mut cur) = parse_json_val(&json) else {
        return String::new();
    };
    for seg in dotted_path.split('.').filter(|s| !s.is_empty()) {
        match cur {
            DynVal::Obj(pairs) => {
                if let Some((_, v)) = pairs.into_iter().find(|(k, _)| k == seg) {
                    cur = v;
                } else {
                    return String::new();
                }
            }
            DynVal::Arr(xs) => {
                if let Ok(idx) = seg.parse::<usize>()
                    && idx < xs.len()
                {
                    cur = xs.into_iter().nth(idx).unwrap_or(DynVal::Null);
                } else {
                    return String::new();
                }
            }
            _ => return String::new(),
        }
    }
    match cur {
        DynVal::Str(s) => s,
        DynVal::Null => String::new(),
        other => {
            let mut s = String::new();
            dyn_to_json(&other, &mut s);
            s
        }
    }
}

// ============================================================================
// 7. RFC 8949 CBOR Encode/Decode (`std::cbor`)
// ============================================================================

fn cbor_write_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_encode_val(v: &DynVal, out: &mut Vec<u8>) {
    match v {
        DynVal::Null => out.push(0xf6),
        DynVal::Bool(false) => out.push(0xf4),
        DynVal::Bool(true) => out.push(0xf5),
        DynVal::Int(n) => {
            if *n >= 0 {
                cbor_write_head(out, 0, *n as u64);
            } else {
                cbor_write_head(out, 1, (-1i128 - i128::from(*n)) as u64);
            }
        }
        DynVal::Float(f) => {
            out.push(0xfb);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        DynVal::Str(s) => {
            cbor_write_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        DynVal::Arr(xs) => {
            cbor_write_head(out, 4, xs.len() as u64);
            for x in xs {
                cbor_encode_val(x, out);
            }
        }
        DynVal::Obj(pairs) => {
            cbor_write_head(out, 5, pairs.len() as u64);
            for (k, val) in pairs {
                cbor_write_head(out, 3, k.len() as u64);
                out.extend_from_slice(k.as_bytes());
                cbor_encode_val(val, out);
            }
        }
    }
}

fn cbor_read_arg(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64, String> {
    if ai < 24 {
        Ok(u64::from(ai))
    } else if ai == 24 && *pos < data.len() {
        let v = u64::from(data[*pos]);
        *pos += 1;
        Ok(v)
    } else if ai == 25 && *pos + 2 <= data.len() {
        let v = u64::from(u16::from_be_bytes([data[*pos], data[*pos + 1]]));
        *pos += 2;
        Ok(v)
    } else if ai == 26 && *pos + 4 <= data.len() {
        let v = u64::from(u32::from_be_bytes([
            data[*pos],
            data[*pos + 1],
            data[*pos + 2],
            data[*pos + 3],
        ]));
        *pos += 4;
        Ok(v)
    } else if ai == 27 && *pos + 8 <= data.len() {
        let v = u64::from_be_bytes([
            data[*pos],
            data[*pos + 1],
            data[*pos + 2],
            data[*pos + 3],
            data[*pos + 4],
            data[*pos + 5],
            data[*pos + 6],
            data[*pos + 7],
        ]);
        *pos += 8;
        Ok(v)
    } else {
        Err("truncated CBOR integer".to_string())
    }
}

fn cbor_decode_val(data: &[u8], pos: &mut usize) -> Result<DynVal, String> {
    if *pos >= data.len() {
        return Err("unexpected EOF in CBOR".to_string());
    }
    let b = data[*pos];
    *pos += 1;
    let major = b >> 5;
    let ai = b & 0x1f;
    match major {
        0 => Ok(DynVal::Int(cbor_read_arg(data, pos, ai)? as i64)),
        1 => {
            let n = cbor_read_arg(data, pos, ai)? as i128;
            Ok(DynVal::Int((-1i128 - n) as i64))
        }
        2 | 3 => {
            let len = cbor_read_arg(data, pos, ai)? as usize;
            if *pos + len > data.len() {
                return Err("truncated CBOR string".to_string());
            }
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(DynVal::Str(s))
        }
        4 => {
            let len = cbor_read_arg(data, pos, ai)? as usize;
            let mut xs = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                xs.push(cbor_decode_val(data, pos)?);
            }
            Ok(DynVal::Arr(xs))
        }
        5 => {
            let len = cbor_read_arg(data, pos, ai)? as usize;
            let mut pairs = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                let k = match cbor_decode_val(data, pos)? {
                    DynVal::Str(s) => s,
                    other => {
                        let mut ks = String::new();
                        dyn_to_json(&other, &mut ks);
                        ks
                    }
                };
                let v = cbor_decode_val(data, pos)?;
                pairs.push((k, v));
            }
            Ok(DynVal::Obj(pairs))
        }
        6 => {
            let _tag = cbor_read_arg(data, pos, ai)?;
            cbor_decode_val(data, pos)
        }
        7 => match ai {
            20 => Ok(DynVal::Bool(false)),
            21 => Ok(DynVal::Bool(true)),
            22 | 23 => Ok(DynVal::Null),
            26 if *pos + 4 <= data.len() => {
                let bits = u32::from_be_bytes([
                    data[*pos],
                    data[*pos + 1],
                    data[*pos + 2],
                    data[*pos + 3],
                ]);
                *pos += 4;
                Ok(DynVal::Float(f64::from(f32::from_bits(bits))))
            }
            27 if *pos + 8 <= data.len() => {
                let bits = u64::from_be_bytes([
                    data[*pos],
                    data[*pos + 1],
                    data[*pos + 2],
                    data[*pos + 3],
                    data[*pos + 4],
                    data[*pos + 5],
                    data[*pos + 6],
                    data[*pos + 7],
                ]);
                *pos += 8;
                Ok(DynVal::Float(f64::from_bits(bits)))
            }
            _ => Err("unsupported CBOR simple value".to_string()),
        },
        _ => Err("invalid CBOR major type".to_string()),
    }
}

#[must_use]
pub fn cbor_encode_json(json: &str) -> Vec<u8> {
    let Ok(v) = parse_json_val(json) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(json.len());
    cbor_encode_val(&v, &mut out);
    out
}

#[must_use]
pub fn cbor_decode_json(data: &[u8]) -> String {
    let mut pos = 0usize;
    let Ok(v) = cbor_decode_val(data, &mut pos) else {
        return String::new();
    };
    let mut out = String::new();
    dyn_to_json(&v, &mut out);
    out
}

// ============================================================================
// 8. MessagePack Encode/Decode (`std::msgpack`)
// ============================================================================

fn mp_encode_val(v: &DynVal, out: &mut Vec<u8>) {
    match v {
        DynVal::Null => out.push(0xc0),
        DynVal::Bool(false) => out.push(0xc2),
        DynVal::Bool(true) => out.push(0xc3),
        DynVal::Int(n) => {
            if *n >= 0 && *n <= 127 {
                out.push(*n as u8);
            } else if *n >= -32 && *n < 0 {
                out.push(*n as i8 as u8);
            } else if *n >= i64::from(i8::MIN) && *n <= i64::from(i8::MAX) {
                out.push(0xd0);
                out.push(*n as i8 as u8);
            } else if *n >= i64::from(i16::MIN) && *n <= i64::from(i16::MAX) {
                out.push(0xd1);
                out.extend_from_slice(&(*n as i16).to_be_bytes());
            } else if *n >= i64::from(i32::MIN) && *n <= i64::from(i32::MAX) {
                out.push(0xd2);
                out.extend_from_slice(&(*n as i32).to_be_bytes());
            } else {
                out.push(0xd3);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        DynVal::Float(f) => {
            out.push(0xcb);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        DynVal::Str(s) => {
            let len = s.len();
            if len <= 31 {
                out.push(0xa0 | (len as u8));
            } else if len <= 255 {
                out.push(0xd9);
                out.push(len as u8);
            } else if len <= 65535 {
                out.push(0xda);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0xdb);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
            out.extend_from_slice(s.as_bytes());
        }
        DynVal::Arr(xs) => {
            let len = xs.len();
            if len <= 15 {
                out.push(0x90 | (len as u8));
            } else if len <= 65535 {
                out.push(0xdc);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0xdd);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
            for x in xs {
                mp_encode_val(x, out);
            }
        }
        DynVal::Obj(pairs) => {
            let len = pairs.len();
            if len <= 15 {
                out.push(0x80 | (len as u8));
            } else if len <= 65535 {
                out.push(0xde);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0xdf);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
            for (k, val) in pairs {
                mp_encode_val(&DynVal::Str(k.clone()), out);
                mp_encode_val(val, out);
            }
        }
    }
}

fn mp_decode_val(data: &[u8], pos: &mut usize) -> Result<DynVal, String> {
    if *pos >= data.len() {
        return Err("EOF in msgpack".to_string());
    }
    let tag = data[*pos];
    *pos += 1;
    match tag {
        0x00..=0x7f => Ok(DynVal::Int(i64::from(tag))),
        0xe0..=0xff => Ok(DynVal::Int(i64::from(tag as i8))),
        0xc0 => Ok(DynVal::Null),
        0xc2 => Ok(DynVal::Bool(false)),
        0xc3 => Ok(DynVal::Bool(true)),
        0xca if *pos + 4 <= data.len() => {
            let bits =
                u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
            *pos += 4;
            Ok(DynVal::Float(f64::from(f32::from_bits(bits))))
        }
        0xcb if *pos + 8 <= data.len() => {
            let bits = u64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            Ok(DynVal::Float(f64::from_bits(bits)))
        }
        0xcc if *pos < data.len() => {
            let v = i64::from(data[*pos]);
            *pos += 1;
            Ok(DynVal::Int(v))
        }
        0xcd if *pos + 2 <= data.len() => {
            let v = i64::from(u16::from_be_bytes([data[*pos], data[*pos + 1]]));
            *pos += 2;
            Ok(DynVal::Int(v))
        }
        0xce if *pos + 4 <= data.len() => {
            let v = i64::from(u32::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
            ]));
            *pos += 4;
            Ok(DynVal::Int(v))
        }
        0xcf if *pos + 8 <= data.len() => {
            let v = u64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            Ok(DynVal::Int(v as i64))
        }
        0xd0 if *pos < data.len() => {
            let v = i64::from(data[*pos] as i8);
            *pos += 1;
            Ok(DynVal::Int(v))
        }
        0xd1 if *pos + 2 <= data.len() => {
            let v = i64::from(i16::from_be_bytes([data[*pos], data[*pos + 1]]));
            *pos += 2;
            Ok(DynVal::Int(v))
        }
        0xd2 if *pos + 4 <= data.len() => {
            let v = i64::from(i32::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
            ]));
            *pos += 4;
            Ok(DynVal::Int(v))
        }
        0xd3 if *pos + 8 <= data.len() => {
            let v = i64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            Ok(DynVal::Int(v))
        }
        0xa0..=0xbf => {
            let len = usize::from(tag & 0x1f);
            if *pos + len > data.len() {
                return Err("truncated fixstr".to_string());
            }
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(DynVal::Str(s))
        }
        0xd9 | 0xc4 if *pos < data.len() => {
            let len = usize::from(data[*pos]);
            *pos += 1;
            if *pos + len > data.len() {
                return Err("truncated str8".to_string());
            }
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(DynVal::Str(s))
        }
        0xda | 0xc5 if *pos + 2 <= data.len() => {
            let len = usize::from(u16::from_be_bytes([data[*pos], data[*pos + 1]]));
            *pos += 2;
            if *pos + len > data.len() {
                return Err("truncated str16".to_string());
            }
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(DynVal::Str(s))
        }
        0xdb | 0xc6 if *pos + 4 <= data.len() => {
            let len =
                u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                    as usize;
            *pos += 4;
            if *pos + len > data.len() {
                return Err("truncated str32".to_string());
            }
            let s = String::from_utf8_lossy(&data[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(DynVal::Str(s))
        }
        0x90..=0x9f => {
            let len = usize::from(tag & 0x0f);
            let mut xs = Vec::with_capacity(len);
            for _ in 0..len {
                xs.push(mp_decode_val(data, pos)?);
            }
            Ok(DynVal::Arr(xs))
        }
        0xdc if *pos + 2 <= data.len() => {
            let len = usize::from(u16::from_be_bytes([data[*pos], data[*pos + 1]]));
            *pos += 2;
            let mut xs = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                xs.push(mp_decode_val(data, pos)?);
            }
            Ok(DynVal::Arr(xs))
        }
        0xdd if *pos + 4 <= data.len() => {
            let len =
                u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                    as usize;
            *pos += 4;
            let mut xs = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                xs.push(mp_decode_val(data, pos)?);
            }
            Ok(DynVal::Arr(xs))
        }
        0x80..=0x8f => {
            let len = usize::from(tag & 0x0f);
            let mut pairs = Vec::with_capacity(len);
            for _ in 0..len {
                let k = match mp_decode_val(data, pos)? {
                    DynVal::Str(s) => s,
                    other => {
                        let mut ks = String::new();
                        dyn_to_json(&other, &mut ks);
                        ks
                    }
                };
                pairs.push((k, mp_decode_val(data, pos)?));
            }
            Ok(DynVal::Obj(pairs))
        }
        0xde if *pos + 2 <= data.len() => {
            let len = usize::from(u16::from_be_bytes([data[*pos], data[*pos + 1]]));
            *pos += 2;
            let mut pairs = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                let k = match mp_decode_val(data, pos)? {
                    DynVal::Str(s) => s,
                    other => {
                        let mut ks = String::new();
                        dyn_to_json(&other, &mut ks);
                        ks
                    }
                };
                pairs.push((k, mp_decode_val(data, pos)?));
            }
            Ok(DynVal::Obj(pairs))
        }
        0xdf if *pos + 4 <= data.len() => {
            let len =
                u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                    as usize;
            *pos += 4;
            let mut pairs = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                let k = match mp_decode_val(data, pos)? {
                    DynVal::Str(s) => s,
                    other => {
                        let mut ks = String::new();
                        dyn_to_json(&other, &mut ks);
                        ks
                    }
                };
                pairs.push((k, mp_decode_val(data, pos)?));
            }
            Ok(DynVal::Obj(pairs))
        }
        _ => Err("unsupported msgpack tag".to_string()),
    }
}

#[must_use]
pub fn msgpack_encode_json(json: &str) -> Vec<u8> {
    let Ok(v) = parse_json_val(json) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(json.len());
    mp_encode_val(&v, &mut out);
    out
}

#[must_use]
pub fn msgpack_decode_json(data: &[u8]) -> String {
    let mut pos = 0usize;
    let Ok(v) = mp_decode_val(data, &mut pos) else {
        return String::new();
    };
    let mut out = String::new();
    dyn_to_json(&v, &mut out);
    out
}

// ============================================================================
// 9. Markdown -> HTML Renderer (`std::md`)
// ============================================================================

fn render_md_inline(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i] == '`'
            && let Some(end) = (i + 1..n).find(|&j| chars[j] == '`')
        {
            let code: String = chars[i + 1..end].iter().collect();
            out.push_str("<code>");
            out.push_str(&xml_escape(&code));
            out.push_str("</code>");
            i = end + 1;
            continue;
        }
        if i + 1 < n
            && chars[i] == '*'
            && chars[i + 1] == '*'
            && let Some(end) =
                (i + 2..n.saturating_sub(1)).find(|&j| chars[j] == '*' && chars[j + 1] == '*')
        {
            let inner: String = chars[i + 2..end].iter().collect();
            out.push_str("<strong>");
            out.push_str(&render_md_inline(&inner));
            out.push_str("</strong>");
            i = end + 2;
            continue;
        }
        if chars[i] == '*'
            && let Some(end) = (i + 1..n).find(|&j| chars[j] == '*')
        {
            let inner: String = chars[i + 1..end].iter().collect();
            out.push_str("<em>");
            out.push_str(&render_md_inline(&inner));
            out.push_str("</em>");
            i = end + 1;
            continue;
        }
        if chars[i] == '['
            && let Some(mid) = (i + 1..n).find(|&j| chars[j] == ']')
            && mid + 1 < n
            && chars[mid + 1] == '('
            && let Some(end) = (mid + 2..n).find(|&j| chars[j] == ')')
        {
            let label: String = chars[i + 1..mid].iter().collect();
            let url: String = chars[mid + 2..end].iter().collect();
            out.push_str("<a href=\"");
            out.push_str(&xml_escape(&url));
            out.push_str("\">");
            out.push_str(&render_md_inline(&label));
            out.push_str("</a>");
            i = end + 1;
            continue;
        }
        match chars[i] {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

#[must_use]
pub fn md_to_html(md: &str) -> String {
    let mut out = String::with_capacity(md.len() + 64);
    let mut in_code = false;
    let mut in_ul = false;
    let mut in_ol = false;
    let mut para = String::new();

    let flush_para = |p: &mut String, o: &mut String| {
        if !p.is_empty() {
            o.push_str("<p>");
            o.push_str(&render_md_inline(p.trim()));
            o.push_str("</p>\n");
            p.clear();
        }
    };
    let close_lists = |ul: &mut bool, ol: &mut bool, o: &mut String| {
        if *ul {
            o.push_str("</ul>\n");
            *ul = false;
        }
        if *ol {
            o.push_str("</ol>\n");
            *ol = false;
        }
    };

    for line in md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            if in_code {
                out.push_str("</code></pre>\n");
                in_code = false;
            } else {
                let lang = trimmed.trim_start_matches('`').trim();
                if lang.is_empty() {
                    out.push_str("<pre><code>");
                } else {
                    out.push_str("<pre><code class=\"language-");
                    out.push_str(&xml_escape(lang));
                    out.push_str("\">");
                }
                in_code = true;
            }
            continue;
        }
        if in_code {
            out.push_str(&xml_escape(line));
            out.push('\n');
            continue;
        }
        if trimmed.is_empty() {
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            continue;
        }
        if trimmed == "---" || trimmed == "***" {
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            out.push_str("<hr/>\n");
            continue;
        }
        if trimmed.starts_with('#') {
            let level = trimmed.bytes().take_while(|&b| b == b'#').count().min(6);
            let rest = trimmed[level..].trim();
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            use std::fmt::Write as _;
            let _ = writeln!(out, "<h{level}>{}</h{level}>", render_md_inline(rest));
            continue;
        }
        if let Some(q) = trimmed.strip_prefix("> ") {
            flush_para(&mut para, &mut out);
            close_lists(&mut in_ul, &mut in_ol, &mut out);
            out.push_str("<blockquote>");
            out.push_str(&render_md_inline(q));
            out.push_str("</blockquote>\n");
            continue;
        }
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_para(&mut para, &mut out);
            if in_ol {
                out.push_str("</ol>\n");
                in_ol = false;
            }
            if !in_ul {
                out.push_str("<ul>\n");
                in_ul = true;
            }
            out.push_str("<li>");
            out.push_str(&render_md_inline(item));
            out.push_str("</li>\n");
            continue;
        }
        if let Some(dot_idx) = trimmed.find(". ")
            && dot_idx > 0
            && trimmed[..dot_idx].bytes().all(|b| b.is_ascii_digit())
        {
            flush_para(&mut para, &mut out);
            if in_ul {
                out.push_str("</ul>\n");
                in_ul = false;
            }
            if !in_ol {
                out.push_str("<ol>\n");
                in_ol = true;
            }
            out.push_str("<li>");
            out.push_str(&render_md_inline(&trimmed[dot_idx + 2..]));
            out.push_str("</li>\n");
            continue;
        }
        close_lists(&mut in_ul, &mut in_ol, &mut out);
        if !para.is_empty() {
            para.push(' ');
        }
        para.push_str(trimmed);
    }
    if in_code {
        out.push_str("</code></pre>\n");
    }
    flush_para(&mut para, &mut out);
    close_lists(&mut in_ul, &mut in_ol, &mut out);
    out
}

// ============================================================================
// 10. LZ4 Fast Block Compression (`std::lz4`) — 4-byte LE uncompressed len prefix
// ============================================================================

#[must_use]
pub fn lz4_compress(input: &[u8]) -> Vec<u8> {
    let n = input.len();
    let mut out = Vec::with_capacity(4 + n + (n / 255) + 16);
    out.extend_from_slice(&(n as u32).to_le_bytes());
    if n == 0 {
        return out;
    }

    const HASH_LOG: usize = 13;
    let mut table = [0u32; 1 << HASH_LOG];
    let mut ip = 0usize;
    let mut anchor = 0usize;
    let mflimit = n.saturating_sub(12);
    let matchlimit = n.saturating_sub(5);

    while ip < mflimit {
        let v = u32::from_le_bytes([input[ip], input[ip + 1], input[ip + 2], input[ip + 3]]);
        let h = ((v.wrapping_mul(2654435761u32)) >> (32 - HASH_LOG)) as usize;
        let ref_pos = table[h] as usize;
        table[h] = ip as u32;
        if ip > ref_pos
            && ip - ref_pos <= 65535
            && u32::from_le_bytes([
                input[ref_pos],
                input[ref_pos + 1],
                input[ref_pos + 2],
                input[ref_pos + 3],
            ]) == v
        {
            let max_m = matchlimit - (ip + 4);
            let mlen = 4 + match_len_fast(input, ref_pos + 4, ip + 4, max_m);
            let lit_len = ip - anchor;
            let tok_lit = lit_len.min(15) as u8;
            let tok_mat = (mlen - 4).min(15) as u8;
            out.push((tok_lit << 4) | tok_mat);
            if lit_len >= 15 {
                let mut rem = lit_len - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }
            out.extend_from_slice(&input[anchor..ip]);
            let offset = (ip - ref_pos) as u16;
            out.extend_from_slice(&offset.to_le_bytes());
            if mlen - 4 >= 15 {
                let mut rem = mlen - 4 - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }
            ip += mlen;
            anchor = ip;
        } else {
            ip += 1 + ((ip - anchor) >> 6);
        }
    }

    // Final literals
    let lit_len = n - anchor;
    let tok_lit = lit_len.min(15) as u8;
    out.push(tok_lit << 4);
    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(&input[anchor..n]);
    out
}

#[must_use]
pub fn lz4_decompress(data: &[u8]) -> Vec<u8> {
    if data.len() < 4 {
        return Vec::new();
    }
    let expected = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if expected == 0 || expected > 256 * 1024 * 1024 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(expected);
    let mut ip = 4usize;
    while ip < data.len() {
        let tok = data[ip];
        ip += 1;
        let mut lit_len = usize::from(tok >> 4);
        if lit_len == 15 {
            while ip < data.len() {
                let b = data[ip];
                ip += 1;
                lit_len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        if ip + lit_len > data.len() {
            return Vec::new();
        }
        out.extend_from_slice(&data[ip..ip + lit_len]);
        ip += lit_len;
        if ip >= data.len() {
            break;
        }
        if ip + 2 > data.len() {
            return Vec::new();
        }
        let offset = usize::from(u16::from_le_bytes([data[ip], data[ip + 1]]));
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Vec::new();
        }
        let mut mlen = usize::from(tok & 0x0f) + 4;
        if (tok & 0x0f) == 15 {
            while ip < data.len() {
                let b = data[ip];
                ip += 1;
                mlen += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        for _ in 0..mlen {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    out
}

// ============================================================================
// 11. PKZIP Archive Writer & Reader (`std::zip`)
// ============================================================================

struct ZipBuilder {
    entries: Vec<(String, Vec<u8>)>,
}

static ZIPS: OnceLock<Mutex<BTreeMap<i64, ZipBuilder>>> = OnceLock::new();

fn zips() -> &'static Mutex<BTreeMap<i64, ZipBuilder>> {
    ZIPS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn zip_new() -> i64 {
    let id = next_handle();
    if let Ok(mut tbl) = zips().lock() {
        tbl.insert(
            id,
            ZipBuilder {
                entries: Vec::new(),
            },
        );
    }
    id
}

pub fn zip_add_bytes(id: i64, name: &str, data: Vec<u8>) -> i64 {
    if let Ok(mut tbl) = zips().lock()
        && let Some(zb) = tbl.get_mut(&id)
    {
        zb.entries.push((name.to_string(), data));
        return zb.entries.len() as i64;
    }
    -1
}

fn is_precompressed_zip_name(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "lz4"
            | "gz"
            | "zst"
            | "zip"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "br"
            | "xz"
            | "mp3"
            | "mp4"
            | "ogg"
            | "flac"
    )
}

pub fn zip_finish(id: i64) -> Vec<u8> {
    let entries = {
        let Ok(mut tbl) = zips().lock() else {
            return Vec::new();
        };
        let Some(zb) = tbl.remove(&id) else {
            return Vec::new();
        };
        zb.entries
    };
    let total_raw: usize = entries.iter().map(|(_, d)| d.len()).sum();
    let mut out = Vec::with_capacity(total_raw + entries.len() * 128 + 128);
    let mut central = Vec::with_capacity(entries.len() * 96);
    for (name, data) in &entries {
        let crc = crc32_ieee(data);
        let deflated = if data.len() < 32 || is_precompressed_zip_name(name) {
            Vec::new()
        } else {
            deflate_raw(data)
        };
        let (method, payload): (u16, &[u8]) = if !deflated.is_empty() && deflated.len() < data.len()
        {
            (8, &deflated)
        } else {
            (0, data)
        };
        let local_off = out.len() as u32;
        let name_b = name.as_bytes();
        // Local File Header (PK\x03\x04)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(payload);

        // Central Directory Header (PK\x01\x02)
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let cd_off = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    // End of Central Directory (PK\x05\x06)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn parse_zip_entries(data: &[u8]) -> Vec<(String, u16, usize, usize)> {
    // Find EOCD (PK\x05\x06) scanning backwards
    let mut eocd = None;
    let min_pos = data.len().saturating_sub(65557);
    if data.len() >= 22 {
        for p in (min_pos..=data.len() - 22).rev() {
            if &data[p..p + 4] == b"PK\x05\x06" {
                eocd = Some(p);
                break;
            }
        }
    }
    let Some(ep) = eocd else {
        return Vec::new();
    };
    let count = usize::from(u16::from_le_bytes([data[ep + 10], data[ep + 11]]));
    let mut pos =
        u32::from_le_bytes([data[ep + 16], data[ep + 17], data[ep + 18], data[ep + 19]]) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as usize;
        let name_len = usize::from(u16::from_le_bytes([data[pos + 28], data[pos + 29]]));
        let extra_len = usize::from(u16::from_le_bytes([data[pos + 30], data[pos + 31]]));
        let comment_len = usize::from(u16::from_le_bytes([data[pos + 32], data[pos + 33]]));
        let local_off = u32::from_le_bytes([
            data[pos + 42],
            data[pos + 43],
            data[pos + 44],
            data[pos + 45],
        ]) as usize;
        if pos + 46 + name_len > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]).into_owned();
        if local_off + 30 <= data.len() && &data[local_off..local_off + 4] == b"PK\x03\x04" {
            let l_nlen = usize::from(u16::from_le_bytes([
                data[local_off + 26],
                data[local_off + 27],
            ]));
            let l_elen = usize::from(u16::from_le_bytes([
                data[local_off + 28],
                data[local_off + 29],
            ]));
            let data_off = local_off + 30 + l_nlen + l_elen;
            if data_off + comp_size <= data.len() {
                out.push((name, method, data_off, comp_size));
            }
        }
        pos += 46 + name_len + extra_len + comment_len;
    }
    out
}

#[must_use]
pub fn zip_list_json(data: &[u8]) -> String {
    let entries = parse_zip_entries(data);
    let mut out = String::from("[");
    for (i, (name, _, _, _)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        crate::http_data_core::json_escape_append(name, &mut out);
        out.push('"');
    }
    out.push(']');
    out
}

#[must_use]
pub fn zip_read_bytes(data: &[u8], target: &str) -> Vec<u8> {
    for (name, method, off, clen) in parse_zip_entries(data) {
        if name == target {
            let slice = &data[off..off + clen];
            return match method {
                0 => slice.to_vec(),
                8 => inflate_raw(slice).unwrap_or_default(),
                _ => Vec::new(),
            };
        }
    }
    Vec::new()
}

// ============================================================================
// 12. Pure-Rust `.git` Repository Inspector (`std::git`)
// ============================================================================

#[must_use]
pub fn git_is_repo(dir: &str) -> i64 {
    let git_dir = Path::new(dir).join(".git");
    i64::from(git_dir.exists())
}

#[must_use]
pub fn git_head_branch(dir: &str) -> String {
    let head_path = Path::new(dir).join(".git").join("HEAD");
    let Ok(text) = fs::read_to_string(head_path) else {
        return String::new();
    };
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("ref: refs/heads/") {
        rest.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("ref: ") {
        rest.to_string()
    } else {
        "HEAD".to_string()
    }
}

#[must_use]
pub fn git_head_commit(dir: &str) -> String {
    let git_dir = Path::new(dir).join(".git");
    let Ok(text) = fs::read_to_string(git_dir.join("HEAD")) else {
        return String::new();
    };
    let trimmed = text.trim();
    if let Some(ref_name) = trimmed.strip_prefix("ref: ") {
        if let Ok(hash) = fs::read_to_string(git_dir.join(ref_name)) {
            return hash.trim().to_string();
        }
        // Fallback: check `.git/packed-refs`
        if let Ok(packed) = fs::read_to_string(git_dir.join("packed-refs")) {
            for line in packed.lines() {
                let l = line.trim();
                if l.starts_with('#') || l.starts_with('^') {
                    continue;
                }
                if let Some((hash, r)) = l.split_once(' ')
                    && r.trim() == ref_name
                {
                    return hash.trim().to_string();
                }
            }
        }
        String::new()
    } else {
        trimmed.to_string()
    }
}

#[must_use]
pub fn git_blob_hash(data: &[u8]) -> String {
    let header = format!("blob {}\0", data.len());
    let mut full = Vec::with_capacity(header.len() + data.len());
    full.extend_from_slice(header.as_bytes());
    full.extend_from_slice(data);
    let digest = crate::posix_sys::sha1_digest_20(&full);
    let mut hex = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_bmp_ppm_roundtrip() {
        let im = img_new(32, 24);
        assert_eq!(img_width(im), 32);
        assert_eq!(img_height(im), 24);
        assert_eq!(img_fill(im, 0x1020_30ff), 0);
        assert_eq!(img_fill_rect(im, 4, 4, 12, 10, 0xff80_00ff), 0);
        assert_eq!(img_fill_circle(im, 20, 12, 6, 0x00cc_88ff), 0);
        let png = img_encode_png(im);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let decoded = img_decode_png(&png);
        assert!(decoded > 0);
        assert_eq!(img_width(decoded), 32);
        assert_eq!(img_height(decoded), 24);
        assert_eq!(img_get_pixel(decoded, 0, 0), 0x1020_30ff);
        assert_eq!(img_get_pixel(decoded, 6, 6), 0xff80_00ff);
        let bmp = img_encode_bmp(im);
        assert!(bmp.starts_with(b"BM"));
        let ppm = img_encode_ppm(im);
        assert!(ppm.starts_with(b"P6\n32 24\n255\n"));
        let resized = img_resize(im, 16, 12);
        assert_eq!(img_width(resized), 16);
        img_free(resized);
        img_free(decoded);
        img_free(im);
    }

    #[test]
    fn audio_wav_roundtrip() {
        let a = audio_new(44100, 1);
        assert_eq!(audio_gen_sine(a, 440, 100, 800), 4410);
        assert_eq!(audio_apply_adsr(a, 10, 10, 700, 20), 0);
        assert!(audio_peak(a) > 10_000);
        let wav = audio_encode_wav(a);
        assert!(wav.starts_with(b"RIFF"));
        let dec = audio_decode_wav(&wav);
        assert!(dec > 0);
        assert_eq!(audio_sample_rate(dec), 44100);
        assert_eq!(audio_len(dec), 4410);
        audio_free(dec);
        audio_free(a);
    }

    #[test]
    fn formats_yaml_cbor_msgpack_lz4_zip_md_git() {
        let y = "app:\n  name: tektite\n  port: 8080\n  tags:\n    - fast\n    - safe\n";
        let j = yaml_to_json(y);
        assert!(j.contains("\"name\":\"tektite\""));
        assert_eq!(yaml_get(y, "app.port"), "8080");
        assert_eq!(yaml_get(y, "app.tags.1"), "safe");
        let y2 = json_to_yaml(&j);
        assert!(y2.contains("name: tektite"));

        let cbor = cbor_encode_json(&j);
        assert_eq!(cbor_decode_json(&cbor), j);

        let mp = msgpack_encode_json(&j);
        assert_eq!(msgpack_decode_json(&mp), j);

        let raw = b"tektite-fast-lz4-block-compression-repeat-repeat-repeat-repeat-repeat!";
        let comp = lz4_compress(raw);
        assert!(comp.len() < raw.len());
        assert_eq!(lz4_decompress(&comp), raw);

        let z = zip_new();
        assert_eq!(
            zip_add_bytes(z, "hello.txt", b"hello tektite zip!".to_vec()),
            1
        );
        assert_eq!(zip_add_bytes(z, "data/a.txt", vec![b'A'; 512]), 2);
        let archive = zip_finish(z);
        assert!(archive.starts_with(b"PK\x03\x04"));
        assert!(zip_list_json(&archive).contains("hello.txt"));
        assert_eq!(zip_read_bytes(&archive, "hello.txt"), b"hello tektite zip!");
        assert_eq!(zip_read_bytes(&archive, "data/a.txt"), vec![b'A'; 512]);

        let html = md_to_html(
            "# Title\n\nHello **world** with `code` and [link](https://example.com).\n\n- one\n- two\n",
        );
        assert!(html.contains("<h1>Title</h1>"));
        assert!(html.contains("<strong>world</strong>"));
        assert!(html.contains("<code>code</code>"));
        assert!(html.contains("<li>two</li>"));

        // Git canonical empty-string blob SHA-1 = e69de29bb2d1d6434b8b29ae775ad8c2e48c5391
        assert_eq!(
            git_blob_hash(b""),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
    }
}
