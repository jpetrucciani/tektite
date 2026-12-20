//! Pure-Rust zero-dependency RFC 1951 DEFLATE (inflate + LZ77 deflate), RFC 1952 `gzip`/`gunzip`/`zcat`,
//! and POSIX ustar/PAX `tar` (`-c`, `-x`, `-t`, `-z`, `-f`, `-C`, `-v`, `--strip-components`).

#![cfg_attr(not(unix), allow(unused_variables))]

use crate::coreutils_core::stdout_buf;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

// ============================================================================
// 1. IEEE CRC-32 (ISO 3309 / gzip, reflected polynomial 0xEDB88320, slicing-by-8)
// ============================================================================

const fn make_ieee_crc_tables_8() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut b = 0;
        while b < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xedb8_8320;
            } else {
                c >>= 1;
            }
            b += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = t[k - 1][j];
            t[k][j] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            j += 1;
        }
        k += 1;
    }
    t
}

const IEEE_CRC8: [[u32; 256]; 8] = make_ieee_crc_tables_8();

#[must_use]
pub fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    let (chunks, rem) = data.as_chunks::<8>();
    for blk in chunks {
        let lo = crc ^ u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
        crc = IEEE_CRC8[7][(lo & 0xff) as usize]
            ^ IEEE_CRC8[6][((lo >> 8) & 0xff) as usize]
            ^ IEEE_CRC8[5][((lo >> 16) & 0xff) as usize]
            ^ IEEE_CRC8[4][(lo >> 24) as usize]
            ^ IEEE_CRC8[3][blk[4] as usize]
            ^ IEEE_CRC8[2][blk[5] as usize]
            ^ IEEE_CRC8[1][blk[6] as usize]
            ^ IEEE_CRC8[0][blk[7] as usize];
    }
    for &b in rem {
        crc = (crc >> 8) ^ IEEE_CRC8[0][((crc ^ u32::from(b)) & 0xff) as usize];
    }
    !crc
}

// ============================================================================
// 2. Pure-Rust RFC 1951 DEFLATE Inflate (Stored + Fixed + Dynamic Huffman)
// ============================================================================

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
    // Direct lookup table for codes up to 15 bits (fast O(1) decode!)
    // Entry: (symbol << 5) | bit_length; 0 means invalid
    fast: Vec<u16>,
    max_bits: u32,
}

impl HuffTable {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u32; 16];
        let mut max_bits = 0u32;
        for &l in lengths {
            if l > 15 {
                return Err("invalid huffman code length > 15".to_string());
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
            // Reverse `l` bits because DEFLATE codes are packed MSB-first into LSB-first stream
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
            return Err("invalid huffman symbol in deflate stream".to_string());
        }
        br.buf >>= len;
        br.bits -= len;
        Ok(entry >> 5)
    }
}

fn fixed_tables() -> Result<(HuffTable, HuffTable), String> {
    let mut lit = [0u8; 288];
    lit[..144].fill(8);
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    lit[280..288].fill(8);
    let dist = [5u8; 32];
    Ok((HuffTable::build(&lit)?, HuffTable::build(&dist)?))
}

fn max_decomp_bytes() -> usize {
    std::env::var("TEKBOX_MAX_DECOMP_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(512 * 1024 * 1024)
}

fn inflate_raw(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let max_out = max_decomp_bytes();
    let mut br = BitReader::new(data);
    let mut out = Vec::with_capacity(
        data.len()
            .saturating_mul(2)
            .clamp(256, max_out.min(16 * 1024 * 1024)),
    );
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_u16_le()?;
                let nlen = br.read_u16_le()?;
                if len != !nlen {
                    return Err("corrupt stored deflate block length".to_string());
                }
                let need = usize::from(len);
                let byte_pos = br.bytes_consumed();
                if byte_pos + need > data.len() {
                    return Err("truncated stored deflate block".to_string());
                }
                if out.len().saturating_add(need) > max_out {
                    return Err(format!(
                        "decompressed output exceeds safety limit ({max_out} bytes)"
                    ));
                }
                out.extend_from_slice(&data[byte_pos..byte_pos + need]);
                br.pos = byte_pos + need;
                br.buf = 0;
                br.bits = 0;
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    fixed_tables()?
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
                        HuffTable::build(&lens[hlit..])?,
                    )
                };

                loop {
                    let sym = lit_tbl.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(format!(
                                "decompressed output exceeds safety limit ({max_out} bytes)"
                            ));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = usize::from(sym - 257);
                        if li >= 29 {
                            return Err("invalid length symbol".to_string());
                        }
                        let length = usize::from(LEN_BASE[li])
                            + br.read_bits(u32::from(LEN_EXTRA[li]))? as usize;
                        if out.len().saturating_add(length) > max_out {
                            return Err(format!(
                                "decompressed output exceeds safety limit ({max_out} bytes)"
                            ));
                        }
                        let di = usize::from(dist_tbl.decode(&mut br)?);
                        if di >= 30 {
                            return Err("invalid distance symbol".to_string());
                        }
                        let dist = usize::from(DIST_BASE[di])
                            + br.read_bits(u32::from(DIST_EXTRA[di]))? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err("invalid back-reference distance".to_string());
                        }
                        let start = out.len() - dist;
                        if dist >= length {
                            out.extend_from_within(start..start + length);
                        } else {
                            out.reserve(length);
                            for k in 0..length {
                                let b = out[start + (k % dist)];
                                out.push(b);
                            }
                        }
                    }
                }
            }
            _ => return Err("invalid deflate block type 3".to_string()),
        }
        if bfinal != 0 {
            break;
        }
    }
    br.align_byte();
    Ok((out, br.bytes_consumed()))
}

// ============================================================================
// 3. Pure-Rust Fast LZ77 + Fixed-Huffman DEFLATE Deflate Encoder
// ============================================================================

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

    #[inline]
    fn write_bits(&mut self, val: u32, n: u32) {
        self.buf |= u64::from(val) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }

    #[inline]
    fn write_rev_bits(&mut self, val: u32, n: u32) {
        let mut rev = 0u32;
        for b in 0..n {
            if ((val >> b) & 1) != 0 {
                rev |= 1 << (n - 1 - b);
            }
        }
        self.write_bits(rev, n);
    }

    #[inline]
    fn write_fixed_lit(&mut self, sym: u32) {
        if sym <= 143 {
            self.write_rev_bits(0x30 + sym, 8);
        } else if sym <= 255 {
            self.write_rev_bits(0x190 + (sym - 144), 9);
        } else if sym <= 279 {
            self.write_rev_bits(sym - 256, 7);
        } else {
            self.write_rev_bits(0xC0 + (sym - 280), 8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.buf & 0xff) as u8);
        }
        self.out
    }
}

fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new(data.len() / 2 + 32);
    // Single final block with Fixed Huffman codes (btype = 1)
    bw.write_bits(1, 1); // BFINAL = 1
    bw.write_bits(1, 2); // BTYPE = 01 (Fixed Huffman)

    const HASH_BITS: usize = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut head = vec![u32::MAX; HASH_SIZE];
    let n = data.len();
    let mut i = 0usize;

    #[inline]
    fn hash3(d: &[u8], pos: usize) -> usize {
        let v = (u32::from(d[pos]) << 16) | (u32::from(d[pos + 1]) << 8) | u32::from(d[pos + 2]);
        ((v.wrapping_mul(0x1e35_a7bd)) >> (32 - HASH_BITS)) as usize
    }

    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= n {
            let h = hash3(data, i);
            let prev = head[h];
            head[h] = i as u32;
            if prev != u32::MAX {
                let p = prev as usize;
                let dist = i - p;
                if dist > 0 && dist <= 32768 {
                    let max_l = (n - i).min(258);
                    let mut mlen = 0usize;
                    while mlen < max_l && data[p + mlen] == data[i + mlen] {
                        mlen += 1;
                    }
                    if mlen >= 3 {
                        best_len = mlen;
                        best_dist = dist;
                    }
                }
            }
        }
        if best_len >= 3 {
            // Emit length code
            let l16 = best_len as u16;
            let li = LEN_BASE.partition_point(|&b| b <= l16).saturating_sub(1);
            bw.write_fixed_lit(257 + li as u32);
            let lextra = u32::from(LEN_EXTRA[li]);
            if lextra > 0 {
                bw.write_bits(u32::from(l16 - LEN_BASE[li]), lextra);
            }
            // Emit distance code (5-bit MSB-first)
            let d16 = best_dist as u16;
            let di = DIST_BASE.partition_point(|&b| b <= d16).saturating_sub(1);
            bw.write_rev_bits(di as u32, 5);
            let dextra = u32::from(DIST_EXTRA[di]);
            if dextra > 0 {
                bw.write_bits(u32::from(d16 - DIST_BASE[di]), dextra);
            }
            // Update hash table for skipped positions (up to 4 entries for speed)
            let end = (i + best_len).min(n.saturating_sub(2));
            let mut k = i + 1;
            let cap = (i + 4).min(end);
            while k < cap {
                head[hash3(data, k)] = k as u32;
                k += 1;
            }
            i += best_len;
        } else {
            bw.write_fixed_lit(u32::from(data[i]));
            i += 1;
        }
    }
    bw.write_fixed_lit(256); // End of block
    bw.finish()
}

// ============================================================================
// 4. RFC 1952 GZIP Framing (supports concatenated multi-member gzip streams!)
// ============================================================================

#[must_use]
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let deflated = deflate_raw(data);
    let mut out = Vec::with_capacity(18 + deflated.len());
    // RFC 1952 10-byte header
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    out.extend_from_slice(&deflated);
    let crc = ieee_crc32(data);
    let isize_val = data.len() as u32;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    if data.is_empty() {
        return Err("empty gzip stream".to_string());
    }
    while off < data.len() {
        if off + 18 > data.len() {
            return Err("truncated gzip header".to_string());
        }
        if data[off] != 0x1f || data[off + 1] != 0x8b || data[off + 2] != 0x08 {
            return Err("not in gzip format".to_string());
        }
        let flg = data[off + 3];
        off += 10;
        if (flg & 0x04) != 0 {
            if off + 2 > data.len() {
                return Err("truncated gzip FEXTRA".to_string());
            }
            let xlen = usize::from(u16::from_le_bytes([data[off], data[off + 1]]));
            off += 2 + xlen;
        }
        if (flg & 0x08) != 0 {
            while off < data.len() && data[off] != 0 {
                off += 1;
            }
            off += 1;
        }
        if (flg & 0x10) != 0 {
            while off < data.len() && data[off] != 0 {
                off += 1;
            }
            off += 1;
        }
        if (flg & 0x02) != 0 {
            off += 2;
        }
        if off > data.len() {
            return Err("truncated gzip header fields".to_string());
        }
        let (member, consumed) = inflate_raw(&data[off..])?;
        off += consumed;
        if off + 8 > data.len() {
            return Err("truncated gzip trailer".to_string());
        }
        let expected_crc =
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let expected_len =
            u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
        off += 8;
        let actual_crc = ieee_crc32(&member);
        if actual_crc != expected_crc {
            return Err(format!(
                "gzip CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        if (member.len() as u32) != expected_len {
            return Err("gzip ISIZE length mismatch".to_string());
        }
        if out.len().saturating_add(member.len()) > max_decomp_bytes() {
            return Err("decompressed gzip output exceeds safety limit".to_string());
        }
        out.extend_from_slice(&member);
    }
    Ok(out)
}

pub fn run_gzip(args: &[String], force_decomp: bool, force_stdout: bool) -> i64 {
    let mut decompress = force_decomp;
    let mut to_stdout = force_stdout;
    let mut keep = false;
    let mut force = false;
    let mut files = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            for ch in a[1..].chars() {
                match ch {
                    'd' => decompress = true,
                    'c' => to_stdout = true,
                    'k' => keep = true,
                    'f' => force = true,
                    '1'..='9' => {}
                    _ => {}
                }
            }
        } else if a == "--decompress" || a == "--uncompress" {
            decompress = true;
        } else if a == "--stdout" || a == "--to-stdout" {
            to_stdout = true;
        } else if a == "--keep" {
            keep = true;
        } else if a == "--force" {
            force = true;
        } else {
            files.push(a.clone());
        }
    }
    let _ = force;
    if files.is_empty() {
        files.push("-".to_string());
        to_stdout = true;
    }

    let mut rc = 0i64;
    for path in files {
        let raw = if path == "-" {
            let mut v = Vec::new();
            if io::stdin().lock().read_to_end(&mut v).is_err() {
                return 1;
            }
            v
        } else {
            match fs::read(&path) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "gzip: {path}: {e}");
                    rc = 1;
                    continue;
                }
            }
        };

        let result = if decompress {
            gzip_decompress(&raw)
        } else {
            Ok(gzip_compress(&raw))
        };
        let bytes = match result {
            Ok(b) => b,
            Err(e) => {
                let _ = writeln!(io::stderr(), "gzip: {path}: {e}");
                rc = 1;
                continue;
            }
        };

        if to_stdout || path == "-" {
            if let Ok(mut out) = stdout_buf().lock() {
                let _ = out.write_all(&bytes);
                let _ = out.flush();
            }
        } else {
            let dst = if decompress {
                path.strip_suffix(".gz")
                    .or_else(|| path.strip_suffix(".tgz"))
                    .unwrap_or(&path)
                    .to_string()
            } else {
                format!("{path}.gz")
            };
            if let Err(e) = fs::write(&dst, &bytes) {
                let _ = writeln!(io::stderr(), "gzip: cannot write {dst}: {e}");
                rc = 1;
                continue;
            }
            if !keep && dst != path {
                let _ = fs::remove_file(&path);
            }
        }
    }
    rc
}

// ============================================================================
// 5. POSIX USTAR / PAX `tar` (`-c`, `-x`, `-t`, `-z`, `-f`, `-C`, `-v`, `--strip-components`)
// ============================================================================

fn parse_octal(slice: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in slice {
        if b == 0 || b == b' ' {
            if val > 0 {
                break;
            }
            continue;
        }
        if (b'0'..=b'7').contains(&b) {
            val = (val << 3) | u64::from(b - b'0');
        }
    }
    val
}

fn cstr_from_field(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(width);
    let len = bytes.len() - start;
    dst.fill(b'0');
    dst[width - len..width].copy_from_slice(&bytes[start..]);
    dst[width] = 0;
}

fn build_tar_header(
    name: &str,
    mode: u32,
    size: u64,
    mtime: u64,
    typeflag: u8,
    linkname: &str,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let (prefix, short_name) = if name.len() <= 100 {
        ("", name)
    } else if let Some(slash) = name[..name.len().min(155)].rfind('/') {
        (&name[..slash], &name[slash + 1..])
    } else {
        ("", &name[..100])
    };
    let sn = short_name.as_bytes();
    hdr[..sn.len().min(100)].copy_from_slice(&sn[..sn.len().min(100)]);
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777));
    write_octal(&mut hdr[108..116], 0); // uid
    write_octal(&mut hdr[116..124], 0); // gid
    write_octal(&mut hdr[124..136], size);
    write_octal(&mut hdr[136..148], mtime);
    hdr[148..156].fill(b' '); // checksum placeholder
    hdr[156] = typeflag;
    let ln = linkname.as_bytes();
    hdr[157..157 + ln.len().min(100)].copy_from_slice(&ln[..ln.len().min(100)]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let pf = prefix.as_bytes();
    hdr[345..345 + pf.len().min(155)].copy_from_slice(&pf[..pf.len().min(155)]);

    let cksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    write_octal(&mut hdr[148..155], cksum);
    hdr[155] = b' ';
    hdr
}

fn append_tar_entry(
    base_dir: &Path,
    rel: &Path,
    verbose: bool,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let full = base_dir.join(rel);
    let meta = fs::symlink_metadata(&full)?;
    let name_raw = rel.to_string_lossy().replace('\\', "/");
    let clean_name = name_raw.trim_start_matches("./").trim_start_matches('/');
    if clean_name.is_empty() {
        if meta.file_type().is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&full)?
                .flatten()
                .map(|e| rel.join(e.file_name()))
                .collect();
            entries.sort();
            for e in entries {
                append_tar_entry(base_dir, &e, verbose, out)?;
            }
        }
        return Ok(());
    }
    #[cfg(unix)]
    let (mode, mtime) = {
        use std::os::unix::fs::MetadataExt;
        (meta.mode(), meta.mtime().max(0) as u64)
    };
    #[cfg(not(unix))]
    let (mode, mtime) = (0o644u32, 0u64);

    if meta.file_type().is_symlink() {
        let target = fs::read_link(&full)?.to_string_lossy().into_owned();
        if verbose {
            let _ = writeln!(io::stderr(), "{clean_name}");
        }
        let hdr = build_tar_header(clean_name, 0o777, 0, mtime, b'2', &target);
        out.extend_from_slice(&hdr);
    } else if meta.file_type().is_dir() {
        let dir_name = if clean_name.ends_with('/') {
            clean_name.to_string()
        } else {
            format!("{clean_name}/")
        };
        if verbose {
            let _ = writeln!(io::stderr(), "{dir_name}");
        }
        let hdr = build_tar_header(&dir_name, mode, 0, mtime, b'5', "");
        out.extend_from_slice(&hdr);
        let mut entries: Vec<PathBuf> = fs::read_dir(&full)?
            .flatten()
            .map(|e| rel.join(e.file_name()))
            .collect();
        entries.sort();
        for e in entries {
            append_tar_entry(base_dir, &e, verbose, out)?;
        }
    } else if meta.file_type().is_file() {
        let data = fs::read(&full)?;
        if verbose {
            let _ = writeln!(io::stderr(), "{clean_name}");
        }
        let hdr = build_tar_header(clean_name, mode, data.len() as u64, mtime, b'0', "");
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    Ok(())
}

fn sanitize_extract_path(raw: &str, strip_components: usize) -> Option<PathBuf> {
    let mut comps: Vec<&str> = Vec::new();
    for c in Path::new(raw).components() {
        if let Component::Normal(os) = c
            && let Some(s) = os.to_str()
            && !s.is_empty()
        {
            comps.push(s);
        }
    }
    if comps.len() <= strip_components {
        return None;
    }
    let mut pb = PathBuf::new();
    for s in &comps[strip_components..] {
        pb.push(s);
    }
    Some(pb)
}

pub fn run_tar(args: &[String]) -> i64 {
    let mut mode_create = false;
    let mut mode_extract = false;
    let mut mode_list = false;
    let mut use_gzip = false;
    let mut verbose = false;
    let mut archive: Option<String> = None;
    let mut chdir: Option<String> = None;
    let mut strip_components = 0usize;
    let mut files = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--strip-components=") {
            strip_components = rest.parse::<usize>().unwrap_or(0);
        } else if a == "--strip-components" && i + 1 < args.len() {
            i += 1;
            strip_components = args[i].parse::<usize>().unwrap_or(0);
        } else if a == "-C" && i + 1 < args.len() {
            i += 1;
            chdir = Some(args[i].clone());
        } else if a == "-f" && i + 1 < args.len() {
            i += 1;
            archive = Some(args[i].clone());
        } else if (i == 0 && !a.starts_with('-') && a.chars().all(|c| "cxtzfvC".contains(c)))
            || (a.starts_with('-') && a.len() > 1 && !a.starts_with("--"))
        {
            let flag_str = a.strip_prefix('-').unwrap_or(a);
            let chars: Vec<char> = flag_str.chars().collect();
            let mut ci = 0usize;
            while ci < chars.len() {
                match chars[ci] {
                    'c' => mode_create = true,
                    'x' => mode_extract = true,
                    't' => mode_list = true,
                    'z' => use_gzip = true,
                    'v' => verbose = true,
                    'f' => {
                        if ci + 1 < chars.len() {
                            archive = Some(chars[ci + 1..].iter().collect());
                            break;
                        } else if i + 1 < args.len() {
                            i += 1;
                            archive = Some(args[i].clone());
                        }
                    }
                    'C' => {
                        if ci + 1 < chars.len() {
                            chdir = Some(chars[ci + 1..].iter().collect());
                            break;
                        } else if i + 1 < args.len() {
                            i += 1;
                            chdir = Some(args[i].clone());
                        }
                    }
                    _ => {}
                }
                ci += 1;
            }
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    if mode_create {
        let base = chdir
            .as_deref()
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let mut tar_bytes = Vec::with_capacity(64 * 1024);
        for f in &files {
            if let Err(e) = append_tar_entry(&base, Path::new(f), verbose, &mut tar_bytes) {
                let _ = writeln!(io::stderr(), "tar: {f}: {e}");
                return 2;
            }
        }
        // Two 512-byte zero EOF blocks
        tar_bytes.resize(tar_bytes.len() + 1024, 0);
        let payload = if use_gzip {
            gzip_compress(&tar_bytes)
        } else {
            tar_bytes
        };
        match archive.as_deref() {
            None | Some("-") => {
                if let Ok(mut out) = stdout_buf().lock() {
                    let _ = out.write_all(&payload);
                    let _ = out.flush();
                }
            }
            Some(path) => {
                if let Err(e) = fs::write(path, &payload) {
                    let _ = writeln!(io::stderr(), "tar: {path}: {e}");
                    return 2;
                }
            }
        }
        return 0;
    }

    if !(mode_extract || mode_list) {
        let _ = writeln!(
            io::stderr(),
            "usage: tar [-c|-x|-t] [-z] [-v] [-f ARCHIVE] [-C DIR] [FILES...]"
        );
        return 2;
    }

    let raw = match archive.as_deref() {
        None | Some("-") => {
            let mut v = Vec::new();
            if io::stdin().lock().read_to_end(&mut v).is_err() {
                return 2;
            }
            v
        }
        Some(path) => match fs::read(path) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(io::stderr(), "tar: {path}: {e}");
                return 2;
            }
        },
    };

    // Auto-detect gzip magic (0x1f 0x8b) even if `-z` was omitted!
    let tar_data = if use_gzip || (raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b) {
        match gzip_decompress(&raw) {
            Ok(d) => d,
            Err(e) => {
                let _ = writeln!(io::stderr(), "tar: gzip decompress failed: {e}");
                return 2;
            }
        }
    } else {
        raw
    };

    let dst_root = chdir
        .as_deref()
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    if mode_extract {
        let _ = fs::create_dir_all(&dst_root);
    }
    let canon_root = fs::canonicalize(&dst_root).unwrap_or_else(|_| dst_root.clone());
    let mut off = 0usize;
    let mut pax_path: Option<String> = None;
    let mut gnu_longname: Option<String> = None;
    let Ok(mut out) = stdout_buf().lock() else {
        return 1;
    };

    while off + 512 <= tar_data.len() {
        let hdr = &tar_data[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let size = parse_octal(&hdr[124..136]) as usize;
        let mode = parse_octal(&hdr[100..108]) as u32;
        let data_start = off + 512;
        let data_end = (data_start + size).min(tar_data.len());
        let data = &tar_data[data_start..data_end];
        let blocks = size.div_ceil(512);
        off = data_start + blocks * 512;

        if typeflag == b'L' {
            gnu_longname = Some(cstr_from_field(data));
            continue;
        }
        if typeflag == b'x' || typeflag == b'g' {
            // Parse PAX extended header records: "<len> <key>=<value>\n"
            let txt = String::from_utf8_lossy(data);
            for line in txt.lines() {
                if let Some((_, kv)) = line.split_once(' ')
                    && let Some((k, v)) = kv.split_once('=')
                    && k == "path"
                {
                    pax_path = Some(v.to_string());
                }
            }
            continue;
        }

        let name = if let Some(p) = pax_path.take() {
            p
        } else if let Some(l) = gnu_longname.take() {
            l
        } else {
            let base_name = cstr_from_field(&hdr[0..100]);
            let prefix = cstr_from_field(&hdr[345..500]);
            if prefix.is_empty() {
                base_name
            } else {
                format!("{prefix}/{base_name}")
            }
        };

        if mode_list {
            let _ = writeln!(out, "{name}");
            continue;
        }

        let Some(rel) = sanitize_extract_path(&name, strip_components) else {
            continue;
        };
        let Ok(target) = crate::linux_sys::resolve_beneath(&canon_root, &rel) else {
            let _ = writeln!(
                io::stderr(),
                "tar: refusing path escaping destination: {name}"
            );
            continue;
        };
        if verbose {
            let _ = writeln!(out, "{name}");
        }
        match typeflag {
            b'5' => {
                let _ = fs::create_dir_all(&target);
            }
            b'2' => {
                let link_target = cstr_from_field(&hdr[157..257]);
                if !is_safe_tar_symlink(&canon_root, &target, &link_target) {
                    let _ = writeln!(
                        io::stderr(),
                        "tar: refusing symlink `{name}` -> `{link_target}` escaping destination"
                    );
                    continue;
                }
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                    if !fs::canonicalize(parent).is_ok_and(|cp| cp.starts_with(&canon_root)) {
                        continue;
                    }
                }
                let _ = fs::remove_file(&target);
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(link_target, &target);
            }
            b'0' | 0 => {
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                    if !fs::canonicalize(parent).is_ok_and(|cp| cp.starts_with(&canon_root)) {
                        let _ = writeln!(
                            io::stderr(),
                            "tar: refusing write outside destination: {name}"
                        );
                        continue;
                    }
                }
                if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                    let _ = fs::remove_file(&target);
                }
                if let Ok(mut f) = File::create(&target) {
                    let _ = f.write_all(data);
                }
                #[cfg(unix)]
                if mode != 0 {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o0777));
                }
            }
            _ => {}
        }
    }
    let _ = out.flush();
    0
}

fn is_safe_tar_symlink(canon_root: &Path, link_path: &Path, link_target: &str) -> bool {
    let tp = Path::new(link_target);
    if tp.is_absolute() || link_target.contains('\0') {
        return false;
    }
    let Some(parent) = link_path.parent() else {
        return false;
    };
    let mut stack: Vec<std::ffi::OsString> = parent
        .strip_prefix(canon_root)
        .unwrap_or(Path::new(""))
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    // Walk lexically AND verify that no intermediate component on disk is already a symlink
    // (defeats symlink-chain escape `a/b/s -> ../..` followed by `esc -> a/b/s/../../tmp/pwn`).
    for c in tp.components() {
        match c {
            Component::CurDir => {}
            Component::Normal(s) => {
                stack.push(s.to_os_string());
                let mut probe = canon_root.to_path_buf();
                for seg in &stack {
                    probe.push(seg);
                }
                if let Ok(meta) = fs::symlink_metadata(&probe)
                    && meta.file_type().is_symlink()
                {
                    return false;
                }
            }
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_rejects_symlink_escape_and_strips_setuid() {
        let base = std::env::temp_dir().join(format!("tk_tar_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let extract_dir = base.join("out");
        let outside_dir = base.join("outside");
        fs::create_dir_all(&extract_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        // Build malicious tar: symlink `esc -> ../outside` followed by file `esc/pwn.txt` + setuid file
        let mut tar_bytes = Vec::new();
        tar_bytes.extend_from_slice(&build_tar_header("esc", 0o777, 0, 0, b'2', "../outside"));
        let payload = b"pwned";
        tar_bytes.extend_from_slice(&build_tar_header(
            "esc/pwn.txt",
            0o644,
            payload.len() as u64,
            0,
            b'0',
            "",
        ));
        tar_bytes.extend_from_slice(payload);
        tar_bytes.resize(tar_bytes.len() + (512 - payload.len()), 0);
        let ok_data = b"safe";
        tar_bytes.extend_from_slice(&build_tar_header(
            "suid.bin",
            0o4755,
            ok_data.len() as u64,
            0,
            b'0',
            "",
        ));
        tar_bytes.extend_from_slice(ok_data);
        tar_bytes.resize(tar_bytes.len() + (512 - ok_data.len()), 0);
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let tar_path = base.join("evil.tar");
        fs::write(&tar_path, &tar_bytes).unwrap();
        let rc = run_tar(&[
            "-xf".into(),
            tar_path.display().to_string(),
            "-C".into(),
            extract_dir.display().to_string(),
        ]);
        assert_eq!(rc, 0);
        assert!(
            !outside_dir.join("pwn.txt").exists(),
            "tar symlink escape wrote outside destination!"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(extract_dir.join("suid.bin"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7000, 0, "setuid/setgid bit must be stripped");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gzip_roundtrip_and_crc32_match_rfc1952() {
        assert_eq!(ieee_crc32(b"123456789"), 0xcbf4_3926);
        let sample = b"hello tektite world! ".repeat(500);
        let gz = gzip_compress(&sample);
        assert!(
            gz.len() < sample.len() / 5,
            "expected high compression ratio"
        );
        let back = gzip_decompress(&gz).expect("decompress");
        assert_eq!(back, sample);
    }
}
