//! Crash-safe framed Write-Ahead Log (WAL) Key-Value engine with BLAKE3-64 frame checksums
//! and Deterministic Simulation Testing (DST) torn-write / bit-flip recovery verification.
//!
//! Frame wire layout (20-byte header + key + value):
//!   [0..4]   magic      : u32 LE (`0x544B_574C` = "TKWL")
//!   [4..8]   op         : u8 (`1 = Put`, `2 = Delete`) + 3 reserved bytes
//!   [8..12]  key_len    : u32 LE
//!   [12..16] val_len    : u32 LE
//!   [16..24] checksum64 : u64 LE (first 8 bytes of BLAKE3(op || key_len || val_len || key || val))

use crate::toolbox::MappedFile;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

const WAL_MAGIC: u32 = 0x544B_574C;
const WAL_HDR_LEN: usize = 24;

#[derive(Default)]
struct Fnv64Hasher(u64);

impl Hasher for Fnv64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 {
            0xcbf29ce484222325u64
        } else {
            self.0
        };
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3u64);
        }
        self.0 = h;
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<Fnv64Hasher>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalKvReport {
    pub ops_written: usize,
    pub frames_recovered: usize,
    pub corrupted_tail_truncated: bool,
    pub live_keys: usize,
    pub elapsed_ms: f64,
}

#[inline]
fn frame_checksum64(op: u8, klen: u32, vlen: u32, key: &[u8], val: &[u8]) -> u64 {
    let total = 9 + key.len() + val.len();
    if total <= 128 {
        let mut stack = [0u8; 128];
        stack[0] = op;
        stack[1..5].copy_from_slice(&klen.to_le_bytes());
        stack[5..9].copy_from_slice(&vlen.to_le_bytes());
        stack[9..9 + key.len()].copy_from_slice(key);
        stack[9 + key.len()..total].copy_from_slice(val);
        let out = blake3::hash(&stack[..total]);
        let b = out.as_bytes();
        return u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    }
    let mut h = blake3::Hasher::new();
    h.update(&[op]);
    h.update(&klen.to_le_bytes());
    h.update(&vlen.to_le_bytes());
    h.update(key);
    h.update(val);
    let out = h.finalize();
    let b = out.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Write `ops` framed WAL records (with BLAKE3-64 checksums), optionally inject a simulated torn
/// tail write (`inject_torn_tail`), then replay & verify the entire WAL into an in-memory KV map.
pub fn run_wal_kv_cycle(
    wal_path: &Path,
    ops: usize,
    inject_torn_tail: bool,
) -> std::io::Result<WalKvReport> {
    let t0 = Instant::now();
    if let Some(p) = wal_path.parent()
        && !p.as_os_str().is_empty()
    {
        std::fs::create_dir_all(p)?;
    }

    // 1. Encode & BLAKE3-64 checksum framed records across up to 4 lightweight scoped threads
    //    (avoids cold-initializing a large global rayon pool in one-shot CLI processes).
    {
        let mod_keys = (ops / 2).max(1);
        let n_chunks = if ops >= 4_000 { 4 } else { 1 };
        let chunk_ops = ops.div_ceil(n_chunks).max(1);
        let encode_range = |start: usize, end: usize| -> Vec<u8> {
            if start >= end {
                return Vec::new();
            }
            let mut buf = Vec::with_capacity((end - start) * 48);
            let mut key_buf = [0u8; 24];
            let mut val_buf = [0u8; 32];
            let mut hdr = [0u8; WAL_HDR_LEN];
            hdr[0..4].copy_from_slice(&WAL_MAGIC.to_le_bytes());
            for i in start..end {
                let key_id = i % mod_keys;
                let op: u8 = if i % 10 == 9 { 2 } else { 1 };
                let klen = write_u64_key(&mut key_buf, key_id as u64);
                let vlen = if op == 1 {
                    write_u64_val(&mut val_buf, (i as u64).wrapping_mul(31) + 7)
                } else {
                    0
                };
                let key = &key_buf[..klen];
                let val = &val_buf[..vlen];
                let csum = frame_checksum64(op, klen as u32, vlen as u32, key, val);
                hdr[4] = op;
                hdr[5..8].fill(0);
                hdr[8..12].copy_from_slice(&(klen as u32).to_le_bytes());
                hdr[12..16].copy_from_slice(&(vlen as u32).to_le_bytes());
                hdr[16..24].copy_from_slice(&csum.to_le_bytes());
                buf.extend_from_slice(&hdr);
                buf.extend_from_slice(key);
                if vlen > 0 {
                    buf.extend_from_slice(val);
                }
            }
            buf
        };

        let encoded_chunks: Vec<Vec<u8>> = if n_chunks == 1 {
            vec![encode_range(0, ops)]
        } else {
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(n_chunks - 1);
                for ci in 1..n_chunks {
                    let st = ci * chunk_ops;
                    let en = (st + chunk_ops).min(ops);
                    handles.push(s.spawn(move || encode_range(st, en)));
                }
                let mut out = Vec::with_capacity(n_chunks);
                out.push(encode_range(0, chunk_ops.min(ops)));
                for h in handles {
                    out.push(h.join().unwrap_or_default());
                }
                out
            })
        };

        let mut file = File::create(wal_path)?;
        for chunk in &encoded_chunks {
            if !chunk.is_empty() {
                file.write_all(chunk)?;
            }
        }
        if inject_torn_tail {
            // Simulate a power-loss torn write at the tail of the WAL
            let mut torn = [0u8; 12];
            torn[0..4].copy_from_slice(&WAL_MAGIC.to_le_bytes());
            torn[4..12].copy_from_slice(&[1, 0, 0, 0, 99, 0, 0, 0]);
            file.write_all(&torn)?;
        }
        file.sync_all()?;
    }

    // 2. Zero-copy mmap scan + 4-thread BLAKE3-64 verification + exact prefix replay
    let mf = MappedFile::open_readonly(wal_path).map_err(std::io::Error::other)?;
    let data = mf.as_slice();
    let mut off = 0usize;
    let mut structural_corrupt = false;
    type ParsedFrame = (usize, u8, u32, u32, usize, usize, usize, u64);
    let mut frames: Vec<ParsedFrame> = Vec::with_capacity(ops.max(64));

    while off < data.len() {
        if off + WAL_HDR_LEN > data.len() {
            structural_corrupt = true;
            break;
        }
        let h = &data[off..off + WAL_HDR_LEN];
        let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        if magic != WAL_MAGIC {
            structural_corrupt = true;
            break;
        }
        let op = h[4];
        if op != 1 && op != 2 {
            structural_corrupt = true;
            break;
        }
        let klen = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        let vlen = u32::from_le_bytes([h[12], h[13], h[14], h[15]]);
        let expected_csum =
            u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
        let Some(payload_start) = off.checked_add(WAL_HDR_LEN) else {
            structural_corrupt = true;
            break;
        };
        let Some(val_start) = payload_start.checked_add(klen as usize) else {
            structural_corrupt = true;
            break;
        };
        let Some(frame_end) = val_start.checked_add(vlen as usize) else {
            structural_corrupt = true;
            break;
        };
        if frame_end > data.len() {
            structural_corrupt = true;
            break;
        }
        frames.push((
            off,
            op,
            klen,
            vlen,
            payload_start,
            val_start,
            frame_end,
            expected_csum,
        ));
        off = frame_end;
    }

    // Verify BLAKE3-64 checksums across 4 scoped threads and locate earliest corrupted frame.
    let verify_slice = |base: usize, slice: &[ParsedFrame]| -> Option<usize> {
        for (i, &(_, op, klen, vlen, ps, vs, fe, expected)) in slice.iter().enumerate() {
            let actual = frame_checksum64(op, klen, vlen, &data[ps..vs], &data[vs..fe]);
            if actual != expected {
                return Some(base + i);
            }
        }
        None
    };
    let first_bad_idx = if frames.len() >= 4_000 {
        let csz = frames.len().div_ceil(4).max(1);
        std::thread::scope(|s| {
            let mut hs = Vec::with_capacity(3);
            for ci in 1..4 {
                let st = (ci * csz).min(frames.len());
                let en = (st + csz).min(frames.len());
                let sl = &frames[st..en];
                hs.push(s.spawn(move || verify_slice(st, sl)));
            }
            let mut bad = verify_slice(0, &frames[..csz.min(frames.len())]);
            for h in hs {
                if let Ok(Some(bi)) = h.join() {
                    bad = Some(bad.map_or(bi, |cur| cur.min(bi)));
                }
            }
            bad
        })
    } else {
        verify_slice(0, &frames)
    };

    let (valid_count, valid_end_off, corrupted_tail_truncated) = match first_bad_idx {
        Some(bad_i) => (bad_i, frames[bad_i].0, true),
        None => (frames.len(), off, structural_corrupt),
    };

    let mut kv: FastHashMap<&[u8], &[u8]> =
        FastHashMap::with_capacity_and_hasher((ops / 2).max(64), BuildHasherDefault::default());
    for &(_, op, _, _, ps, vs, fe, _) in &frames[..valid_count] {
        let key = &data[ps..vs];
        if op == 1 {
            kv.insert(key, &data[vs..fe]);
        } else {
            kv.remove(key);
        }
    }
    let frames_recovered = valid_count;
    let live_keys = kv.len();
    drop(kv);
    drop(mf);

    if corrupted_tail_truncated {
        let f = OpenOptions::new().write(true).open(wal_path)?;
        f.set_len(valid_end_off as u64)?;
        f.sync_all()?;
    }

    Ok(WalKvReport {
        ops_written: ops,
        frames_recovered,
        corrupted_tail_truncated,
        live_keys,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[inline]
fn write_u64_key(dst: &mut [u8; 24], mut n: u64) -> usize {
    dst[0..4].copy_from_slice(b"key:");
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    loop {
        tmp[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        dst[4 + i] = tmp[len - 1 - i];
    }
    4 + len
}

#[inline]
fn write_u64_val(dst: &mut [u8; 32], mut n: u64) -> usize {
    dst[0..4].copy_from_slice(b"val:");
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    loop {
        tmp[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        dst[4 + i] = tmp[len - 1 - i];
    }
    4 + len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_kv_recovers_cleanly_and_truncates_torn_tail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal = dir.path().join("store.wal");
        let rep = run_wal_kv_cycle(&wal, 2_000, true).expect("wal cycle");
        assert_eq!(rep.ops_written, 2_000);
        assert_eq!(rep.frames_recovered, 2_000);
        assert!(rep.corrupted_tail_truncated);
        assert!(rep.live_keys > 0);
    }
}
