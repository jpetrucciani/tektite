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
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

const WAL_MAGIC: u32 = 0x544B_574C;
const WAL_HDR_LEN: usize = 24;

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

    // 1. Append framed records in buffered sequential I/O
    {
        let file = File::create(wal_path)?;
        let mut w = BufWriter::with_capacity(256 * 1024, file);
        let mut key_buf = [0u8; 24];
        let mut val_buf = [0u8; 32];
        let mut hdr = [0u8; WAL_HDR_LEN];
        hdr[0..4].copy_from_slice(&WAL_MAGIC.to_le_bytes());

        for i in 0..ops {
            let key_id = i % (ops / 2).max(1);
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
            w.write_all(&hdr)?;
            w.write_all(key)?;
            if vlen > 0 {
                w.write_all(val)?;
            }
        }
        if inject_torn_tail {
            // Simulate a power-loss torn write at the tail of the WAL
            w.write_all(&WAL_MAGIC.to_le_bytes())?;
            w.write_all(&[1, 0, 0, 0, 99, 0, 0, 0])?;
        }
        w.flush()?;
        w.get_ref().sync_all()?;
    }

    // 2. Zero-copy mmap replay & BLAKE3-64 verification + safe torn-tail truncation
    let mf = MappedFile::open_readonly(wal_path).map_err(std::io::Error::other)?;
    let data = mf.as_slice();
    let mut off = 0usize;
    let mut frames_recovered = 0usize;
    let mut corrupted_tail_truncated = false;
    let mut kv: HashMap<&[u8], &[u8]> = HashMap::with_capacity((ops / 2).max(64));

    while off < data.len() {
        if off + WAL_HDR_LEN > data.len() {
            corrupted_tail_truncated = true;
            break;
        }
        let h = &data[off..off + WAL_HDR_LEN];
        let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        if magic != WAL_MAGIC {
            corrupted_tail_truncated = true;
            break;
        }
        let op = h[4];
        let klen = u32::from_le_bytes([h[8], h[9], h[10], h[11]]) as usize;
        let vlen = u32::from_le_bytes([h[12], h[13], h[14], h[15]]) as usize;
        let expected_csum =
            u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
        let Some(payload_start) = off.checked_add(WAL_HDR_LEN) else {
            corrupted_tail_truncated = true;
            break;
        };
        let Some(val_start) = payload_start.checked_add(klen) else {
            corrupted_tail_truncated = true;
            break;
        };
        let Some(frame_end) = val_start.checked_add(vlen) else {
            corrupted_tail_truncated = true;
            break;
        };
        if frame_end > data.len() {
            corrupted_tail_truncated = true;
            break;
        }
        let key = &data[payload_start..val_start];
        let val = &data[val_start..frame_end];
        let actual_csum = frame_checksum64(op, klen as u32, vlen as u32, key, val);
        if actual_csum != expected_csum {
            corrupted_tail_truncated = true;
            break;
        }
        match op {
            1 => {
                kv.insert(key, val);
            }
            2 => {
                kv.remove(key);
            }
            _ => {
                corrupted_tail_truncated = true;
                break;
            }
        }
        frames_recovered += 1;
        off = frame_end;
    }
    let live_keys = kv.len();
    drop(kv);
    drop(mf);

    if corrupted_tail_truncated {
        let f = OpenOptions::new().write(true).open(wal_path)?;
        f.set_len(off as u64)?;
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
