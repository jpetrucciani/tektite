//! Zero-copy FIX SBE binary wire protocol decoder & generator (`bitstruct` benchmark engine).
//!
//! 32-byte little-endian SBE Quote frame:
//!   [0..2]   block_length: u16 (24)
//!   [2..4]   template_id:  u16 (101)
//!   [4..6]   schema_id:    u16 (1)
//!   [6..8]   version:      u16 (1)
//!   [8..16]  ts_ns:        u64
//!   [16..20] symbol_id:    u32 (0..63)
//!   [20..24] qty:          u32
//!   [24..32] price_ticks:  i64 (price * 10_000)

use crate::toolbox::MappedFile;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

pub const SBE_FRAME_SIZE: usize = 32;
pub const NUM_SYMBOLS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbeDecodeReport {
    pub frames_decoded: usize,
    pub total_qty: u64,
    pub checksum: i64,
    pub elapsed_ms: f64,
    pub mframes_per_sec: f64,
}

/// Generate a binary file containing `count` 32-byte little-endian SBE quote frames.
pub fn generate_sbe_file(path: &Path, count: usize) -> std::io::Result<usize> {
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        std::fs::create_dir_all(p)?;
    }
    let file = File::create(path)?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    let mut frame = [0u8; SBE_FRAME_SIZE];
    frame[0..2].copy_from_slice(&24u16.to_le_bytes());
    frame[2..4].copy_from_slice(&101u16.to_le_bytes());
    frame[4..6].copy_from_slice(&1u16.to_le_bytes());
    frame[6..8].copy_from_slice(&1u16.to_le_bytes());

    for i in 0..count {
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 50;
        let sym = (i % NUM_SYMBOLS) as u32;
        let qty = ((i * 17) % 500 + 1) as u32;
        let px = 1_000_000i64 + ((i * 37) % 50_000) as i64;
        frame[8..16].copy_from_slice(&ts.to_le_bytes());
        frame[16..20].copy_from_slice(&sym.to_le_bytes());
        frame[20..24].copy_from_slice(&qty.to_le_bytes());
        frame[24..32].copy_from_slice(&px.to_le_bytes());
        w.write_all(&frame)?;
    }
    w.flush()?;
    Ok(count)
}

/// Zero-copy parallel SBE decoder over an mmap'd buffer (bounds checked once per chunk).
pub fn decode_sbe_file(path: &Path) -> std::io::Result<SbeDecodeReport> {
    let t0 = Instant::now();
    let mf = MappedFile::open_readonly(path).map_err(std::io::Error::other)?;
    let bytes = mf.as_slice();
    let n_frames = bytes.len() / SBE_FRAME_SIZE;
    let valid_bytes = &bytes[..n_frames * SBE_FRAME_SIZE];

    // Process in L2-resident 1 MB chunks (32,768 frames) across cores with 4-way unrolled
    // independent accumulators (eliminates store-forwarding stalls on dependent bucket updates).
    let chunk_bytes = 32_768 * SBE_FRAME_SIZE;
    let (total_qty, checksum) = valid_bytes
        .par_chunks(chunk_bytes)
        .map(|chunk| {
            let frames = chunk.as_chunks::<SBE_FRAME_SIZE>().0;
            let (quads, rem) = frames.as_chunks::<4>();
            let (mut q0, mut q1, mut q2, mut q3) = (0u64, 0u64, 0u64, 0u64);
            let (mut c0, mut c1, mut c2, mut c3) = (0i64, 0i64, 0i64, 0i64);

            #[inline(always)]
            fn decode_one(f: &[u8; SBE_FRAME_SIZE]) -> (u64, i64) {
                let template_id = u16::from_le_bytes([f[2], f[3]]);
                let mask = u64::from(template_id == 101).wrapping_neg();
                let qty = u32::from_le_bytes([f[20], f[21], f[22], f[23]]) as u64;
                let px =
                    i64::from_le_bytes([f[24], f[25], f[26], f[27], f[28], f[29], f[30], f[31]]);
                let q = qty & mask;
                let c = px.wrapping_mul(qty as i64) & (mask as i64);
                (q, c)
            }

            for [f0, f1, f2, f3] in quads {
                let (dq0, dc0) = decode_one(f0);
                let (dq1, dc1) = decode_one(f1);
                let (dq2, dc2) = decode_one(f2);
                let (dq3, dc3) = decode_one(f3);
                q0 = q0.wrapping_add(dq0);
                q1 = q1.wrapping_add(dq1);
                q2 = q2.wrapping_add(dq2);
                q3 = q3.wrapping_add(dq3);
                c0 = c0.wrapping_add(dc0);
                c1 = c1.wrapping_add(dc1);
                c2 = c2.wrapping_add(dc2);
                c3 = c3.wrapping_add(dc3);
            }
            for f in rem {
                let (dq, dc) = decode_one(f);
                q0 = q0.wrapping_add(dq);
                c0 = c0.wrapping_add(dc);
            }
            let q = q0.wrapping_add(q1).wrapping_add(q2).wrapping_add(q3);
            let c = c0.wrapping_add(c1).wrapping_add(c2).wrapping_add(c3);
            (q, c)
        })
        .reduce(
            || (0u64, 0i64),
            |a, b| (a.0.wrapping_add(b.0), a.1.wrapping_add(b.1)),
        );

    let elapsed_s = t0.elapsed().as_secs_f64();
    Ok(SbeDecodeReport {
        frames_decoded: n_frames,
        total_qty,
        checksum,
        elapsed_ms: elapsed_s * 1000.0,
        mframes_per_sec: if elapsed_s > 0.0 {
            (n_frames as f64 / 1_000_000.0) / elapsed_s
        } else {
            0.0
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbe_generate_and_decode_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("mdp3.sbe");
        generate_sbe_file(&p, 10_000).expect("gen");
        let rep = decode_sbe_file(&p).expect("decode");
        assert_eq!(rep.frames_decoded, 10_000);
        assert!(rep.total_qty > 0);
    }
}
