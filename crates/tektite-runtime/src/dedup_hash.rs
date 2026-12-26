//! Parallel BLAKE3 file-tree hasher & content-addressed deduplication analyzer (`std::crypto` + `std::fs`).

use crate::toolbox::{ToolboxError, walk_files};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::hash::{BuildHasherDefault, Hasher};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// Zero-overhead identity hasher for already-uniform 32-byte BLAKE3 digests.
#[derive(Default)]
struct DigestPrefixHasher(u64);
impl Hasher for DigestPrefixHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
        } else {
            let mut v = 0u64;
            for &b in bytes {
                v = (v << 8) | u64::from(b);
            }
            self.0 = v;
        }
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupHashReport {
    pub files_hashed: usize,
    pub total_bytes: u64,
    pub unique_blobs: usize,
    pub duplicate_files: usize,
    pub dedup_saved_bytes: u64,
    pub tree_root_hash: String,
    pub elapsed_ms: f64,
}

/// Generate a test directory with `n_files` files of `bytes_each` bytes where ~25% are duplicates.
pub fn generate_dedup_corpus(
    dir: &Path,
    n_files: usize,
    bytes_each: usize,
) -> std::io::Result<usize> {
    std::fs::create_dir_all(dir)?;
    for i in 0..n_files {
        // Every 4th file duplicates an earlier file (`0, 1, 2, ...`) for exact 25% dedup ratio
        let seed = if i % 4 == 3 { (i / 4) % 3 } else { i };
        let mut data = vec![0u8; bytes_each];
        let mut state = (seed as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1234_5678_9ABC_DEF0;
        for chunk in data.as_chunks_mut::<8>().0 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let v = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        std::fs::write(dir.join(format!("blob_{i:03}.bin")), &data)?;
    }
    Ok(n_files)
}

/// Hash an entire directory tree in parallel via SIMD BLAKE3 over reusable per-worker read buffers
/// (avoiding both 48-thread global pool init overhead and cross-core `mmap`/`munmap` TLB shootdowns)
/// and compute exact content-addressed deduplication statistics + deterministic Merkle-style root digest.
pub fn hash_and_dedup_dir(root: &Path) -> Result<DedupHashReport, ToolboxError> {
    let t0 = Instant::now();
    let files = walk_files(root)?;
    let n = files.len();

    let hash_one = |p: &Path, buf: &mut [u8]| -> Result<([u8; 32], u64), ToolboxError> {
        let mut f = File::open(p)?;
        let mut total = 0u64;
        let mut hasher = blake3::Hasher::new();
        loop {
            let got = f.read(buf)?;
            if got == 0 {
                break;
            }
            hasher.update(&buf[..got]);
            total += got as u64;
        }
        Ok((*hasher.finalize().as_bytes(), total))
    };

    let hashed: Vec<([u8; 32], u64)> = if n == 0 {
        Vec::new()
    } else if n <= 2 {
        let mut buf = [0u8; 65_536];
        let mut out = Vec::with_capacity(n);
        for p in &files {
            out.push(hash_one(p, &mut buf)?);
        }
        out
    } else {
        let max_threads = std::thread::available_parallelism()
            .map_or(4, |c| c.get())
            .min(24)
            .min(n);
        let next = AtomicUsize::new(0);
        type WorkerHashRows = Vec<(usize, [u8; 32], u64)>;
        let mut per_worker: Vec<Result<WorkerHashRows, ToolboxError>> =
            (0..max_threads).map(|_| Ok(Vec::new())).collect();
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(max_threads);
            for _ in 0..max_threads {
                let files_ref = &files;
                let next_ref = &next;
                handles.push(scope.spawn(move || {
                    let mut buf = [0u8; 65_536];
                    let mut local = Vec::with_capacity((n / max_threads) + 4);
                    loop {
                        let i = next_ref.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        let (dig, sz) = hash_one(&files_ref[i], &mut buf)?;
                        local.push((i, dig, sz));
                    }
                    Ok(local)
                }));
            }
            for (slot, h) in per_worker.iter_mut().zip(handles) {
                *slot = h.join().unwrap_or_else(|_| {
                    Err(ToolboxError::Io(std::io::Error::other(
                        "dedup worker panicked",
                    )))
                });
            }
        });
        let mut out = vec![([0u8; 32], 0u64); n];
        for part in per_worker {
            for (idx, dig, sz) in part? {
                out[idx] = (dig, sz);
            }
        }
        out
    };

    let mut seen: HashMap<[u8; 32], u64, BuildHasherDefault<DigestPrefixHasher>> =
        HashMap::with_capacity_and_hasher(hashed.len(), BuildHasherDefault::default());
    let mut total_bytes = 0u64;
    let mut duplicate_files = 0usize;
    let mut dedup_saved_bytes = 0u64;
    let mut root_hasher = blake3::Hasher::new();

    for (digest, sz) in &hashed {
        total_bytes += *sz;
        root_hasher.update(digest);
        if seen.insert(*digest, *sz).is_some() {
            duplicate_files += 1;
            dedup_saved_bytes += *sz;
        }
    }

    Ok(DedupHashReport {
        files_hashed: hashed.len(),
        total_bytes,
        unique_blobs: seen.len(),
        duplicate_files,
        dedup_saved_bytes,
        tree_root_hash: root_hasher.finalize().to_hex().to_string(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_parallel_dedup_hasher_detects_exact_duplicates() {
        let dir = tempfile::tempdir().expect("tempdir");
        generate_dedup_corpus(dir.path(), 16, 16_384).expect("gen corpus");
        let rep = hash_and_dedup_dir(dir.path()).expect("hash dir");
        assert_eq!(rep.files_hashed, 16);
        assert_eq!(rep.total_bytes, 16 * 16_384);
        assert_eq!(rep.duplicate_files, 4);
        assert_eq!(rep.unique_blobs, 12);
        assert_eq!(rep.dedup_saved_bytes, 4 * 16_384);
        assert_eq!(rep.tree_root_hash.len(), 64);
    }
}
