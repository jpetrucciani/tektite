//! Parallel BLAKE3 file-tree hasher & content-addressed deduplication analyzer (`std::crypto` + `std::fs`).

use crate::toolbox::{MappedFile, ToolboxError, walk_files};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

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

/// Hash an entire directory tree in parallel via `mmap` + SIMD BLAKE3 and compute exact
/// content-addressed deduplication statistics + deterministic Merkle-style root digest.
pub fn hash_and_dedup_dir(root: &Path) -> Result<DedupHashReport, ToolboxError> {
    let t0 = Instant::now();
    let files = walk_files(root)?;

    let hashed: Vec<([u8; 32], u64)> = files
        .par_iter()
        .map(|p| -> Result<([u8; 32], u64), ToolboxError> {
            let meta = std::fs::metadata(p)?;
            let sz = meta.len();
            if sz == 0 {
                return Ok((*blake3::hash(&[]).as_bytes(), 0));
            }
            let mf = MappedFile::open_readonly(p)?;
            let h = blake3::hash(mf.as_slice());
            Ok((*h.as_bytes(), sz))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut seen: HashMap<[u8; 32], u64> = HashMap::with_capacity(hashed.len());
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
