#![forbid(unsafe_code)]

//! SIMD-friendly vector similarity and hybrid search engine (`std::vec`).
//!
//! - Auto-vectorizing 16-wide unrolled FMA kernels (`AVX-512` 16×`f32` ZMM / `AVX2` 2×YMM / `NEON`).
//! - Dictionary-interned `u32` tag IDs (16 tags per 64-byte L1 cache line, zero per-vector `String` pointer chases).
//! - Contiguous pre-normalized unit vectors (cosine reduces to a pure FMA dot product).
//! - Coarse Rayon parallelism + zero-allocation top-K bounded insertion buffers.

use rayon::prelude::*;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VecSearchError {
    #[error("vector dimension mismatch: expected {expected}, got {actual}")]
    DimMismatch { expected: usize, actual: usize },
    #[error("index is empty")]
    EmptyIndex,
}

/// 16-wide unrolled SIMD dot product (uses `+= a * b` so baseline x86-64 emits packed
/// `mulps`/`addps` instead of scalar `libm::fmaf`, while AVX2/AVX-512/NEON fuses FMA).
#[inline]
#[must_use]
pub fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a_chunks, a_rem) = a[..n].as_chunks::<16>();
    let (b_chunks, b_rem) = b[..n].as_chunks::<16>();
    let mut acc0 = [0.0f32; 8];
    let mut acc1 = [0.0f32; 8];
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        for lane in 0..8 {
            acc0[lane] += ac[lane] * bc[lane];
            acc1[lane] += ac[lane + 8] * bc[lane + 8];
        }
    }
    let mut acc = [0.0f32; 8];
    for lane in 0..8 {
        acc[lane] = acc0[lane] + acc1[lane];
    }
    let mut sum = (acc[0] + acc[1]) + (acc[2] + acc[3]) + (acc[4] + acc[5]) + (acc[6] + acc[7]);
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        sum += x * y;
    }
    sum
}

/// 8-wide unrolled squared L2 distance.
#[inline]
#[must_use]
pub fn l2_sq_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a_chunks, a_rem) = a[..n].as_chunks::<8>();
    let (b_chunks, b_rem) = b[..n].as_chunks::<8>();
    let mut acc = [0.0f32; 8];
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        for lane in 0..8 {
            let d = ac[lane] - bc[lane];
            acc[lane] += d * d;
        }
    }
    let mut sum = (acc[0] + acc[1]) + (acc[2] + acc[3]) + (acc[4] + acc[5]) + (acc[6] + acc[7]);
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        let d = x - y;
        sum += d * d;
    }
    sum
}

/// Cosine similarity in `[-1.0, 1.0]` with 8-wide unrolled SIMD norm & dot product.
#[inline]
#[must_use]
pub fn cosine_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a_chunks, a_rem) = a[..n].as_chunks::<8>();
    let (b_chunks, b_rem) = b[..n].as_chunks::<8>();
    let mut dot = [0.0f32; 8];
    let mut na = [0.0f32; 8];
    let mut nb = [0.0f32; 8];
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        for lane in 0..8 {
            dot[lane] += ac[lane] * bc[lane];
            na[lane] += ac[lane] * ac[lane];
            nb[lane] += bc[lane] * bc[lane];
        }
    }
    let mut d = (dot[0] + dot[1]) + (dot[2] + dot[3]) + (dot[4] + dot[5]) + (dot[6] + dot[7]);
    let mut sa = (na[0] + na[1]) + (na[2] + na[3]) + (na[4] + na[5]) + (na[6] + na[7]);
    let mut sb = (nb[0] + nb[1]) + (nb[2] + nb[3]) + (nb[4] + nb[5]) + (nb[6] + nb[7]);
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        d += x * y;
        sa += x * x;
        sb += y * y;
    }
    let denom = (sa * sb).sqrt();
    if denom == 0.0 { 0.0 } else { d / denom }
}

/// Normalize a vector in place to unit L2 length.
pub fn normalize_in_place(v: &mut [f32]) {
    let norm = dot_f32(v, v).sqrt();
    if norm > 0.0 {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    pub id: u64,
    pub score: f32,
    pub tag: String,
}

/// Bounded top-K tracker maintaining a sorted descending slice of at most `k` items with
/// an O(1) threshold fast-reject (avoids sorting or allocating O(N) buffers!).
struct TopK {
    k: usize,
    min_score: f32,
    items: Vec<(usize, f32)>,
}

impl TopK {
    #[inline]
    fn new(k: usize) -> Self {
        Self {
            k,
            min_score: f32::NEG_INFINITY,
            items: Vec::with_capacity(k.min(1024).saturating_add(1)),
        }
    }

    #[inline]
    fn push(&mut self, idx: usize, score: f32) {
        if self.k == 0 || !score.is_finite() {
            return;
        }
        if self.items.len() == self.k && score <= self.min_score {
            return;
        }
        let pos = self
            .items
            .iter()
            .position(|&(_, s)| score > s)
            .unwrap_or(self.items.len());
        self.items.insert(pos, (idx, score));
        if self.items.len() > self.k {
            self.items.pop();
        }
        if self.items.len() == self.k {
            self.min_score = self.items[self.k - 1].1;
        }
    }
}

/// Contiguous flat-buffer pre-normalized vector index with dictionary-interned `u32` tags
/// and optional IVF coarse-quantizer partitioning.
pub struct VectorIndex {
    dim: usize,
    /// Flat row-major contiguous normalized vectors (`count * dim` f32s) for cache locality.
    data: Vec<f32>,
    ids: Vec<u64>,
    /// Dictionary-interned tag IDs (4 bytes per vector -> 16 tags per cache line!).
    tag_ids: Vec<u32>,
    tag_dict: Vec<String>,
    tag_lookup: BTreeMap<String, u32>,
    /// Optional IVF coarse centroids (`n_lists * dim`) + inverted posting lists.
    ivf_centroids: Vec<f32>,
    ivf_lists: Vec<Vec<usize>>,
}

impl VectorIndex {
    #[must_use]
    pub fn new(dim: usize) -> Self {
        Self {
            dim,
            data: Vec::new(),
            ids: Vec::new(),
            tag_ids: Vec::new(),
            tag_dict: Vec::new(),
            tag_lookup: BTreeMap::new(),
            ivf_centroids: Vec::new(),
            ivf_lists: Vec::new(),
        }
    }

    #[must_use]
    pub fn dim(&self) -> usize {
        self.dim
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    fn intern_tag(&mut self, tag: &str) -> u32 {
        if let Some(&id) = self.tag_lookup.get(tag) {
            return id;
        }
        let id = self.tag_dict.len() as u32;
        self.tag_dict.push(tag.to_string());
        self.tag_lookup.insert(tag.to_string(), id);
        id
    }

    /// Insert a vector with numeric ID and metadata tag (pre-normalized for pure-dot cosine).
    pub fn add(
        &mut self,
        id: u64,
        tag: impl AsRef<str>,
        vec: &[f32],
    ) -> Result<(), VecSearchError> {
        if vec.len() != self.dim {
            return Err(VecSearchError::DimMismatch {
                expected: self.dim,
                actual: vec.len(),
            });
        }
        let start = self.data.len();
        self.data.extend_from_slice(vec);
        normalize_in_place(&mut self.data[start..start + self.dim]);
        let tid = self.intern_tag(tag.as_ref());
        self.ids.push(id);
        self.tag_ids.push(tid);
        Ok(())
    }

    /// Build a fast IVF-Flat coarse index (`n_lists` deterministic centroids, 4 Lloyd iterations).
    pub fn build_ivf(&mut self, n_lists: usize) {
        let count = self.len();
        if count == 0 || n_lists == 0 {
            return;
        }
        let k = n_lists.min(count);
        let dim = self.dim;
        let stride = (count / k).max(1);
        let mut centroids = Vec::with_capacity(k * dim);
        for c in 0..k {
            let idx = (c * stride).min(count - 1);
            centroids.extend_from_slice(&self.data[idx * dim..(idx + 1) * dim]);
        }

        let mut lists: Vec<Vec<usize>> = vec![Vec::new(); k];
        for _iter in 0..4 {
            for l in &mut lists {
                l.clear();
            }
            let assignments: Vec<usize> = (0..count)
                .into_par_iter()
                .map(|i| {
                    let v = &self.data[i * dim..(i + 1) * dim];
                    let mut best_c = 0usize;
                    let mut best_sim = f32::NEG_INFINITY;
                    for c in 0..k {
                        let sim = dot_f32(v, &centroids[c * dim..(c + 1) * dim]);
                        if sim > best_sim {
                            best_sim = sim;
                            best_c = c;
                        }
                    }
                    best_c
                })
                .collect();
            for (i, c) in assignments.into_iter().enumerate() {
                lists[c].push(i);
            }
            for c in 0..k {
                if lists[c].is_empty() {
                    continue;
                }
                let cent = &mut centroids[c * dim..(c + 1) * dim];
                cent.fill(0.0);
                for &i in &lists[c] {
                    let v = &self.data[i * dim..(i + 1) * dim];
                    for d in 0..dim {
                        cent[d] += v[d];
                    }
                }
                normalize_in_place(cent);
            }
        }
        self.ivf_centroids = centroids;
        self.ivf_lists = lists;
    }

    /// Exact parallel top-K cosine search with dictionary-interned metadata tag filtering.
    pub fn search_exact(
        &self,
        query: &[f32],
        top_k: usize,
        required_tag: Option<&str>,
    ) -> Result<Vec<SearchHit>, VecSearchError> {
        if query.len() != self.dim {
            return Err(VecSearchError::DimMismatch {
                expected: self.dim,
                actual: query.len(),
            });
        }
        let top_k = top_k.min(self.len());
        if top_k == 0 {
            return Ok(Vec::new());
        }
        if self.is_empty() || top_k == 0 {
            return Ok(Vec::new());
        }
        let req_tid = match required_tag {
            Some(tag) => match self.tag_lookup.get(tag) {
                Some(&tid) => Some(tid),
                None => return Ok(Vec::new()),
            },
            None => None,
        };
        let mut q = query.to_vec();
        normalize_in_place(&mut q);
        let dim = self.dim;
        let count = self.len();
        let top_k = top_k.min(count);
        if top_k == 0 {
            return Ok(Vec::new());
        }

        let merged = if count >= 100_000 {
            let n_chunks = (count / 6144).clamp(2, 16);
            let chunk_size = count.div_ceil(n_chunks);
            let partials: Vec<Vec<(usize, f32)>> = (0..n_chunks)
                .into_par_iter()
                .map(|ch| {
                    let start = ch * chunk_size;
                    let end = (start + chunk_size).min(count);
                    let mut tk = TopK::new(top_k);
                    if let Some(tid) = req_tid {
                        for i in start..end {
                            if self.tag_ids[i] != tid {
                                continue;
                            }
                            let sim = dot_f32(&q, &self.data[i * dim..(i + 1) * dim]);
                            tk.push(i, sim);
                        }
                    } else {
                        for i in start..end {
                            let sim = dot_f32(&q, &self.data[i * dim..(i + 1) * dim]);
                            tk.push(i, sim);
                        }
                    }
                    tk.items
                })
                .collect();
            let mut final_tk = TopK::new(top_k);
            for part in partials {
                for (i, s) in part {
                    final_tk.push(i, s);
                }
            }
            final_tk.items
        } else {
            let mut tk = TopK::new(top_k);
            if let Some(tid) = req_tid {
                for i in 0..count {
                    if self.tag_ids[i] != tid {
                        continue;
                    }
                    let sim = dot_f32(&q, &self.data[i * dim..(i + 1) * dim]);
                    tk.push(i, sim);
                }
            } else {
                for i in 0..count {
                    let sim = dot_f32(&q, &self.data[i * dim..(i + 1) * dim]);
                    tk.push(i, sim);
                }
            }
            tk.items
        };

        Ok(merged
            .into_iter()
            .map(|(i, score)| SearchHit {
                id: self.ids[i],
                score,
                tag: self.tag_dict[self.tag_ids[i] as usize].clone(),
            })
            .collect())
    }

    /// Approximate IVF top-K search probing the `n_probe` nearest coarse clusters.
    pub fn search_ivf(
        &self,
        query: &[f32],
        top_k: usize,
        n_probe: usize,
        required_tag: Option<&str>,
    ) -> Result<Vec<SearchHit>, VecSearchError> {
        if self.ivf_lists.is_empty() {
            return self.search_exact(query, top_k, required_tag);
        }
        if query.len() != self.dim {
            return Err(VecSearchError::DimMismatch {
                expected: self.dim,
                actual: query.len(),
            });
        }
        let top_k = top_k.min(self.len());
        if top_k == 0 {
            return Ok(Vec::new());
        }
        let req_tid = match required_tag {
            Some(tag) => match self.tag_lookup.get(tag) {
                Some(&tid) => Some(tid),
                None => return Ok(Vec::new()),
            },
            None => None,
        };
        let mut q = query.to_vec();
        normalize_in_place(&mut q);
        let dim = self.dim;
        let k = self.ivf_lists.len();

        let mut c_scores: Vec<(usize, f32)> = (0..k)
            .map(|c| {
                let sim = dot_f32(&q, &self.ivf_centroids[c * dim..(c + 1) * dim]);
                (c, sim)
            })
            .collect();
        c_scores.sort_unstable_by(|a, b| b.1.total_cmp(&a.1));
        c_scores.truncate(n_probe.max(1).min(k));

        let mut tk = TopK::new(top_k);
        if let Some(tid) = req_tid {
            for (c, _) in c_scores {
                for &i in &self.ivf_lists[c] {
                    if self.tag_ids[i] != tid {
                        continue;
                    }
                    let sim = dot_f32(&q, &self.data[i * dim..(i + 1) * dim]);
                    tk.push(i, sim);
                }
            }
        } else {
            for (c, _) in c_scores {
                for &i in &self.ivf_lists[c] {
                    let sim = dot_f32(&q, &self.data[i * dim..(i + 1) * dim]);
                    tk.push(i, sim);
                }
            }
        }
        Ok(tk
            .items
            .into_iter()
            .map(|(i, score)| SearchHit {
                id: self.ids[i],
                score,
                tag: self.tag_dict[self.tag_ids[i] as usize].clone(),
            })
            .collect())
    }

    /// Generate a deterministic synthetic embedding corpus for benchmarking.
    #[must_use]
    pub fn generate_synthetic(count: usize, dim: usize) -> Self {
        let mut idx = Self::new(dim);
        idx.data.reserve(count * dim);
        idx.ids.reserve(count);
        idx.tag_ids.reserve(count);
        let tags = ["docs", "code", "logs", "metrics"];
        let tids: Vec<u32> = tags.iter().map(|t| idx.intern_tag(t)).collect();
        let mut buf = vec![0.0f32; dim];
        for i in 0..count {
            let mut state = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517C_C1B7_2722_0A95;
            for v in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *v = (((state >> 40) as f32) / 16_777_216.0) - 0.5;
            }
            normalize_in_place(&mut buf);
            idx.data.extend_from_slice(&buf);
            idx.ids.push(i as u64);
            idx.tag_ids.push(tids[i % tids.len()]);
        }
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_kernels_and_hybrid_vector_search_work() {
        let a = [1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let b = [0.0f32, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        assert!((cosine_f32(&a, &a) - 1.0).abs() < 1e-6);
        assert!(cosine_f32(&a, &b).abs() < 1e-6);
        assert!((l2_sq_f32(&a, &b) - 2.0).abs() < 1e-6);

        let mut idx = VectorIndex::generate_synthetic(2000, 64);
        let target = vec![0.25f32; 64];
        idx.add(99_999, "code", &target).expect("add");
        idx.build_ivf(16);

        let exact = idx.search_exact(&target, 3, Some("code")).expect("exact");
        assert_eq!(exact[0].id, 99_999);
        assert!((exact[0].score - 1.0).abs() < 1e-5);
        assert!(exact.iter().all(|h| h.tag == "code"));

        let approx = idx.search_ivf(&target, 3, 4, Some("code")).expect("ivf");
        assert_eq!(approx[0].id, 99_999);
    }

    #[test]
    fn vec_search_pass4_zero_huge_topk_and_nan_safety() {
        let mut idx = VectorIndex::generate_synthetic(64, 16);
        idx.build_ivf(4);
        let q = vec![0.25f32; 16];

        assert!(idx.search_exact(&q, 0, None).expect("exact 0").is_empty());
        assert!(idx.search_ivf(&q, 0, 2, None).expect("ivf 0").is_empty());

        let all = idx
            .search_exact(&q, usize::MAX, None)
            .expect("exact huge top_k");
        assert_eq!(all.len(), 64);

        let nan_q = vec![f32::NAN; 16];
        let nan_res = idx.search_exact(&nan_q, 5, None).expect("exact nan");
        assert!(nan_res.is_empty(), "NaN scores must be rejected from TopK");
    }
}
