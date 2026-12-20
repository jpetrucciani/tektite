#![forbid(unsafe_code)]

//! Plan 9 `ctl`/`data` stream pairs and hyper-optimized Unix pipelines (`std::pipe`).
//!
//! - `RingPipe`: Power-of-2 ring buffer with zero per-chunk heap allocation and direct `splice_to`.
//! - `CtlDataPipe`: Plan 9 plain-text `/ctl` + hot binary `/data` stream pair (supports live
//!   compression switching `lz4` / `zstd` / `none`, stats, and clean EOF close—zero `ioctl`s).
//! - `UnixPipeline`: Composable Unix filter chain (`stdin | grep | replace | compress | sink`)
//!   accelerated with `\n`-aligned Rayon parallelism, SIMD `memchr`/`memmem`, and Aho-Corasick.

use crate::bytes_search::MultiLiteralMatcher;
use crate::crypto::{blake3_hash, hex_encode};
use crate::toolbox::{lz4_compress, lz4_decompress, zstd_compress, zstd_decompress};
use rayon::prelude::*;
use std::borrow::Cow;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PipeError {
    #[error("pipe is closed")]
    Closed,
    #[error("invalid ctl command: {0}")]
    InvalidCtl(String),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("search error: {0}")]
    Search(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

// ---------- Zero-Allocation Power-of-2 Ring Buffer (`RingPipe`) ----------

/// Fast power-of-2 byte ring buffer with bitmask indexing and direct ring-to-ring splicing.
pub struct RingPipe {
    buf: Vec<u8>,
    mask: usize,
    head: usize,
    tail: usize,
    closed: bool,
}

impl RingPipe {
    /// Allocate a ring buffer rounded up to the next power of two (min 64 bytes).
    #[must_use]
    pub fn with_capacity(min_cap: usize) -> Self {
        let cap = min_cap.max(64).next_power_of_two();
        Self {
            buf: vec![0u8; cap],
            mask: cap - 1,
            head: 0,
            tail: 0,
            closed: false,
        }
    }

    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head)
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    #[inline]
    #[must_use]
    pub fn available_write(&self) -> usize {
        self.capacity() - self.len()
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Write as many bytes from `src` as fit without reallocating (at most 2 `memcpy`s).
    pub fn write(&mut self, src: &[u8]) -> Result<usize, PipeError> {
        if self.closed {
            return Err(PipeError::Closed);
        }
        let n = src.len().min(self.available_write());
        if n == 0 {
            return Ok(0);
        }
        let cap = self.capacity();
        let start = self.tail & self.mask;
        let first = n.min(cap - start);
        self.buf[start..start + first].copy_from_slice(&src[..first]);
        let rem = n - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&src[first..n]);
        }
        self.tail = self.tail.wrapping_add(n);
        Ok(n)
    }

    /// Read up to `dst.len()` bytes into `dst` (at most 2 `memcpy`s).
    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.len());
        if n == 0 {
            return 0;
        }
        let cap = self.capacity();
        let start = self.head & self.mask;
        let first = n.min(cap - start);
        dst[..first].copy_from_slice(&self.buf[start..start + first]);
        let rem = n - first;
        if rem > 0 {
            dst[first..n].copy_from_slice(&self.buf[..rem]);
        }
        self.head = self.head.wrapping_add(n);
        n
    }

    /// Directly splice up to `max_bytes` from `self` into `dst` with zero intermediate heap buffer.
    pub fn splice_to(&mut self, dst: &mut RingPipe, max_bytes: usize) -> Result<usize, PipeError> {
        if dst.closed {
            return Err(PipeError::Closed);
        }
        let n = max_bytes.min(self.len()).min(dst.available_write());
        if n == 0 {
            return Ok(0);
        }
        let cap = self.capacity();
        let start = self.head & self.mask;
        let first = n.min(cap - start);
        let written1 = dst.write(&self.buf[start..start + first])?;
        let mut total = written1;
        let rem = n - first;
        if rem > 0 && written1 == first {
            total += dst.write(&self.buf[..rem])?;
        }
        self.head = self.head.wrapping_add(total);
        Ok(total)
    }
}

// ---------- Plan 9 `ctl` / `data` Stream Pair (`CtlDataPipe`) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCodec {
    None,
    Lz4,
    Zstd,
}

/// Plan 9 `ctl` / `data` stream pair: plain-text control commands paired with a fast data channel.
pub struct CtlDataPipe {
    ring: RingPipe,
    codec: StreamCodec,
    bytes_in: u64,
    bytes_out: u64,
    ctl_cmds: u64,
}

impl CtlDataPipe {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            ring: RingPipe::with_capacity(capacity),
            codec: StreamCodec::None,
            bytes_in: 0,
            bytes_out: 0,
            ctl_cmds: 0,
        }
    }

    /// Execute a Plan 9 plain-text control command on the `ctl` channel.
    ///
    /// Supported commands: `compress none`, `compress lz4`, `compress zstd`, `close`.
    pub fn write_ctl(&mut self, cmd: &str) -> Result<(), PipeError> {
        match cmd.trim() {
            "compress none" => self.codec = StreamCodec::None,
            "compress lz4" => self.codec = StreamCodec::Lz4,
            "compress zstd" => self.codec = StreamCodec::Zstd,
            "close" => self.ring.close(),
            other => return Err(PipeError::InvalidCtl(other.to_string())),
        }
        self.ctl_cmds += 1;
        Ok(())
    }

    /// Plain-text status summary (`awk`/`grep` friendly).
    #[must_use]
    pub fn read_ctl_status(&self) -> String {
        let codec_name = match self.codec {
            StreamCodec::None => "none",
            StreamCodec::Lz4 => "lz4",
            StreamCodec::Zstd => "zstd",
        };
        format!(
            "codec={codec_name}\nclosed={}\nbuffered={}\ncapacity={}\nbytes_in={}\nbytes_out={}\nctl_cmds={}\n",
            self.ring.is_closed(),
            self.ring.len(),
            self.ring.capacity(),
            self.bytes_in,
            self.bytes_out,
            self.ctl_cmds,
        )
    }

    /// Write a framed payload onto the `data` channel using the active `ctl` codec.
    pub fn write_frame(&mut self, payload: &[u8]) -> Result<usize, PipeError> {
        if self.ring.is_closed() {
            return Err(PipeError::Closed);
        }
        let encoded: Cow<'_, [u8]> = match self.codec {
            StreamCodec::None => Cow::Borrowed(payload),
            StreamCodec::Lz4 => Cow::Owned(lz4_compress(payload)),
            StreamCodec::Zstd => {
                Cow::Owned(zstd_compress(payload, 1).map_err(|e| PipeError::Codec(e.to_string()))?)
            }
        };
        let frame_len = encoded.len() as u32;
        if self.ring.available_write() < 4 + encoded.len() {
            return Err(PipeError::Codec("ring pipe full for frame".into()));
        }
        self.ring.write(&frame_len.to_le_bytes())?;
        self.ring.write(&encoded)?;
        self.bytes_in += payload.len() as u64;
        Ok(payload.len())
    }

    /// Read and decode the next framed payload from the `data` channel.
    pub fn read_frame(&mut self) -> Result<Option<Vec<u8>>, PipeError> {
        if self.ring.len() < 4 {
            return Ok(None);
        }
        let mut len_buf = [0u8; 4];
        self.ring.read(&mut len_buf);
        let frame_len = u32::from_le_bytes(len_buf) as usize;
        let mut raw = vec![0u8; frame_len];
        let got = self.ring.read(&mut raw);
        if got < frame_len {
            return Err(PipeError::Codec("truncated frame in ring pipe".into()));
        }
        let decoded = match self.codec {
            StreamCodec::None => raw,
            StreamCodec::Lz4 => {
                lz4_decompress(&raw).map_err(|e| PipeError::Codec(e.to_string()))?
            }
            StreamCodec::Zstd => zstd_decompress(&raw, frame_len.saturating_mul(16).max(65_536))
                .map_err(|e| PipeError::Codec(e.to_string()))?,
        };
        self.bytes_out += decoded.len() as u64;
        Ok(Some(decoded))
    }
}

// ---------- Composable Zero-Copy / Parallel SIMD Unix Pipeline (`UnixPipeline`) ----------

/// Composable Unix filter chain (`source | filter | transform | sink`) backed by
/// zero-copy `Cow<[u8]>`, `\n`-aligned Rayon parallelism, SIMD `memchr`/`memmem`, and Aho-Corasick.
pub struct UnixPipeline<'a> {
    data: Cow<'a, [u8]>,
}

impl<'a> UnixPipeline<'a> {
    #[must_use]
    pub fn from_bytes(bytes: &'a [u8]) -> Self {
        Self {
            data: Cow::Borrowed(bytes),
        }
    }

    #[must_use]
    pub fn from_owned(bytes: Vec<u8>) -> Self {
        Self {
            data: Cow::Owned(bytes),
        }
    }

    /// Parallel `\n`-aligned SIMD `memmem` line filter (`grep -F needle`).
    #[must_use]
    pub fn grep_contains(self, needle: &[u8]) -> Self {
        if needle.is_empty() || self.data.is_empty() {
            return self;
        }
        let src: &[u8] = &self.data;
        let finder = memchr::memmem::Finder::new(needle);
        let ranges = newline_aligned_chunks(src, 256 * 1024);

        let filtered: Vec<u8> = if ranges.len() <= 1 {
            filter_chunk_memmem(src, &finder)
        } else {
            let parts: Vec<Vec<u8>> = ranges
                .par_iter()
                .map(|&(s, e)| filter_chunk_memmem(&src[s..e], &finder))
                .collect();
            let total: usize = parts.iter().map(Vec::len).sum();
            let mut out = Vec::with_capacity(total);
            for p in parts {
                out.extend_from_slice(&p);
            }
            out
        };
        Self {
            data: Cow::Owned(filtered),
        }
    }

    /// Parallel `\n`-aligned SIMD Aho-Corasick multi-literal line filter (`grep -F -e a -e b ...`).
    pub fn grep_multi_literal<I, P>(self, needles: I) -> Result<Self, PipeError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        let ac = MultiLiteralMatcher::new(needles).map_err(|e| PipeError::Search(e.to_string()))?;
        let src: &[u8] = &self.data;
        let ranges = newline_aligned_chunks(src, 256 * 1024);
        let filtered: Vec<u8> = if ranges.len() <= 1 {
            filter_chunk_ac(src, &ac)
        } else {
            let parts: Vec<Vec<u8>> = ranges
                .par_iter()
                .map(|&(s, e)| filter_chunk_ac(&src[s..e], &ac))
                .collect();
            let total: usize = parts.iter().map(Vec::len).sum();
            let mut out = Vec::with_capacity(total);
            for p in parts {
                out.extend_from_slice(&p);
            }
            out
        };
        Ok(Self {
            data: Cow::Owned(filtered),
        })
    }

    /// Linear-time Aho-Corasick multi-literal replacement (`sed` replacement stage).
    pub fn replace_literals<I, P, B>(
        self,
        patterns: I,
        replacements: &[B],
    ) -> Result<Self, PipeError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
        B: AsRef<[u8]>,
    {
        let ac =
            MultiLiteralMatcher::new(patterns).map_err(|e| PipeError::Search(e.to_string()))?;
        let out = ac.replace_all_bytes(&self.data, replacements);
        Ok(Self {
            data: Cow::Owned(out),
        })
    }

    /// Zero-copy `head -n <max_lines>` using SIMD `memchr`.
    #[must_use]
    pub fn head_lines(self, max_lines: usize) -> Self {
        if max_lines == 0 {
            return Self {
                data: Cow::Borrowed(&[]),
            };
        }
        let end = memchr::memchr_iter(b'\n', &self.data)
            .nth(max_lines - 1)
            .map_or(self.data.len(), |pos| pos + 1);
        match self.data {
            Cow::Borrowed(b) => Self {
                data: Cow::Borrowed(&b[..end]),
            },
            Cow::Owned(mut v) => {
                v.truncate(end);
                Self {
                    data: Cow::Owned(v),
                }
            }
        }
    }

    /// Duplicate stream bytes into `tap` (`tee`), passing the stream onward unchanged.
    #[must_use]
    pub fn tee(self, tap: &mut Vec<u8>) -> Self {
        tap.extend_from_slice(&self.data);
        self
    }

    #[must_use]
    pub fn compress_lz4(self) -> Self {
        Self {
            data: Cow::Owned(lz4_compress(&self.data)),
        }
    }

    pub fn decompress_lz4(self) -> Result<Self, PipeError> {
        let out = lz4_decompress(&self.data).map_err(|e| PipeError::Codec(e.to_string()))?;
        Ok(Self {
            data: Cow::Owned(out),
        })
    }

    pub fn compress_zstd(self, level: i32) -> Result<Self, PipeError> {
        let out = zstd_compress(&self.data, level).map_err(|e| PipeError::Codec(e.to_string()))?;
        Ok(Self {
            data: Cow::Owned(out),
        })
    }

    /// Parallel SIMD `wc -l` line counter.
    #[must_use]
    pub fn count_lines(&self) -> usize {
        let src: &[u8] = &self.data;
        if src.is_empty() {
            return 0;
        }
        let chunks = newline_aligned_chunks(src, 256 * 1024);
        let nl: usize = if chunks.len() <= 1 {
            memchr::memchr_iter(b'\n', src).count()
        } else {
            chunks
                .par_iter()
                .map(|&(s, e)| memchr::memchr_iter(b'\n', &src[s..e]).count())
                .sum()
        };
        if src.last() == Some(&b'\n') {
            nl
        } else {
            nl + 1
        }
    }

    #[must_use]
    pub fn blake3_hex(&self) -> String {
        hex_encode(&blake3_hash(&self.data))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data.into_owned()
    }

    pub fn write_file(self, path: &Path) -> Result<usize, PipeError> {
        let len = self.data.len();
        std::fs::write(path, &self.data)?;
        Ok(len)
    }
}

fn newline_aligned_chunks(data: &[u8], target_chunk: usize) -> Vec<(usize, usize)> {
    if data.len() <= target_chunk {
        return vec![(0, data.len())];
    }
    let mut ranges = Vec::with_capacity((data.len() / target_chunk) + 1);
    let mut start = 0usize;
    while start < data.len() {
        let approx_end = (start + target_chunk).min(data.len());
        let end = if approx_end >= data.len() {
            data.len()
        } else {
            memchr::memchr(b'\n', &data[approx_end..])
                .map_or(data.len(), |off| approx_end + off + 1)
        };
        ranges.push((start, end));
        start = end;
    }
    ranges
}

fn filter_chunk_memmem(chunk: &[u8], finder: &memchr::memmem::Finder<'_>) -> Vec<u8> {
    if finder.find(chunk).is_none() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(chunk.len() / 4);
    let mut pos = 0usize;
    while pos < chunk.len() {
        let end = memchr::memchr(b'\n', &chunk[pos..]).map_or(chunk.len(), |off| pos + off + 1);
        let line = &chunk[pos..end];
        if finder.find(line).is_some() {
            out.extend_from_slice(line);
        }
        pos = end;
    }
    out
}

fn filter_chunk_ac(chunk: &[u8], ac: &MultiLiteralMatcher) -> Vec<u8> {
    if !ac.is_match(chunk) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(chunk.len() / 4);
    let mut pos = 0usize;
    while pos < chunk.len() {
        let end = memchr::memchr(b'\n', &chunk[pos..]).map_or(chunk.len(), |off| pos + off + 1);
        let line = &chunk[pos..end];
        if ac.is_match(line) {
            out.extend_from_slice(line);
        }
        pos = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_pipe_wraparound_and_direct_splice_work() {
        let mut a = RingPipe::with_capacity(64);
        let mut b = RingPipe::with_capacity(64);
        assert_eq!(a.write(b"0123456789abcdef").expect("w1"), 16);
        let mut tmp = [0u8; 10];
        assert_eq!(a.read(&mut tmp), 10);
        assert_eq!(&tmp, b"0123456789");
        // Write 54 bytes to wrap around the 64-byte boundary
        let payload = vec![b'X'; 54];
        assert_eq!(a.write(&payload).expect("w2"), 54);
        assert_eq!(a.len(), 60);

        let spliced = a.splice_to(&mut b, 60).expect("splice");
        assert_eq!(spliced, 60);
        assert!(a.is_empty());
        let mut out = vec![0u8; 60];
        assert_eq!(b.read(&mut out), 60);
        assert_eq!(&out[..6], b"abcdef");
        assert!(out[6..].iter().all(|&c| c == b'X'));
    }

    #[test]
    fn ctl_data_pipe_switches_codec_via_plain_text_ctl() {
        let mut pipe = CtlDataPipe::new(4096);
        pipe.write_ctl("compress lz4").expect("ctl lz4");
        let msg = b"plan9 ctl/data streams avoid cryptic ioctl numbers ".repeat(8);
        pipe.write_frame(&msg).expect("write frame");
        let got = pipe.read_frame().expect("read").expect("some");
        assert_eq!(got, msg);
        assert!(pipe.read_ctl_status().contains("codec=lz4"));
    }

    #[test]
    fn unix_pipeline_parallel_grep_replace_head_and_lz4() {
        let mut raw = Vec::with_capacity(1024 * 1024);
        for i in 0..20_000 {
            let lvl = if i % 10 == 0 { "ERROR" } else { "INFO" };
            raw.extend_from_slice(format!("ts={i} level={lvl} msg=worker_{i}\n").as_bytes());
        }
        let mut tap = Vec::new();
        let pipe = UnixPipeline::from_bytes(&raw)
            .grep_contains(b"ERROR")
            .replace_literals(["ERROR"], &[b"CRIT"])
            .expect("replace")
            .head_lines(5)
            .tee(&mut tap)
            .compress_lz4()
            .decompress_lz4()
            .expect("decompress");

        assert_eq!(pipe.count_lines(), 5);
        assert_eq!(pipe.as_bytes(), tap.as_slice());
        assert!(String::from_utf8_lossy(pipe.as_bytes()).contains("level=CRIT"));
    }
}
