//! Batteries-included toolbox stdlib runtime:
//! `std::fs` (walkdir + mmap), `std::regex`, `std::compress` (zstd/gzip/lz4),
//! `std::json`, `std::toml`, and pure-Rust `std::http` (HTTP/1.1 framing).

use flate2::Compression as GzCompression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use memmap2::Mmap;
use regex::Regex;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum ToolboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("LZ4 decompress error: {0}")]
    Lz4(String),
    #[error("HTTP parse error: {0}")]
    Http(String),
}

// ---------- std::fs ----------

/// Read-only memory-mapped file (runtime backing for Tektite's `linear struct MappedFile`).
pub struct MappedFile {
    mmap: Mmap,
}

impl MappedFile {
    pub fn open_readonly(path: &Path) -> Result<Self, ToolboxError> {
        let file = File::open(path)?;
        // SAFETY: File is opened read-only and Mmap is dropped when MappedFile is closed.
        let mmap = unsafe { Mmap::map(&file)? };
        Ok(Self { mmap })
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.mmap
    }
}

/// SIMD-accelerated substring match counter (AVX2/SSE2 via `memchr::memmem::Finder`).
#[must_use]
pub fn count_substring_simd(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    memchr::memmem::find_iter(haystack, needle).count()
}

/// Pre-compiled SIMD substring finder for scanning many files in parallel.
pub struct SubstringFinder<'a> {
    finder: memchr::memmem::Finder<'a>,
}

impl<'a> SubstringFinder<'a> {
    #[must_use]
    pub fn new(needle: &'a [u8]) -> Self {
        Self {
            finder: memchr::memmem::Finder::new(needle),
        }
    }

    #[must_use]
    pub fn count_in(&self, haystack: &[u8]) -> usize {
        self.finder.find_iter(haystack).count()
    }
}

pub fn walk_files(root: &Path) -> Result<Vec<PathBuf>, ToolboxError> {
    let mut out = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file() {
            out.push(entry.into_path());
        }
    }
    out.sort();
    Ok(out)
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>, ToolboxError> {
    Ok(std::fs::read(path)?)
}

pub fn write_bytes(path: &Path, data: &[u8]) -> Result<(), ToolboxError> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    Ok(std::fs::write(path, data)?)
}

// ---------- std::regex ----------

pub struct RegexMatcher {
    inner: Regex,
}

impl RegexMatcher {
    pub fn compile(pattern: &str) -> Result<Self, ToolboxError> {
        Ok(Self {
            inner: Regex::new(pattern)?,
        })
    }

    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        self.inner.is_match(text)
    }

    #[must_use]
    pub fn find_all<'a>(&self, text: &'a str) -> Vec<&'a str> {
        self.inner.find_iter(text).map(|m| m.as_str()).collect()
    }

    #[must_use]
    pub fn replace_all(&self, text: &str, replacement: &str) -> String {
        self.inner.replace_all(text, replacement).into_owned()
    }
}

// ---------- std::compress ----------

pub fn zstd_compress(data: &[u8], level: i32) -> Result<Vec<u8>, ToolboxError> {
    Ok(zstd::bulk::compress(data, level)?)
}

pub fn zstd_decompress(data: &[u8], max_size: usize) -> Result<Vec<u8>, ToolboxError> {
    Ok(zstd::bulk::decompress(data, max_size)?)
}

pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, ToolboxError> {
    let mut enc = GzEncoder::new(Vec::new(), GzCompression::default());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

pub const DEFAULT_MAX_DECOMPRESS_BYTES: usize = 256 * 1024 * 1024;

pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, ToolboxError> {
    gzip_decompress_bounded(data, DEFAULT_MAX_DECOMPRESS_BYTES)
}

pub fn gzip_decompress_bounded(data: &[u8], max_size: usize) -> Result<Vec<u8>, ToolboxError> {
    let dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.take((max_size as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() > max_size {
        return Err(ToolboxError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("gzip output exceeds {max_size}-byte decompression limit"),
        )));
    }
    Ok(out)
}

pub fn lz4_compress(data: &[u8]) -> Vec<u8> {
    lz4_flex::compress_prepend_size(data)
}

pub fn lz4_decompress(data: &[u8]) -> Result<Vec<u8>, ToolboxError> {
    lz4_decompress_bounded(data, DEFAULT_MAX_DECOMPRESS_BYTES)
}

pub fn lz4_decompress_bounded(data: &[u8], max_size: usize) -> Result<Vec<u8>, ToolboxError> {
    if data.len() < 4 {
        return Err(ToolboxError::Lz4("truncated lz4 size prefix".to_string()));
    }
    let declared = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if declared > max_size {
        return Err(ToolboxError::Lz4(format!(
            "lz4 declared uncompressed size {declared} exceeds {max_size}-byte limit"
        )));
    }
    lz4_flex::decompress_size_prepended(data).map_err(|e| ToolboxError::Lz4(e.to_string()))
}

// ---------- std::json & std::toml ----------

pub fn parse_json(src: &str) -> Result<serde_json::Value, ToolboxError> {
    Ok(serde_json::from_str(src)?)
}

pub fn stringify_json(val: &serde_json::Value) -> Result<String, ToolboxError> {
    Ok(serde_json::to_string(val)?)
}

pub fn parse_toml(src: &str) -> Result<toml::Value, ToolboxError> {
    Ok(toml::from_str(src)?)
}

// ---------- std::http (pure-Rust HTTP/1.1 framing) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn parse(raw: &[u8]) -> Result<Self, ToolboxError> {
        let text = std::str::from_utf8(raw)
            .map_err(|e| ToolboxError::Http(format!("invalid UTF-8 header: {e}")))?;
        let (head, body_str) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| ToolboxError::Http("missing CRLFCRLF header terminator".into()))?;
        let mut lines = head.lines();
        let req_line = lines
            .next()
            .ok_or_else(|| ToolboxError::Http("empty request".into()))?;
        let mut parts = req_line.split_whitespace();
        let method = parts
            .next()
            .ok_or_else(|| ToolboxError::Http("missing method".into()))?
            .to_string();
        let path = parts
            .next()
            .ok_or_else(|| ToolboxError::Http("missing path".into()))?
            .to_string();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        Ok(Self {
            method,
            path,
            headers,
            body: body_str.as_bytes().to_vec(),
        })
    }

    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if !self.body.is_empty() && !self.headers.contains_key("content-length") {
            out.push_str(&format!("content-length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

impl HttpResponse {
    #[must_use]
    pub fn ok_json(body: &str) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        headers.insert("content-length".to_string(), body.len().to_string());
        Self {
            status: 200,
            reason: "OK".to_string(),
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, self.reason);
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_zstd_gzip_lz4_roundtrip() {
        let payload =
            b"tektite systems programming language fast columnar compression test ".repeat(64);
        let z = zstd_compress(&payload, 3).expect("zstd");
        assert!(z.len() < payload.len());
        assert_eq!(
            zstd_decompress(&z, payload.len() * 2).expect("unzstd"),
            payload
        );

        let g = gzip_compress(&payload).expect("gzip");
        assert_eq!(gzip_decompress(&g).expect("ungzip"), payload);

        let l = lz4_compress(&payload);
        assert_eq!(lz4_decompress(&l).expect("unlz4"), payload);
    }

    #[test]
    fn fs_walk_mmap_regex_json_http_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("sample.txt");
        write_bytes(&f, b"hello tektite 42\nworld tektite 99\n").expect("write");
        let files = walk_files(dir.path()).expect("walk");
        assert_eq!(files.len(), 1);
        let mf = MappedFile::open_readonly(&f).expect("mmap");
        let re = RegexMatcher::compile(r"tektite \d+").expect("regex");
        assert_eq!(
            re.find_all(std::str::from_utf8(mf.as_slice()).expect("utf8")),
            vec!["tektite 42", "tektite 99"]
        );

        let req =
            HttpRequest::parse(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("http");
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/health");
        let resp = HttpResponse::ok_json("{\"ok\":true}");
        assert!(String::from_utf8_lossy(&resp.to_wire_bytes()).starts_with("HTTP/1.1 200 OK"));
    }
}
