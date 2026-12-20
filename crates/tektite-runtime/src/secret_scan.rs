//! High-speed multi-pattern DevSecOps secret & credential scanner (`std::regex` + `std::fs`).
//!
//! Compiles all secret-detection rules into a single DFA-backed `regex::bytes::RegexSet` and
//! scans memory-mapped files in parallel across all CPU cores (zero UTF-8 validation overhead,
//! zero full-file `String` allocations).

use crate::toolbox::{MappedFile, ToolboxError, walk_files};
use rayon::prelude::*;
use regex::bytes::RegexSet;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;

pub const DEFAULT_SECRET_RULES: &[(&str, &str)] = &[
    ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("github_pat", r"ghp_[A-Za-z0-9]{36}"),
    ("slack_token", r"xox[baprs]-[0-9A-Za-z-]{10,48}"),
    (
        "private_key",
        r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    ),
    ("stripe_live_key", r"sk_live_[0-9A-Za-z]{24}"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretScanReport {
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub total_findings: usize,
    pub files_with_findings: usize,
    pub elapsed_ms: f64,
}

/// Generate a realistic repository corpus (`n_files` × `approx_bytes`) containing synthetic
/// leaked tokens embedded cleanly in source/config lines.
pub fn generate_secret_corpus(
    dir: &Path,
    n_files: usize,
    approx_bytes: usize,
) -> std::io::Result<usize> {
    std::fs::create_dir_all(dir)?;
    let normal_line = "pub fn handle_request(req_id: u64, route: &str) -> i64 { return (req_id % 1024) as i64 }\n";
    let secrets = [
        concat!("let aws_id = \"AKIA", "IOSFODNN7EXAMPLE\";\n"),
        concat!(
            "let gh = \"ghp_",
            "1234567890abcdefghijklmnopqrstuvwxyz\";\n"
        ),
        concat!(
            "let slack = \"xoxb-",
            "1234567890-123456789012-abcdefghij\";\n"
        ),
        concat!("// -----BEGIN ", "OPENSSH PRIVATE KEY-----\n"),
        concat!("let stripe = \"sk_live_", "abcdefghijklmnopqrstuvwx\";\n"),
    ];
    for i in 0..n_files {
        let mut content = String::with_capacity(approx_bytes + 512);
        let mut line_no = 0usize;
        while content.len() < approx_bytes {
            if line_no % 400 == 199 && (i % 2 == 0) {
                content.push_str(secrets[(i + line_no) % secrets.len()]);
            } else {
                content.push_str(normal_line);
            }
            line_no += 1;
        }
        std::fs::write(dir.join(format!("service_{i:03}.tek")), content.as_bytes())?;
    }
    Ok(n_files)
}

/// Scan a directory tree in parallel using `mmap` + single-pass `regex::bytes::RegexSet`.
pub fn scan_secrets_dir(root: &Path) -> Result<SecretScanReport, ToolboxError> {
    let t0 = Instant::now();
    let patterns: Vec<&str> = DEFAULT_SECRET_RULES.iter().map(|(_, p)| *p).collect();
    let set = RegexSet::new(&patterns)?;
    let files = walk_files(root)?;

    let per_file: Vec<(u64, usize)> = files
        .par_iter()
        .map(|p| -> Result<(u64, usize), ToolboxError> {
            let meta = std::fs::metadata(p)?;
            let sz = meta.len();
            if sz == 0 {
                return Ok((0, 0));
            }
            let mf = MappedFile::open_readonly(p)?;
            let data = mf.as_slice();
            // Whole-file fast reject via RegexSet (skips clean files in one SIMD pass!)
            if !set.is_match(data) {
                return Ok((sz, 0));
            }
            // Count matching lines inside files that hit at least one rule
            let mut hits = 0usize;
            let mut start = 0usize;
            for nl in memchr::memchr_iter(b'\n', data) {
                if set.is_match(&data[start..nl]) {
                    hits += 1;
                }
                start = nl + 1;
            }
            if start < data.len() && set.is_match(&data[start..]) {
                hits += 1;
            }
            Ok((sz, hits))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut bytes_scanned = 0u64;
    let mut total_findings = 0usize;
    let mut files_with_findings = 0usize;
    for (sz, hits) in per_file {
        bytes_scanned += sz;
        total_findings += hits;
        if hits > 0 {
            files_with_findings += 1;
        }
    }

    Ok(SecretScanReport {
        files_scanned: files.len(),
        bytes_scanned,
        total_findings,
        files_with_findings,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_scanner_finds_all_synthetic_leaks() {
        let dir = tempfile::tempdir().expect("tempdir");
        generate_secret_corpus(dir.path(), 8, 64 * 1024).expect("gen");
        let rep = scan_secrets_dir(dir.path()).expect("scan");
        assert_eq!(rep.files_scanned, 8);
        assert_eq!(rep.files_with_findings, 4);
        assert!(rep.total_findings >= 4);
    }
}
