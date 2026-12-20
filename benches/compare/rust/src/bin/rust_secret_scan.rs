use rayon::prelude::*;
use regex::Regex;
use std::path::PathBuf;
use walkdir::WalkDir;

fn main() {
    let root = std::env::args().nth(1).expect("root");
    let rules = [
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        Regex::new(r"ghp_[A-Za-z0-9]{36}").unwrap(),
        Regex::new(r"xox[baprs]-[0-9A-Za-z-]{10,48}").unwrap(),
        Regex::new(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap(),
        Regex::new(r"sk_live_[0-9A-Za-z]{24}").unwrap(),
    ];
    let files: Vec<PathBuf> = WalkDir::new(&root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();

    let total: usize = files
        .par_iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).unwrap_or_default();
            let mut hits = 0usize;
            for line in text.lines() {
                if rules.iter().any(|r| r.is_match(line)) {
                    hits += 1;
                }
            }
            hits
        })
        .sum();
    println!("{{\"total_findings\":{total}}}");
}
