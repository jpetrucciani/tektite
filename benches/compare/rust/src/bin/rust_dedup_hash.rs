use rayon::prelude::*;
use std::collections::HashSet;
use std::path::PathBuf;
use walkdir::WalkDir;

fn main() {
    let root = std::env::args().nth(1).expect("root");
    let mut files: Vec<PathBuf> = WalkDir::new(&root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    files.sort();

    let digests: Vec<[u8; 32]> = files
        .par_iter()
        .map(|p| {
            let data = std::fs::read(p).expect("read");
            *blake3::hash(&data).as_bytes()
        })
        .collect();

    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(digests.len());
    let mut dupes = 0usize;
    for d in digests {
        if !seen.insert(d) {
            dupes += 1;
        }
    }
    println!("{{\"files_hashed\":{},\"duplicate_files\":{dupes}}}", files.len());
}
