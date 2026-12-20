use memmap2::Mmap;
use rayon::prelude::*;
use std::fs::File;
use std::path::PathBuf;
use walkdir::WalkDir;

fn count_matches(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    let mut hits = 0usize;
    let limit = haystack.len() - needle.len() + 1;
    for i in 0..limit {
        if &haystack[i..i + needle.len()] == needle {
            hits += 1;
        }
    }
    hits
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let needle = args[1].as_bytes();
    let root = &args[2];
    let files: Vec<PathBuf> = WalkDir::new(root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    let mut hits: Vec<(PathBuf, usize)> = files
        .par_iter()
        .filter_map(|p| {
            let f = File::open(p).ok()?;
            let mm = unsafe { Mmap::map(&f).ok()? };
            let n = count_matches(&mm, needle);
            if n > 0 { Some((p.clone(), n)) } else { None }
        })
        .collect();
    hits.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, n) in hits {
        println!("{}: {n}", p.display());
    }
}
