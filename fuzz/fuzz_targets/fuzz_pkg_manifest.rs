#![no_main]

use libfuzzer_sys::fuzz_target;
use tektite_pkg::{Lockfile, Manifest, infer_pkg_name_from_git_url};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = Manifest::parse_str(s);
    let _ = Lockfile::parse_str(s);
    let _ = infer_pkg_name_from_git_url(s);
});
