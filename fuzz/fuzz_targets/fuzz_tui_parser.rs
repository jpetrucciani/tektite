#![no_main]

use libfuzzer_sys::fuzz_target;
use tektite_runtime_core::tui_core::{build_diff_ansi, parse_input_event};

fuzz_target!(|data: &[u8]| {
    let mut slice = data;
    while !slice.is_empty() {
        let (_ev, used) = parse_input_event(slice);
        assert!(used >= 1 && used <= slice.len());
        slice = &slice[used..];
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let lines: Vec<String> = s.lines().map(ToString::to_string).collect();
        let _ = build_diff_ansi(&[], &lines);
    }
});
