#![no_main]

use libfuzzer_sys::fuzz_target;
use tektite_runtime_core::toolbox_archive::gzip_decompress;

fuzz_target!(|data: &[u8]| {
    let _ = gzip_decompress(data);
});
