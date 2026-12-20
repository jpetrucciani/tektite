#![no_main]

use libfuzzer_sys::fuzz_target;
use tektite_codegen_clif::macho_sign::{ensure_adhoc_macho_signed, verify_macho_signature};

fuzz_target!(|data: &[u8]| {
    let _ = verify_macho_signature(data);
    let mut owned = data.to_vec();
    let _ = ensure_adhoc_macho_signed(&mut owned, "fuzz_macho");
});
