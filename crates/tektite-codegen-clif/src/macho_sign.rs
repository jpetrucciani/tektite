#![forbid(unsafe_code)]
//! Pure-Rust ad-hoc Apple Mach-O 64-bit code signer & verifier (`LC_CODE_SIGNATURE`).
//!
//! Apple Silicon (`aarch64-apple-darwin`) refuses to execute Mach-O binaries that lack a valid
//! `LC_CODE_SIGNATURE` load command (`CS_MAGIC_EMBEDDED_SIGNATURE` + `CS_MAGIC_CODEDIRECTORY`
//! with SHA-256 4 KiB page hashes). This module validates existing ad-hoc signatures (such as
//! those emitted by `zig cc`) and synthesizes a spec-compliant ad-hoc linker signature whenever
//! a Mach-O executable lacks one (e.g. when linked via custom `TEKTITE_CC_*` / `lld` / `clang`).

use std::path::Path;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1D;

const CS_MAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
const CS_MAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CS_VERSION_EXECSEG: u32 = 0x0002_0400;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_LINKER_SIGNED: u32 = 0x0002_0000;
const CS_HASHTYPE_SHA256: u8 = 2;
const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
const PAGE_SIZE_SHIFT: u8 = 12; // 4096 bytes
const PAGE_SIZE: usize = 1 << PAGE_SIZE_SHIFT;

fn read_u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| format!("Mach-O truncated at offset {off}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| format!("Mach-O truncated at offset {off}"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u32_be(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| format!("CodeSignature truncated at offset {off}"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn write_u32_le(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64_le(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Minimal FIPS 180-4 SHA-256 (zero external crate dependencies).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = Vec::with_capacity((data.len() + 9 + 63) & !63);
    buf.extend_from_slice(data);
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Verify that a 64-bit Mach-O binary contains a valid `LC_CODE_SIGNATURE` whose SHA-256
/// page hashes match every 4 KiB page up to `codeLimit`.
pub fn verify_macho_signature(data: &[u8]) -> Result<(), String> {
    if data.len() < 32 || read_u32_le(data, 0)? != MH_MAGIC_64 {
        return Err("not a 64-bit little-endian Mach-O binary".to_string());
    }
    let ncmds = read_u32_le(data, 16)? as usize;
    let mut off = 32usize;
    let mut sig_loc: Option<(usize, usize)> = None;
    for _ in 0..ncmds {
        let cmd = read_u32_le(data, off)?;
        let cmdsize = read_u32_le(data, off + 4)? as usize;
        if cmdsize < 8 || off + cmdsize > data.len() {
            return Err("corrupt Mach-O load command".to_string());
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            let dataoff = read_u32_le(data, off + 8)? as usize;
            let datasize = read_u32_le(data, off + 12)? as usize;
            sig_loc = Some((dataoff, datasize));
        }
        off += cmdsize;
    }
    let Some((sig_off, sig_size)) = sig_loc else {
        return Err("missing LC_CODE_SIGNATURE load command".to_string());
    };
    if sig_size < 12 || sig_off + sig_size > data.len() {
        return Err("LC_CODE_SIGNATURE out of bounds".to_string());
    }
    let sb = &data[sig_off..sig_off + sig_size];
    if read_u32_be(sb, 0)? != CS_MAGIC_EMBEDDED_SIGNATURE {
        return Err("invalid SuperBlob magic".to_string());
    }
    let count = read_u32_be(sb, 8)? as usize;
    let mut cd_off: Option<usize> = None;
    for i in 0..count {
        let idx_off = 12 + i * 8;
        let slot_ty = read_u32_be(sb, idx_off)?;
        let blob_off = read_u32_be(sb, idx_off + 4)? as usize;
        if slot_ty == CSSLOT_CODEDIRECTORY {
            cd_off = Some(blob_off);
            break;
        }
    }
    let Some(cd_rel) = cd_off else {
        return Err("SuperBlob missing CodeDirectory slot".to_string());
    };
    if cd_rel + 44 > sb.len() {
        return Err("CodeDirectory header truncated".to_string());
    }
    let cd = &sb[cd_rel..];
    if read_u32_be(cd, 0)? != CS_MAGIC_CODEDIRECTORY {
        return Err("invalid CodeDirectory magic".to_string());
    }
    let hash_offset = read_u32_be(cd, 16)? as usize;
    let n_code_slots = read_u32_be(cd, 28)? as usize;
    let code_limit = read_u32_be(cd, 32)? as usize;
    let hash_size = cd[36] as usize;
    let hash_type = cd[37];
    let page_shift = cd[39];
    if hash_type != CS_HASHTYPE_SHA256 || hash_size != 32 || page_shift == 0 {
        return Err("unsupported CodeDirectory hash parameters".to_string());
    }
    let page_sz = 1usize << page_shift;
    if code_limit > sig_off {
        return Err("CodeDirectory codeLimit exceeds signature offset".to_string());
    }
    let expected_slots = code_limit.div_ceil(page_sz);
    if n_code_slots != expected_slots {
        return Err(format!(
            "CodeDirectory slot count mismatch ({n_code_slots} != {expected_slots})"
        ));
    }
    if hash_offset + n_code_slots * 32 > cd.len() {
        return Err("CodeDirectory hashes truncated".to_string());
    }
    for slot in 0..n_code_slots {
        let start = slot * page_sz;
        let end = (start + page_sz).min(code_limit);
        let actual = sha256(&data[start..end]);
        let stored = &cd[hash_offset + slot * 32..hash_offset + (slot + 1) * 32];
        if actual.as_slice() != stored {
            return Err(format!("CodeDirectory SHA-256 mismatch at page {slot}"));
        }
    }
    Ok(())
}

/// Ensure `data` (a 64-bit little-endian Mach-O executable) has a valid ad-hoc `LC_CODE_SIGNATURE`.
/// If a valid signature is already present, returns `Ok(false)` without modifying `data`.
/// Otherwise appends/updates an ad-hoc Apple linker signature and returns `Ok(true)`.
pub fn ensure_adhoc_macho_signed(data: &mut Vec<u8>, identifier: &str) -> Result<bool, String> {
    if verify_macho_signature(data).is_ok() {
        return Ok(false);
    }
    if data.len() < 32 || read_u32_le(data, 0)? != MH_MAGIC_64 {
        return Err("not a 64-bit little-endian Mach-O binary".to_string());
    }
    let cputype = read_u32_le(data, 4)?;
    let ncmds = read_u32_le(data, 16)? as usize;
    let sizeofcmds = read_u32_le(data, 20)? as usize;
    let vm_page_align: u64 = if cputype == CPU_TYPE_ARM64 {
        0x4000
    } else {
        0x1000
    };

    let mut off = 32usize;
    let mut first_sect_fileoff: usize = usize::MAX;
    let mut text_seg: Option<(u64, u64)> = None;
    let mut linkedit_cmd_off: Option<usize> = None;
    let mut existing_sig_cmd_off: Option<usize> = None;
    let mut existing_sig_dataoff: Option<usize> = None;

    for _ in 0..ncmds {
        let cmd = read_u32_le(data, off)?;
        let cmdsize = read_u32_le(data, off + 4)? as usize;
        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let name_bytes = &data[off + 8..off + 24];
            let segname = name_bytes
                .split(|&b| b == 0)
                .next()
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            let fileoff = read_u64_le(data, off + 40)?;
            let filesize = read_u64_le(data, off + 48)?;
            let nsects = read_u32_le(data, off + 64)? as usize;
            if segname == "__TEXT" {
                text_seg = Some((fileoff, filesize));
                for si in 0..nsects {
                    let s_off = off + 72 + si * 80;
                    if s_off + 80 <= off + cmdsize {
                        let sect_fileoff = read_u32_le(data, s_off + 48)? as usize;
                        if sect_fileoff > 0 && sect_fileoff < first_sect_fileoff {
                            first_sect_fileoff = sect_fileoff;
                        }
                    }
                }
            } else if segname == "__LINKEDIT" {
                linkedit_cmd_off = Some(off);
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            existing_sig_cmd_off = Some(off);
            existing_sig_dataoff = Some(read_u32_le(data, off + 8)? as usize);
        }
        off += cmdsize;
    }

    let linkedit_off =
        linkedit_cmd_off.ok_or_else(|| "Mach-O missing __LINKEDIT segment".to_string())?;
    let linkedit_fileoff = read_u64_le(data, linkedit_off + 40)?;

    // Truncate any prior trailing signature bytes so we compute a clean codeLimit.
    let raw_end = if let Some(old_sig_off) = existing_sig_dataoff
        && old_sig_off <= data.len()
        && old_sig_off as u64 >= linkedit_fileoff
    {
        old_sig_off
    } else {
        data.len()
    };
    data.truncate(raw_end);
    // Align signature offset to 16 bytes.
    let rem = data.len() & 15;
    if rem != 0 {
        data.resize(data.len() + (16 - rem), 0);
    }
    let sig_fileoff = data.len();

    // Precompute exact SuperBlob & CodeDirectory layout so header mutations are hashed accurately!
    let ident_bytes = if identifier.is_empty() {
        b"tektite".as_slice()
    } else {
        identifier.as_bytes()
    };
    let n_code_slots = sig_fileoff.div_ceil(PAGE_SIZE);
    let cd_hdr_len: usize = 88; // CS_CodeDirectory through execSegFlags (version 0x20400)
    let ident_off = cd_hdr_len;
    let hash_off = ident_off + ident_bytes.len() + 1;
    let cd_len = hash_off + n_code_slots * 32;
    let sb_hdr_len = 12 + 8; // SuperBlob header (12) + 1 BlobIndex (8)
    let total_sig_len = sb_hdr_len + cd_len;

    // Insert or update LC_CODE_SIGNATURE load command BEFORE hashing pages.
    if let Some(sig_cmd_off) = existing_sig_cmd_off {
        write_u32_le(data, sig_cmd_off + 8, sig_fileoff as u32);
        write_u32_le(data, sig_cmd_off + 12, total_sig_len as u32);
    } else {
        let lc_end = 32 + sizeofcmds;
        if lc_end + 16 > first_sect_fileoff {
            return Err("insufficient Mach-O header padding for LC_CODE_SIGNATURE".to_string());
        }
        write_u32_le(data, lc_end, LC_CODE_SIGNATURE);
        write_u32_le(data, lc_end + 4, 16);
        write_u32_le(data, lc_end + 8, sig_fileoff as u32);
        write_u32_le(data, lc_end + 12, total_sig_len as u32);
        write_u32_le(data, 16, (ncmds + 1) as u32);
        write_u32_le(data, 20, (sizeofcmds + 16) as u32);
    }

    // Update __LINKEDIT filesize and page-aligned vmsize BEFORE hashing pages.
    let new_linkedit_filesize = (sig_fileoff + total_sig_len) as u64 - linkedit_fileoff;
    let new_linkedit_vmsize = new_linkedit_filesize.div_ceil(vm_page_align) * vm_page_align;
    let old_vmsize = read_u64_le(data, linkedit_off + 32)?;
    write_u64_le(data, linkedit_off + 32, new_linkedit_vmsize.max(old_vmsize));
    write_u64_le(data, linkedit_off + 48, new_linkedit_filesize);

    // Build SuperBlob + CodeDirectory (big-endian per Apple cs_blobs.h)
    let (exec_seg_base, exec_seg_limit) = text_seg.unwrap_or((0, 0));
    let mut blob = Vec::with_capacity(total_sig_len);
    // CS_SuperBlob
    blob.extend_from_slice(&CS_MAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    blob.extend_from_slice(&(total_sig_len as u32).to_be_bytes());
    blob.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    // CS_BlobIndex[0]
    blob.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    blob.extend_from_slice(&(sb_hdr_len as u32).to_be_bytes());
    // CS_CodeDirectory (88 bytes)
    blob.extend_from_slice(&CS_MAGIC_CODEDIRECTORY.to_be_bytes()); // 0
    blob.extend_from_slice(&(cd_len as u32).to_be_bytes()); // 4
    blob.extend_from_slice(&CS_VERSION_EXECSEG.to_be_bytes()); // 8
    blob.extend_from_slice(&(CS_ADHOC | CS_LINKER_SIGNED).to_be_bytes()); // 12
    blob.extend_from_slice(&(hash_off as u32).to_be_bytes()); // 16
    blob.extend_from_slice(&(ident_off as u32).to_be_bytes()); // 20
    blob.extend_from_slice(&0u32.to_be_bytes()); // 24 nSpecialSlots
    blob.extend_from_slice(&(n_code_slots as u32).to_be_bytes()); // 28 nCodeSlots
    blob.extend_from_slice(&(sig_fileoff as u32).to_be_bytes()); // 32 codeLimit
    blob.push(32); // 36 hashSize
    blob.push(CS_HASHTYPE_SHA256); // 37 hashType
    blob.push(0); // 38 platform
    blob.push(PAGE_SIZE_SHIFT); // 39 pageSize
    blob.extend_from_slice(&0u32.to_be_bytes()); // 40 spare2
    blob.extend_from_slice(&0u32.to_be_bytes()); // 44 scatterOffset
    blob.extend_from_slice(&0u32.to_be_bytes()); // 48 teamOffset
    blob.extend_from_slice(&0u32.to_be_bytes()); // 52 spare3
    blob.extend_from_slice(&0u64.to_be_bytes()); // 56 codeLimit64
    blob.extend_from_slice(&exec_seg_base.to_be_bytes()); // 64 execSegBase
    blob.extend_from_slice(&exec_seg_limit.to_be_bytes()); // 72 execSegLimit
    blob.extend_from_slice(&CS_EXECSEG_MAIN_BINARY.to_be_bytes()); // 80 execSegFlags
    // Identifier (NUL-terminated)
    blob.extend_from_slice(ident_bytes);
    blob.push(0);
    // SHA-256 page hashes over data[0..sig_fileoff]
    for slot in 0..n_code_slots {
        let start = slot * PAGE_SIZE;
        let end = (start + PAGE_SIZE).min(sig_fileoff);
        blob.extend_from_slice(&sha256(&data[start..end]));
    }
    debug_assert_eq!(blob.len(), total_sig_len);
    data.extend_from_slice(&blob);
    verify_macho_signature(data)?;
    Ok(true)
}

/// Read a Mach-O executable at `path`, ensure it carries a valid ad-hoc `LC_CODE_SIGNATURE`,
/// and write it back if signing was needed.
pub fn ensure_adhoc_macho_signed_file(path: &Path) -> Result<bool, String> {
    let mut bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let ident = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tektite");
    let modified = ensure_adhoc_macho_signed(&mut bytes, ident)?;
    if modified {
        std::fs::write(path, &bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(modified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc() {
        let got = sha256(b"abc");
        let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn signs_unsigned_minimal_macho64_and_verifies() {
        // Construct a minimal valid-layout 64-bit arm64 Mach-O with __TEXT and __LINKEDIT
        let mut img = vec![0u8; 0x8000];
        write_u32_le(&mut img, 0, MH_MAGIC_64);
        write_u32_le(&mut img, 4, CPU_TYPE_ARM64);
        write_u32_le(&mut img, 12, 2); // MH_EXECUTE
        write_u32_le(&mut img, 16, 2); // ncmds = 2
        write_u32_le(&mut img, 20, 144 + 80); // sizeofcmds = __TEXT(72+80) + __LINKEDIT(72)

        // LC_SEGMENT_64 __TEXT (152 bytes = 72 + 1 section of 80)
        let mut off = 32;
        write_u32_le(&mut img, off, LC_SEGMENT_64);
        write_u32_le(&mut img, off + 4, 152);
        img[off + 8..off + 14].copy_from_slice(b"__TEXT");
        write_u64_le(&mut img, off + 24, 0x1_0000_0000); // vmaddr
        write_u64_le(&mut img, off + 32, 0x4000); // vmsize
        write_u64_le(&mut img, off + 40, 0); // fileoff
        write_u64_le(&mut img, off + 48, 0x4000); // filesize
        write_u32_le(&mut img, off + 64, 1); // nsects
        // section __text starting at fileoff 0x1000
        write_u32_le(&mut img, off + 72 + 48, 0x1000);
        off += 152;

        // LC_SEGMENT_64 __LINKEDIT (72 bytes)
        write_u32_le(&mut img, off, LC_SEGMENT_64);
        write_u32_le(&mut img, off + 4, 72);
        img[off + 8..off + 18].copy_from_slice(b"__LINKEDIT");
        write_u64_le(&mut img, off + 24, 0x1_0000_4000);
        write_u64_le(&mut img, off + 32, 0x4000);
        write_u64_le(&mut img, off + 40, 0x4000);
        write_u64_le(&mut img, off + 48, 0x4000);

        assert!(verify_macho_signature(&img).is_err());
        let signed = ensure_adhoc_macho_signed(&mut img, "demo_arm64").expect("sign");
        assert!(signed);
        verify_macho_signature(&img).expect("verify signed");

        // Second call is a no-op
        let signed_again = ensure_adhoc_macho_signed(&mut img, "demo_arm64").expect("resign");
        assert!(!signed_again);

        // Corrupting a code byte invalidates signature
        img[0x1000] ^= 0xFF;
        assert!(verify_macho_signature(&img).is_err());
    }
}
